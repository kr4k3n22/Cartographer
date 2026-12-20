"""Place accepted AI groups on the map (ADR 0034).

When an analyst accepts a proposed group, its members are moved next to each other inside
their segment's box and a labelled rectangle is drawn around them on the "Groups" layer. Every
accepted group on the map is laid out again each time, so an earlier group's rectangle still
fits after a later one moves things. The rectangles are ordinary annotations: the analyst can
move, restyle or delete them like any drawing.

Layout inside a box: assets in no accepted group first, in their current reading order, then
each group in the order it was accepted, each starting on a new row.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.core import audit
from cartographer.core.automap import (
    BOX_PAD_BOTTOM,
    BOX_PAD_TOP,
    BOX_PAD_X,
    CELL_H,
    CELL_W,
    COLUMNS,
)
from cartographer.core.models import AiMapRun, AiMapSuggestion, MapAnnotation, MapNode

LAYER = "Groups"
GROUP_GAP = 36.0  # room above a group's first row for the rectangle's label
FRAME_PAD = 12.0
NODE_W, NODE_H = 200.0, 70.0


@dataclass
class _Group:
    suggestion: AiMapSuggestion
    name: str
    members: list[uuid.UUID]


def _inside(n: MapNode, box: MapNode) -> bool:
    w, h = box.width or 0.0, box.height or 0.0
    return box.x <= n.x < box.x + w and box.y <= n.y < box.y + h


def arrange(
    db: Session,
    map_id: uuid.UUID,
    *,
    actor_id: uuid.UUID,
    actor_name: str,
    correlation_id: str = "",
) -> dict[str, Any]:
    """Lay out every accepted group on one map. Returns how many assets moved and the
    rectangles drawn, by suggestion id."""
    nodes = list(db.scalars(select(MapNode).where(MapNode.map_id == map_id)))
    boxes = [n for n in nodes if n.segment_id is not None and n.width and n.height]
    assets = [n for n in nodes if n.asset_id is not None]
    accepted = db.scalars(
        select(AiMapSuggestion)
        .join(AiMapRun, AiMapRun.id == AiMapSuggestion.run_id)
        .where(
            AiMapRun.map_id == map_id,
            AiMapSuggestion.kind == "group",
            AiMapSuggestion.state == "accepted",
        )
        .order_by(AiMapSuggestion.reviewed_at, AiMapSuggestion.id)
    ).all()
    groups = [
        _Group(s, str((s.applied or {}).get("name") or s.payload.get("name") or "Group"),
               list(s.member_ids))
        for s in accepted
    ]  # fmt: skip
    if not groups or not boxes:
        return {"moved": 0, "frames": {}}

    moved = 0
    frames: dict[str, dict[str, dict[str, float]]] = {}  # suggestion -> box segment -> geometry
    for box in boxes:
        inside = sorted((n for n in assets if _inside(n, box)), key=lambda n: (n.y, n.x))
        by_asset = {n.asset_id: n for n in inside}
        placed: set[uuid.UUID | None] = set()
        blocks: list[tuple[_Group | None, list[MapNode]]] = []
        for g in groups:
            here = [by_asset[a] for a in g.members if a in by_asset and a not in placed]
            if len(here) >= 2:
                placed.update(n.asset_id for n in here)
                here.sort(key=lambda n: (n.y, n.x))
                blocks.append((g, here))
        if not blocks:
            continue
        loose = [n for n in inside if n.asset_id not in placed]
        cols = max(COLUMNS, int(((box.width or 0) - 2 * BOX_PAD_X + 1) // CELL_W))
        y = box.y + BOX_PAD_TOP
        x0 = box.x + BOX_PAD_X
        layout: list[tuple[_Group | None, list[MapNode]]] = [(None, loose), *blocks]
        for grp, members in layout:
            if not members:
                continue
            if grp is not None:
                y += GROUP_GAP
            top = y
            for i, n in enumerate(members):
                nx, ny = x0 + (i % cols) * CELL_W, y + (i // cols) * CELL_H
                if (n.x, n.y) != (nx, ny):
                    n.x, n.y = nx, ny
                    moved += 1
            rows = (len(members) + cols - 1) // cols
            used_cols = min(cols, len(members))
            if grp is not None:
                frames.setdefault(str(grp.suggestion.id), {})[str(box.segment_id)] = {
                    "x": x0 - FRAME_PAD,
                    "y": top - GROUP_GAP + 8,
                    "w": (used_cols - 1) * CELL_W + NODE_W + 2 * FRAME_PAD,
                    "h": (rows - 1) * CELL_H + NODE_H + GROUP_GAP - 8 + FRAME_PAD,
                }
            y += rows * CELL_H
        box.height = max(box.height or 0.0, y - box.y + BOX_PAD_BOTTOM)

    drawn = _frames(db, map_id, groups, frames, actor_id, actor_name, correlation_id)
    if moved:
        audit.record(
            db,
            action="map.layout_changed",
            actor_id=actor_id,
            actor_name=actor_name,
            workspace_id=groups[0].suggestion.workspace_id,
            object_type="map",
            object_id=map_id,
            new={"moved": moved, "reason": "accepted AI groups",
                 "groups": [str(g.suggestion.id) for g in groups]},
            correlation_id=correlation_id,
        )  # fmt: skip
    return {"moved": moved, "frames": drawn}


def _frames(
    db: Session,
    map_id: uuid.UUID,
    groups: list[_Group],
    frames: dict[str, dict[str, dict[str, float]]],
    actor_id: uuid.UUID,
    actor_name: str,
    correlation_id: str,
) -> dict[str, dict[str, str]]:
    """Create or move each group's rectangles. A rectangle the analyst deleted is drawn again
    only when its own group is the one being accepted now (it has no "frames" yet)."""
    now = datetime.now(UTC)
    out: dict[str, dict[str, str]] = {}
    for g in groups:
        sid = str(g.suggestion.id)
        applied = dict(g.suggestion.applied or {})
        known: dict[str, str] = dict(applied.get("frames") or {})
        first_time = "frames" not in applied
        ids: dict[str, str] = {}
        for seg_id, geo in frames.get(sid, {}).items():
            existing = db.get(MapAnnotation, uuid.UUID(known[seg_id])) if seg_id in known else None
            if existing is not None and existing.map_id == map_id:
                if existing.geometry != geo:
                    prior = audit.snapshot(existing)
                    existing.geometry = geo
                    existing.updated_at, existing.updated_by = now, actor_id
                    existing.version += 1
                    audit.record(db, action="annotation.updated", actor_id=actor_id,
                                 actor_name=actor_name, workspace_id=existing.workspace_id,
                                 object_type="map_annotation", object_id=existing.id,
                                 prior=prior, new=audit.snapshot(existing),
                                 correlation_id=correlation_id)  # fmt: skip
                ids[seg_id] = str(existing.id)
            elif first_time:
                a = MapAnnotation(
                    workspace_id=g.suggestion.workspace_id,
                    map_id=map_id,
                    layer=LAYER,
                    kind="rect",
                    geometry=geo,
                    color="warn",
                    body=g.name[:120],
                    created_by=actor_id,
                )
                db.add(a)
                db.flush()
                audit.record(db, action="annotation.created", actor_id=actor_id,
                             actor_name=actor_name, workspace_id=a.workspace_id,
                             object_type="map_annotation", object_id=a.id,
                             new={**audit.snapshot(a), "ai_suggestion_id": sid},
                             correlation_id=correlation_id)  # fmt: skip
                ids[seg_id] = str(a.id)
        g.suggestion.applied = {**applied, "frames": ids}
        out[sid] = ids
    return out
