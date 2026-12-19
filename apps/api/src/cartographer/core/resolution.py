"""Entity resolution: merge candidates, manual merge and split, and undo.

Nothing here merges on its own. Candidates are proposals with the evidence for and against
them; an analyst decides. A shared IP address alone is shown as a weak lead and never raises a
candidate above low confidence, because addresses are reassigned and shared (NAT, DHCP, VIPs).

A merge moves every row that points at the source asset onto the target, keeps a snapshot of
the source and of anything it had to remove, then deletes the source row. Undo reverses that
from the stored record. Rows changed by later work are left where they are and reported.
"""

import enum
import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Enum, func, inspect, select, update
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Session, aliased

from cartographer.core import audit
from cartographer.core.models import (
    AdversaryPathHop,
    Asset,
    AssetIdentifier,
    AssetNote,
    AssetSegment,
    Base,
    Confidence,
    HostObservation,
    IdentifierKind,
    MapNode,
    Relationship,
    ResolutionAction,
    ResolutionDecision,
    ResolutionKind,
    Segment,
    ServiceObservation,
    SourceKind,
)


class ResolutionError(ValueError):
    """The request cannot be carried out as asked (maps to 409 or 422 in the API)."""


class ResolutionConflictError(ResolutionError):
    """The current state of the data does not allow this action (maps to 409)."""


# --- candidates ------------------------------------------------------------------------------

STRONG = {
    IdentifierKind.MAC: "MAC address",
    IdentifierKind.SERIAL: "serial number",
    IdentifierKind.CLOUD_ID: "cloud instance ID",
}
NAMES = {
    IdentifierKind.FQDN: "FQDN",
    IdentifierKind.HOSTNAME: "hostname",
    IdentifierKind.NETBIOS: "NetBIOS name",
}
ADDRESSES = {IdentifierKind.IPV4: "IPv4 address", IdentifierKind.IPV6: "IPv6 address"}
LABELS = {**STRONG, **NAMES, **ADDRESSES}
PLURAL = {IdentifierKind.MAC: "MAC addresses", IdentifierKind.FQDN: "FQDNs"}
# Types that say nothing about what a device is, so a difference is not a conflict.
_VAGUE_TYPES = {"unknown", "other", "host", ""}
_RANK = {Confidence.LOW: 1, Confidence.MODERATE: 2, Confidence.HIGH: 3}


@dataclass
class Evidence:
    kind: str
    detail: str
    a_values: list[str] = field(default_factory=list)
    b_values: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass
class Candidate:
    asset_a: Asset
    asset_b: Asset
    confidence: Confidence
    ip_only: bool
    supporting: list[Evidence]
    conflicting: list[Evidence]
    rationale: str
    decision: ResolutionDecision | None = None


def ordered(a: uuid.UUID, b: uuid.UUID) -> tuple[uuid.UUID, uuid.UUID]:
    return (a, b) if a < b else (b, a)


def _source_label(ident: AssetIdentifier) -> str:
    kind = ident.source_kind.value.replace("_", " ")
    return f"{kind}: {ident.source_ref}" if ident.source_ref else kind


def _current(idents: Iterable[AssetIdentifier]) -> dict[IdentifierKind, list[AssetIdentifier]]:
    out: dict[IdentifierKind, list[AssetIdentifier]] = defaultdict(list)
    for i in idents:
        if i.valid_to is None:
            out[i.kind].append(i)
    return out


def _short(e: Evidence) -> str:
    text = e.detail.split(" (")[0]
    return text[:1].lower() + text[1:]


def evaluate(
    a: Asset,
    b: Asset,
    a_idents: Sequence[AssetIdentifier],
    b_idents: Sequence[AssetIdentifier],
) -> Candidate:
    """Weigh what two assets share and where they disagree. Only current identifiers count."""
    ca, cb = _current(a_idents), _current(b_idents)
    supporting: list[Evidence] = []
    conflicting: list[Evidence] = []
    for kind, label in LABELS.items():
        va = {i.value: i for i in ca.get(kind, [])}
        vb = {i.value: i for i in cb.get(kind, [])}
        shared = sorted(va.keys() & vb.keys())
        if shared:
            sources = sorted(
                {_source_label(va[v]) for v in shared} | {_source_label(vb[v]) for v in shared}
            )
            detail = f"Same {label}"
            if kind in ADDRESSES:
                detail += " (addresses are reassigned and shared, so this alone is weak)"
            supporting.append(Evidence(kind.value, detail, shared, shared, sources))
        elif va and vb and kind not in ADDRESSES:
            note = f"Different {PLURAL.get(kind, label + 's')}"
            if kind == IdentifierKind.MAC:
                note += " (could also be a second interface)"
            conflicting.append(Evidence(kind.value, note, sorted(va), sorted(vb)))
    if a.name.strip().lower() == b.name.strip().lower():
        supporting.append(Evidence("name", "Same asset name", [a.name], [b.name]))
    ta, tb = a.asset_type.lower(), b.asset_type.lower()
    if ta != tb and ta not in _VAGUE_TYPES and tb not in _VAGUE_TYPES:
        conflicting.append(Evidence("asset_type", "Different asset types", [ta], [tb]))

    kinds = {e.kind for e in supporting}
    strong = kinds & {k.value for k in STRONG}
    named = kinds & ({k.value for k in NAMES} | {"name"})
    ip_only = bool(kinds) and kinds <= {k.value for k in ADDRESSES}
    if strong:
        confidence = Confidence.HIGH if not conflicting else Confidence.MODERATE
    elif named:
        confidence = Confidence.MODERATE if not conflicting else Confidence.LOW
    else:
        confidence = Confidence.LOW

    parts = []
    if supporting:
        parts.append("Shared: " + ", ".join(_short(e) for e in supporting))
    if conflicting:
        parts.append("Against: " + ", ".join(_short(e) for e in conflicting))
    if ip_only:
        parts.append("Only an IP address is shared, so check other evidence before merging")
    if not supporting:
        parts.append("Nothing current is shared")
    return Candidate(a, b, confidence, ip_only, supporting, conflicting, ". ".join(parts) + ".")


def _identifiers_for(
    db: Session, asset_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[AssetIdentifier]]:
    ids = list(set(asset_ids))
    out: dict[uuid.UUID, list[AssetIdentifier]] = defaultdict(list)
    if ids:
        for ident in db.scalars(select(AssetIdentifier).where(AssetIdentifier.asset_id.in_(ids))):
            out[ident.asset_id].append(ident)
    return out


def candidates(
    db: Session,
    workspace_id: uuid.UUID,
    *,
    include_dismissed: bool = False,
    include_ip_only: bool = True,
    asset_id: uuid.UUID | None = None,
    limit: int = 200,
) -> list[Candidate]:
    """Pairs of assets that share a current identifier or a name, strongest first."""
    i1, i2 = aliased(AssetIdentifier), aliased(AssetIdentifier)
    kinds = list(LABELS)
    shared_ident = (
        select(i1.asset_id, i2.asset_id)
        .join(
            i2,
            (i2.workspace_id == i1.workspace_id)
            & (i2.kind == i1.kind)
            & (i2.value == i1.value)
            & (i2.asset_id > i1.asset_id),
        )
        .where(
            i1.workspace_id == workspace_id,
            i1.kind.in_(kinds),
            i1.valid_to.is_(None),
            i2.valid_to.is_(None),
        )
        .distinct()
        .limit(20_000)
    )
    a1, a2 = aliased(Asset), aliased(Asset)
    shared_name = (
        select(a1.id, a2.id)
        .join(
            a2,
            (a2.workspace_id == a1.workspace_id)
            & (func.lower(func.trim(a2.name)) == func.lower(func.trim(a1.name)))
            & (a2.id > a1.id),
        )
        .where(a1.workspace_id == workspace_id)
        .limit(20_000)
    )
    pairs: set[tuple[uuid.UUID, uuid.UUID]] = set()
    for stmt in (shared_ident, shared_name):
        pairs |= {(row[0], row[1]) for row in db.execute(stmt).all()}
    if asset_id is not None:
        pairs = {p for p in pairs if asset_id in p}
    if not pairs:
        return []
    involved = {x for p in pairs for x in p}
    assets = {
        a.id: a
        for a in db.scalars(
            select(Asset).where(Asset.workspace_id == workspace_id, Asset.id.in_(involved))
        )
    }
    idents = _identifiers_for(db, assets)
    decisions = {
        (d.asset_a_id, d.asset_b_id): d
        for d in db.scalars(
            select(ResolutionDecision).where(ResolutionDecision.workspace_id == workspace_id)
        )
    }
    out = []
    for x, y in pairs:
        if x not in assets or y not in assets:
            continue
        decision = decisions.get(ordered(x, y))
        if decision is not None and not include_dismissed:
            continue
        cand = evaluate(assets[x], assets[y], idents[x], idents[y])
        if cand.ip_only and not include_ip_only:
            continue
        cand.decision = decision
        out.append(cand)
    out.sort(
        key=lambda c: (
            -_RANK[c.confidence],
            c.ip_only,
            -len(c.supporting),
            len(c.conflicting),
            c.asset_a.name.lower(),
            c.asset_b.name.lower(),
        )
    )
    return out[:limit]


def compare(db: Session, workspace_id: uuid.UUID, a_id: uuid.UUID, b_id: uuid.UUID) -> Candidate:
    a, b = get_asset(db, workspace_id, a_id), get_asset(db, workspace_id, b_id)
    if a.id == b.id:
        raise ResolutionError("Pick two different assets.")
    idents = _identifiers_for(db, [a.id, b.id])
    cand = evaluate(a, b, idents[a.id], idents[b.id])
    x, y = ordered(a.id, b.id)
    cand.decision = db.scalar(
        select(ResolutionDecision).where(
            ResolutionDecision.asset_a_id == x, ResolutionDecision.asset_b_id == y
        )
    )
    return cand


# --- decisions -------------------------------------------------------------------------------


def dismiss(
    db: Session,
    workspace_id: uuid.UUID,
    a_id: uuid.UUID,
    b_id: uuid.UUID,
    reason: str,
    actor_id: uuid.UUID,
) -> ResolutionDecision:
    a, b = get_asset(db, workspace_id, a_id), get_asset(db, workspace_id, b_id)
    if a.id == b.id:
        raise ResolutionError("Pick two different assets.")
    x, y = ordered(a.id, b.id)
    existing = db.scalar(
        select(ResolutionDecision).where(
            ResolutionDecision.asset_a_id == x, ResolutionDecision.asset_b_id == y
        )
    )
    if existing is not None:
        raise ResolutionConflictError("These assets are already marked as not the same.")
    decision = ResolutionDecision(
        workspace_id=workspace_id, asset_a_id=x, asset_b_id=y, reason=reason, created_by=actor_id
    )
    db.add(decision)
    db.flush()
    return decision


# --- helpers ---------------------------------------------------------------------------------


def get_asset(db: Session, workspace_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != workspace_id:
        raise LookupError("Asset not found.")
    return asset


def restore(model: type[Base], snap: dict[str, Any]) -> Base:
    """Rebuild an ORM object from audit.snapshot() output, converting JSON values back."""
    values: dict[str, Any] = {}
    for attr in inspect(model).column_attrs:
        if attr.key not in snap:
            continue
        value = snap[attr.key]
        col_type = attr.columns[0].type
        if value is not None:
            if isinstance(col_type, UUID):
                value = uuid.UUID(value)
            elif isinstance(col_type, DateTime):
                value = datetime.fromisoformat(value)
            elif isinstance(col_type, Enum) and col_type.enum_class is not None:
                enum_cls: type[enum.Enum] = col_type.enum_class
                value = enum_cls(value)
        values[attr.key] = value
    return model(**values)


def _ids(rows: Iterable[Any]) -> list[str]:
    return [str(r) for r in rows]


def _uuids(values: Iterable[str]) -> list[uuid.UUID]:
    return [uuid.UUID(v) for v in values]


def _touch(asset: Asset, actor_id: uuid.UUID) -> None:
    asset.version += 1
    asset.updated_at = datetime.now(UTC)
    asset.updated_by = actor_id


# --- merge -----------------------------------------------------------------------------------


def merge(
    db: Session,
    workspace_id: uuid.UUID,
    source_id: uuid.UUID,
    target_id: uuid.UUID,
    reason: str,
    actor_id: uuid.UUID,
) -> ResolutionAction:
    """Fold source into target. Target keeps its own attributes; source is kept as a snapshot."""
    source = get_asset(db, workspace_id, source_id)
    target = get_asset(db, workspace_id, target_id)
    if source.id == target.id:
        raise ResolutionError("An asset cannot be merged into itself.")
    s, t = source.id, target.id

    ident_ids = list(db.scalars(select(AssetIdentifier.id).where(AssetIdentifier.asset_id == s)))

    rels = list(
        db.scalars(
            select(Relationship).where(
                (Relationship.source_asset_id == s) | (Relationship.target_asset_id == s)
            )
        )
    )
    rel_removed, rel_moved = [], []
    for rel in rels:
        ends = {rel.source_asset_id, rel.target_asset_id}
        if t in ends:
            # Would become a loop from the merged asset to itself.
            rel_removed.append(audit.snapshot(rel))
        else:
            rel_moved.append(
                {
                    "id": str(rel.id),
                    "source": rel.source_asset_id == s,
                    "target": rel.target_asset_id == s,
                }
            )

    target_maps = set(db.scalars(select(MapNode.map_id).where(MapNode.asset_id == t)))
    nodes_moved, nodes_removed = [], []
    for node in db.scalars(select(MapNode).where(MapNode.asset_id == s)):
        if node.map_id in target_maps:
            nodes_removed.append(audit.snapshot(node))
        else:
            nodes_moved.append(str(node.id))

    source_segments = set(
        db.scalars(select(AssetSegment.segment_id).where(AssetSegment.asset_id == s))
    )
    target_segments = set(
        db.scalars(select(AssetSegment.segment_id).where(AssetSegment.asset_id == t))
    )
    segments_added = sorted(source_segments - target_segments, key=str)

    tags_added = [tag for tag in source.tags if tag not in target.tags]

    host_obs = list(db.scalars(select(HostObservation.id).where(HostObservation.asset_id == s)))
    host_sugg = list(
        db.scalars(select(HostObservation.id).where(HostObservation.suggested_asset_id == s))
    )
    svc_obs = list(
        db.scalars(select(ServiceObservation.id).where(ServiceObservation.asset_id == s))
    )
    notes = list(db.scalars(select(AssetNote.id).where(AssetNote.asset_id == s)))
    hops_from = list(
        db.scalars(select(AdversaryPathHop.id).where(AdversaryPathHop.source_asset_id == s))
    )
    hops_to = list(
        db.scalars(select(AdversaryPathHop.id).where(AdversaryPathHop.target_asset_id == s))
    )
    decisions = [
        audit.snapshot(d)
        for d in db.scalars(
            select(ResolutionDecision).where(
                (ResolutionDecision.asset_a_id == s) | (ResolutionDecision.asset_b_id == s)
            )
        )
    ]

    details: dict[str, Any] = {
        "source": audit.snapshot(source),
        "source_segments": _ids(sorted(source_segments, key=str)),
        "identifiers": _ids(ident_ids),
        "relationships_moved": rel_moved,
        "relationships_removed": rel_removed,
        "map_nodes_moved": nodes_moved,
        "map_nodes_removed": nodes_removed,
        "segments_added": _ids(segments_added),
        "tags_added": tags_added,
        "host_observations": _ids(host_obs),
        "host_suggestions": _ids(host_sugg),
        "service_observations": _ids(svc_obs),
        "notes": _ids(notes),
        "path_hops_from": _ids(hops_from),
        "path_hops_to": _ids(hops_to),
        "decisions": decisions,
    }

    if ident_ids:
        db.execute(
            update(AssetIdentifier).where(AssetIdentifier.id.in_(ident_ids)).values(asset_id=t)
        )
    for snap in rel_removed:
        db.delete(db.get(Relationship, uuid.UUID(snap["id"])))
    removed_ids = {snap["id"] for snap in rel_removed}
    for rel in rels:
        if str(rel.id) in removed_ids:
            continue
        if rel.source_asset_id == s:
            rel.source_asset_id = t
        if rel.target_asset_id == s:
            rel.target_asset_id = t
    for snap in nodes_removed:
        db.delete(db.get(MapNode, uuid.UUID(snap["id"])))
    db.flush()
    if nodes_moved:
        db.execute(update(MapNode).where(MapNode.id.in_(_uuids(nodes_moved))).values(asset_id=t))
    for seg_id in segments_added:
        db.add(AssetSegment(asset_id=t, segment_id=seg_id, workspace_id=workspace_id))
    if host_obs:
        db.execute(
            update(HostObservation).where(HostObservation.id.in_(host_obs)).values(asset_id=t)
        )
    if host_sugg:
        db.execute(
            update(HostObservation)
            .where(HostObservation.id.in_(host_sugg))
            .values(suggested_asset_id=t)
        )
    if svc_obs:
        db.execute(
            update(ServiceObservation).where(ServiceObservation.id.in_(svc_obs)).values(asset_id=t)
        )
    if notes:
        db.execute(update(AssetNote).where(AssetNote.id.in_(notes)).values(asset_id=t))
    # Adversary path hops follow the merge; a hop between the two merged assets becomes a hop
    # from the kept asset to itself, which undo restores.
    if hops_from:
        db.execute(
            update(AdversaryPathHop)
            .where(AdversaryPathHop.id.in_(hops_from))
            .values(source_asset_id=t)
        )
    if hops_to:
        db.execute(
            update(AdversaryPathHop)
            .where(AdversaryPathHop.id.in_(hops_to))
            .values(target_asset_id=t)
        )
    if tags_added:
        target.tags = [*target.tags, *tags_added]
    _touch(target, actor_id)

    action = ResolutionAction(
        workspace_id=workspace_id,
        kind=ResolutionKind.MERGE,
        source_asset_id=s,
        target_asset_id=t,
        source_name=source.name,
        target_name=target.name,
        reason=reason,
        details=details,
        created_by=actor_id,
    )
    db.add(action)
    db.flush()
    # Everything that pointed at the source has moved; remaining rows (segment links and
    # decisions) are recorded above and go with it.
    db.delete(source)
    db.flush()
    return action


def _undo_merge(db: Session, action: ResolutionAction, actor_id: uuid.UUID) -> dict[str, list[str]]:
    d = action.details
    s, t = action.source_asset_id, action.target_asset_id
    target = db.get(Asset, t)
    if target is None:
        raise ResolutionConflictError(
            f"The kept asset ({action.target_name}) no longer exists, because it was merged or "
            "deleted later. Undo that first."
        )
    if db.get(Asset, s) is not None:
        raise ResolutionConflictError("The merged asset already exists again.")
    skipped: dict[str, list[str]] = defaultdict(list)

    source = restore(Asset, d["source"])
    db.add(source)
    db.flush()

    def move_back(model: Any, column: str, ids: list[str], label: str) -> None:
        if not ids:
            return
        col = getattr(model, column)
        moved = set(
            db.scalars(
                update(model)
                .where(model.id.in_(_uuids(ids)), col == t)
                .values({column: s})
                .returning(model.id)
            )
        )
        skipped[label].extend(i for i in ids if uuid.UUID(i) not in moved)

    move_back(AssetIdentifier, "asset_id", d["identifiers"], "identifiers")
    move_back(MapNode, "asset_id", d["map_nodes_moved"], "map_nodes")
    move_back(HostObservation, "asset_id", d["host_observations"], "host_observations")
    move_back(HostObservation, "suggested_asset_id", d["host_suggestions"], "host_suggestions")
    move_back(ServiceObservation, "asset_id", d["service_observations"], "service_observations")
    move_back(AssetNote, "asset_id", d.get("notes", []), "notes")
    move_back(AdversaryPathHop, "source_asset_id", d.get("path_hops_from", []), "path_hops")
    move_back(AdversaryPathHop, "target_asset_id", d.get("path_hops_to", []), "path_hops")

    for entry in d["relationships_moved"]:
        rel = db.get(Relationship, uuid.UUID(entry["id"]))
        if rel is None or t not in {rel.source_asset_id, rel.target_asset_id}:
            skipped["relationships"].append(entry["id"])
            continue
        if entry["source"] and rel.source_asset_id == t:
            rel.source_asset_id = s
        if entry["target"] and rel.target_asset_id == t:
            rel.target_asset_id = s

    for snap in d["relationships_removed"]:
        rel_id = uuid.UUID(snap["id"])
        ends = {uuid.UUID(snap["source_asset_id"]), uuid.UUID(snap["target_asset_id"])}
        if db.get(Relationship, rel_id) is not None or not all(db.get(Asset, e) for e in ends):
            skipped["relationships"].append(snap["id"])
            continue
        db.add(restore(Relationship, snap))

    for snap in d["map_nodes_removed"]:
        taken = db.scalar(
            select(MapNode.id).where(
                MapNode.map_id == uuid.UUID(snap["map_id"]), MapNode.asset_id == s
            )
        )
        if taken is not None or db.get(MapNode, uuid.UUID(snap["id"])) is not None:
            skipped["map_nodes"].append(snap["id"])
            continue
        db.add(restore(MapNode, snap))

    existing_segments = (
        set(db.scalars(select(Segment.id).where(Segment.id.in_(_uuids(d["source_segments"])))))
        if d["source_segments"]
        else set()
    )
    for seg in _uuids(d["source_segments"]):
        if seg in existing_segments:
            db.add(AssetSegment(asset_id=s, segment_id=seg, workspace_id=action.workspace_id))
    if d["segments_added"]:
        for row in db.scalars(
            select(AssetSegment).where(
                AssetSegment.asset_id == t,
                AssetSegment.segment_id.in_(_uuids(d["segments_added"])),
            )
        ):
            db.delete(row)

    if d["tags_added"]:
        target.tags = [tag for tag in target.tags if tag not in d["tags_added"]]

    db.flush()
    for snap in d["decisions"]:
        other = {uuid.UUID(snap["asset_a_id"]), uuid.UUID(snap["asset_b_id"])} - {s}
        if not all(db.get(Asset, o) for o in other):
            skipped["decisions"].append(snap["id"])
            continue
        if db.get(ResolutionDecision, uuid.UUID(snap["id"])) is None:
            db.add(restore(ResolutionDecision, snap))

    _touch(target, actor_id)
    return {k: v for k, v in skipped.items() if v}


# --- split -----------------------------------------------------------------------------------


def split(
    db: Session,
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    *,
    name: str,
    asset_type: str | None,
    identifier_ids: Sequence[uuid.UUID],
    host_observation_ids: Sequence[uuid.UUID],
    reason: str,
    actor_id: uuid.UUID,
) -> tuple[ResolutionAction, Asset]:
    """Move chosen identifiers and observations off an asset onto a new one."""
    original = get_asset(db, workspace_id, asset_id)
    ident_ids = list(dict.fromkeys(identifier_ids))
    obs_ids = list(dict.fromkeys(host_observation_ids))
    if not ident_ids and not obs_ids:
        raise ResolutionError("Choose at least one identifier or observation to split off.")
    owned_idents = (
        set(
            db.scalars(
                select(AssetIdentifier.id).where(
                    AssetIdentifier.asset_id == original.id, AssetIdentifier.id.in_(ident_ids)
                )
            )
        )
        if ident_ids
        else set()
    )
    if missing := [i for i in ident_ids if i not in owned_idents]:
        raise ResolutionError(f"Identifier {missing[0]} does not belong to this asset.")
    owned_obs = (
        set(
            db.scalars(
                select(HostObservation.id).where(
                    HostObservation.asset_id == original.id, HostObservation.id.in_(obs_ids)
                )
            )
        )
        if obs_ids
        else set()
    )
    if missing := [i for i in obs_ids if i not in owned_obs]:
        raise ResolutionError(f"Observation {missing[0]} is not linked to this asset.")

    new = Asset(
        workspace_id=workspace_id,
        name=name,
        asset_type=asset_type or original.asset_type,
        source_kind=SourceKind.ANALYST_ASSERTION,
        description=f"Split from {original.name}.",
        created_by=actor_id,
        updated_by=actor_id,
    )
    db.add(new)
    db.flush()
    svc_ids: list[uuid.UUID] = []
    if ident_ids:
        db.execute(
            update(AssetIdentifier).where(AssetIdentifier.id.in_(ident_ids)).values(asset_id=new.id)
        )
    if obs_ids:
        db.execute(
            update(HostObservation).where(HostObservation.id.in_(obs_ids)).values(asset_id=new.id)
        )
        svc_ids = list(
            db.scalars(
                update(ServiceObservation)
                .where(
                    ServiceObservation.host_observation_id.in_(obs_ids),
                    ServiceObservation.asset_id == original.id,
                )
                .values(asset_id=new.id)
                .returning(ServiceObservation.id)
            )
        )
    _touch(original, actor_id)
    action = ResolutionAction(
        workspace_id=workspace_id,
        kind=ResolutionKind.SPLIT,
        source_asset_id=original.id,
        target_asset_id=new.id,
        source_name=original.name,
        target_name=new.name,
        reason=reason,
        details={
            "identifiers": _ids(ident_ids),
            "host_observations": _ids(obs_ids),
            "service_observations": _ids(svc_ids),
            "new_asset": audit.snapshot(new),
        },
        created_by=actor_id,
    )
    db.add(action)
    db.flush()
    return action, new


def _undo_split(db: Session, action: ResolutionAction, actor_id: uuid.UUID) -> dict[str, list[str]]:
    d = action.details
    original = db.get(Asset, action.source_asset_id)
    new = db.get(Asset, action.target_asset_id)
    if original is None:
        raise ResolutionConflictError(
            f"The original asset ({action.source_name}) no longer exists. Undo the later change "
            "first."
        )
    if new is None:
        raise ResolutionConflictError(
            f"The split-off asset ({action.target_name}) no longer exists, because it was merged "
            "or deleted later. Undo that first."
        )
    n = new.id
    extra_idents = db.scalar(
        select(func.count())
        .select_from(AssetIdentifier)
        .where(AssetIdentifier.asset_id == n, AssetIdentifier.id.not_in(_uuids(d["identifiers"])))
    )
    extra_obs = db.scalar(
        select(func.count())
        .select_from(HostObservation)
        .where(
            HostObservation.asset_id == n,
            HostObservation.id.not_in(_uuids(d["host_observations"])),
        )
    )
    other_refs = sum(
        db.scalar(select(func.count()).select_from(model).where(cond)) or 0
        for model, cond in (
            (
                Relationship,
                (Relationship.source_asset_id == n) | (Relationship.target_asset_id == n),
            ),
            (MapNode, MapNode.asset_id == n),
            (AssetSegment, AssetSegment.asset_id == n),
            (
                AdversaryPathHop,
                (AdversaryPathHop.source_asset_id == n) | (AdversaryPathHop.target_asset_id == n),
            ),
        )
    )
    if extra_idents or extra_obs or other_refs:
        raise ResolutionConflictError(
            f"{new.name} has gained identifiers, observations, relationships, segments, map "
            "positions or adversary path hops since the split. "
            f"Merge it into {original.name} instead."
        )
    o = original.id
    db.execute(update(AssetIdentifier).where(AssetIdentifier.asset_id == n).values(asset_id=o))
    db.execute(update(HostObservation).where(HostObservation.asset_id == n).values(asset_id=o))
    db.execute(
        update(HostObservation)
        .where(HostObservation.suggested_asset_id == n)
        .values(suggested_asset_id=o)
    )
    db.execute(
        update(ServiceObservation).where(ServiceObservation.asset_id == n).values(asset_id=o)
    )
    db.flush()
    db.delete(new)
    _touch(original, actor_id)
    return {}


# --- undo and history ------------------------------------------------------------------------


def undo(
    db: Session, workspace_id: uuid.UUID, action_id: uuid.UUID, actor_id: uuid.UUID
) -> tuple[ResolutionAction, dict[str, list[str]]]:
    action = db.get(ResolutionAction, action_id)
    if action is None or action.workspace_id != workspace_id:
        raise LookupError("Resolution action not found.")
    if action.undone_at is not None:
        raise ResolutionConflictError("This action was already undone.")
    if action.kind == ResolutionKind.MERGE:
        skipped = _undo_merge(db, action, actor_id)
    else:
        skipped = _undo_split(db, action, actor_id)
    action.undone_at = datetime.now(UTC)
    action.undone_by = actor_id
    db.flush()
    return action, skipped


def history(
    db: Session, workspace_id: uuid.UUID, asset_id: uuid.UUID | None = None, limit: int = 200
) -> list[ResolutionAction]:
    query = select(ResolutionAction).where(ResolutionAction.workspace_id == workspace_id)
    if asset_id is not None:
        query = query.where(
            (ResolutionAction.source_asset_id == asset_id)
            | (ResolutionAction.target_asset_id == asset_id)
        )
    return list(db.scalars(query.order_by(ResolutionAction.created_at.desc()).limit(limit)))
