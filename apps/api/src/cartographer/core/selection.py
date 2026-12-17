"""Facts about a selection on the map, for the AI explanation. Plain sentences built from stored
records, each later numbered so the answer can cite them. Values from evidence stay untrusted:
they are only ever placed inside the JSON the model reads."""

import uuid
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.core import detections
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    Finding,
    IdentifierKind,
    InvestigationLink,
    Relationship,
)

MAX_PAIRS = 20
MAX_HITS = 15
MAX_BLAST_EDGES = 25


def _w(s: Any) -> str:
    return str(getattr(s, "value", s)).replace("_", " ")


def facts(
    db: Session,
    ws: uuid.UUID,
    asset_ids: list[uuid.UUID],
    relationship_ids: list[uuid.UUID],
    start: datetime,
    end: datetime,
    radius: dict[str, Any] | None = None,
) -> tuple[list[str], list[uuid.UUID]]:
    """The facts, and the asset IDs they cover (the selection plus relationship ends)."""
    rels = list(
        db.scalars(
            select(Relationship).where(
                Relationship.workspace_id == ws, Relationship.id.in_(relationship_ids)
            )
        )
    )
    ids = set(asset_ids) | {r.source_asset_id for r in rels} | {r.target_asset_id for r in rels}
    assets = {
        a.id: a
        for a in db.scalars(select(Asset).where(Asset.workspace_id == ws, Asset.id.in_(ids)))
    }
    out: list[str] = []
    idents = db.execute(
        select(AssetIdentifier.asset_id, AssetIdentifier.kind, AssetIdentifier.value).where(
            AssetIdentifier.workspace_id == ws,
            AssetIdentifier.asset_id.in_(list(assets)),
            AssetIdentifier.valid_to.is_(None),
        )
    ).all()
    addr: dict[str, uuid.UUID] = {}
    names: dict[uuid.UUID, list[str]] = {}
    for aid, kind, value in idents:
        if kind in (IdentifierKind.IPV4, IdentifierKind.IPV6):
            addr[value] = aid
        names.setdefault(aid, []).append(f"{_w(kind)} {value}")
    for a in sorted(assets.values(), key=lambda a: a.name):
        out.append(
            f"Asset {a.name}: type {_w(a.asset_type)}, compromise assessment "
            f"{_w(a.assessment_state)}, criticality {_w(a.criticality)}, recorded as "
            f"{_w(a.source_kind)}. Identifiers: {', '.join(sorted(names.get(a.id, []))) or 'none'}."
        )

    name = {a.id: a.name for a in assets.values()}
    among = list(
        db.scalars(
            select(Relationship).where(
                Relationship.workspace_id == ws,
                Relationship.source_asset_id.in_(list(assets)),
                Relationship.target_asset_id.in_(list(assets)),
            )
        )
    )
    for r in {r.id: r for r in rels + among}.values():
        on_port = f" on {r.protocol or 'port'} {r.port}" if r.port else ""
        out.append(
            f"Relationship: {name.get(r.source_asset_id, '?')} {_w(r.rel_type)} "
            f"{name.get(r.target_asset_id, '?')}{on_port}; verification {_w(r.verification)}, "
            f"confidence {_w(r.confidence)}."
        )

    if addr:
        pairs = db.execute(
            select(Conversation.orig_h, Conversation.resp_h, Conversation.resp_p,
                   Conversation.service, func.sum(Conversation.record_count),
                   func.max(Conversation.ts))
            .where(Conversation.workspace_id == ws, Conversation.ts >= start,
                   Conversation.ts < end,
                   or_(Conversation.orig_h.in_(list(addr)), Conversation.resp_h.in_(list(addr))))
            .group_by(Conversation.orig_h, Conversation.resp_h, Conversation.resp_p,
                      Conversation.service)
            .order_by(func.sum(Conversation.record_count).desc())
            .limit(MAX_PAIRS)
        ).all()  # fmt: skip
        for orig, resp, port, svc, n, last in pairs:
            src = name.get(addr[orig], orig) if orig in addr else orig
            dst = name.get(addr[resp], resp) if resp in addr else resp
            out.append(
                f"Observed connections: {src} ({orig}) to {dst} ({resp}) port {port}"
                f"{f' ({svc})' if svc else ''}, {int(n)} records, last at "
                f"{last:%Y-%m-%d %H:%M} UTC."
            )

    hits, _ = detections.run(db, ws, start, end, None)
    host_names = {
        v.split(" ", 1)[1].lower().split(".")[0]
        for vs in names.values()
        for v in vs
        if not v.startswith(("ipv4", "ipv6", "mac"))
    }
    mine = [
        h
        for h in hits
        if h.suppressed_by is None
        and (h.address in addr or (h.computer and h.computer.lower().split(".")[0] in host_names))
    ]
    by_rule = Counter(h.rule for h in mine)
    for h in mine[:MAX_HITS]:
        out.append(
            f"Detection match ({detections.RULES[h.rule].title}) at {h.ts:%Y-%m-%d %H:%M} UTC: "
            f"{h.summary}. A lead, not a verdict."
        )
    if len(mine) > MAX_HITS:
        out.append(
            f"{len(mine) - MAX_HITS} more detection matches on these assets: "
            + ", ".join(f"{detections.RULES[r].title} {n}" for r, n in by_rule.most_common())
            + "."
        )

    cited = db.execute(
        select(Finding.title, Finding.verification, Finding.severity, InvestigationLink.target_id)
        .join(InvestigationLink, InvestigationLink.source_id == Finding.id)
        .where(Finding.workspace_id == ws, InvestigationLink.source_type == "finding",
               InvestigationLink.target_type == "asset",
               InvestigationLink.target_id.in_(list(assets)))
    ).all()  # fmt: skip
    for title, verification, severity, target in cited:
        out.append(
            f"Finding citing {name.get(target, '?')}: {title} (verification {verification}, "
            f"severity {severity})."
        )

    if radius:
        reached = radius["assets"]
        by_hop = Counter(a["hop"] for a in reached if a["hop"] > 0)
        out.append(
            f"Blast radius computed from the selection, up to {radius['depth']} hops over "
            "answered admin-protocol connections, recorded relationships and shared accounts: "
            + (", ".join(f"{n} assets at hop {h}" for h, n in sorted(by_hop.items())) or "none")
            + ". This is potential reach from records, not observed movement."
        )
        rname = {str(a["id"]): a["name"] for a in reached}
        for a in reached:
            if a["hop"] > 0 and a["criticality"] in ("high", "critical"):
                out.append(
                    f"Reachable at hop {a['hop']}: {a['name']}, criticality {a['criticality']}."
                )
        for e in radius["edges"][:MAX_BLAST_EDGES]:
            out.append(
                f"Reach edge (hop {e['hop']}, {e['basis']}): {rname.get(str(e['source']), '?')} to "
                f"{rname.get(str(e['target']), '?')}, {e['detail']}"
                + (f", {e['count']} records" if e["kind"] != "relationship" else "")
                + "."
            )
    return out, sorted(assets)
