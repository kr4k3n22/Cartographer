"""Blast radius: which assets could be reached from a starting set, according to the records.

This is an inference built from three kinds of evidence, each kept apart and cited:

- ``admin``: observed connections from a reached asset's address to another asset's address on an
  administrative port (SSH, RDP, SMB, WinRM and so on) in the window, that were answered.
- ``relationship``: relationships an analyst or import recorded between assets.
- ``account``: an account seen in Sysmon records on a reached asset was also seen on another
  asset. Possible reuse of that account, not observed movement.

Reach is computed hop by hop from the starting assets. It describes paths the records show, not
what an attacker did, and every edge says which records it rests on.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.core.graph import Node, _Builder
from cartographer.core.hunting import ADMIN_PORTS
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EndpointEvent,
    IdentifierKind,
    Relationship,
    Verification,
)

MAX_DEPTH = 3
MAX_ASSETS = 300
EDGES_PER_HOP = 400
# Connection states where the responder never answered (Zeek conn_state).
UNANSWERED = ("S0", "REJ", "OTH")
# Built-in Windows service accounts run on every host; they say nothing about reuse.
SERVICE_ACCOUNTS = {
    "nt authority\\system",
    "nt authority\\local service",
    "nt authority\\network service",
    "system",
    "local service",
    "network service",
}


@dataclass
class Reach:
    seeds: list[uuid.UUID]
    hops: dict[uuid.UUID, int] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _addresses(db: Session, ws: uuid.UUID, ids: set[uuid.UUID]) -> dict[str, uuid.UUID]:
    rows = db.execute(
        select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
            AssetIdentifier.workspace_id == ws,
            AssetIdentifier.asset_id.in_(ids),
            AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
            AssetIdentifier.valid_to.is_(None),
        )
    ).all()
    return {v: a for v, a in rows}


def _names(db: Session, ws: uuid.UUID, ids: set[uuid.UUID]) -> dict[str, uuid.UUID]:
    """Host names (and their first label) of the given assets, lowercased."""
    out: dict[str, uuid.UUID] = {}
    for v, a in db.execute(
        select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
            AssetIdentifier.workspace_id == ws,
            AssetIdentifier.asset_id.in_(ids),
            AssetIdentifier.kind.in_(
                [IdentifierKind.HOSTNAME, IdentifierKind.FQDN, IdentifierKind.NETBIOS]
            ),
            AssetIdentifier.valid_to.is_(None),
        )
    ):
        out[v.lower()] = a
        out[v.lower().split(".")[0]] = a
    return out


def _ev(ids: Any) -> list[str]:
    return [str(i) for i in (ids or []) if i is not None][:3]


def compute(
    db: Session,
    ws: uuid.UUID,
    seeds: list[uuid.UUID],
    depth: int,
    start: datetime,
    end: datetime,
    kinds: set[str] | None = None,
) -> Reach:
    kinds = kinds or {"admin", "relationship", "account"}
    found = set(db.scalars(select(Asset.id).where(Asset.workspace_id == ws, Asset.id.in_(seeds))))
    reach = Reach(seeds=[s for s in seeds if s in found])
    reach.hops = {s: 0 for s in reach.seeds}
    frontier = set(reach.seeds)
    builder = _Builder(db, ws, Node("blast:", "asset", ""))
    unmapped: set[str] = set()

    for hop in range(1, min(depth, MAX_DEPTH) + 1):
        if not frontier or len(reach.hops) >= MAX_ASSETS:
            break
        new: set[uuid.UUID] = set()
        hop_edges: list[dict[str, Any]] = []

        def add(
            src: uuid.UUID,
            dst: uuid.UUID,
            edge: dict[str, Any],
            hop_edges: list[dict[str, Any]] = hop_edges,
            new: set[uuid.UUID] = new,
            hop: int = hop,
        ) -> None:
            if dst == src or len(hop_edges) >= EDGES_PER_HOP:
                return
            hop_edges.append({"source": str(src), "target": str(dst), "hop": hop, **edge})
            if dst not in reach.hops:
                new.add(dst)

        if "admin" in kinds:
            addr = _addresses(db, ws, frontier)
            if addr:
                rows = db.execute(
                    select(Conversation.orig_h, Conversation.resp_h, Conversation.resp_p,
                           func.sum(Conversation.record_count), func.min(Conversation.ts),
                           func.max(Conversation.ts),
                           func.array_agg(func.distinct(Conversation.evidence_id)))
                    .where(Conversation.workspace_id == ws, Conversation.ts >= start,
                           Conversation.ts < end, Conversation.orig_h.in_(list(addr)),
                           Conversation.resp_p.in_(list(ADMIN_PORTS)),
                           Conversation.conn_state.not_in(UNANSWERED))
                    .group_by(Conversation.orig_h, Conversation.resp_h, Conversation.resp_p)
                    .order_by(func.sum(Conversation.record_count).desc())
                    .limit(EDGES_PER_HOP)
                ).all()  # fmt: skip
                owners = builder.assets_for_ips({r[1] for r in rows})
                for orig, resp, port, n, first, last, ev in rows:
                    targets = owners.get(resp, [])
                    if len(targets) != 1:
                        unmapped.add(resp)
                        continue
                    add(
                        addr[orig],
                        targets[0],
                        {
                            "kind": "admin",
                            "basis": "observed",
                            "detail": f"{ADMIN_PORTS[port][0]} ({port}) from {orig} to {resp}",
                            "technique": ADMIN_PORTS[port][1],
                            "count": int(n or 0),
                            "first_seen": first,
                            "last_seen": last,
                            "evidence_ids": _ev(ev),
                        },
                    )

        if "relationship" in kinds:
            for r in db.scalars(
                select(Relationship).where(
                    Relationship.workspace_id == ws,
                    or_(
                        Relationship.source_asset_id.in_(frontier),
                        Relationship.target_asset_id.in_(frontier),
                    ),
                )
            ):
                src, dst = (
                    (r.source_asset_id, r.target_asset_id)
                    if r.source_asset_id in frontier
                    else (r.target_asset_id, r.source_asset_id)
                )
                observed = r.verification in (Verification.OBSERVED, Verification.CONFIRMED)
                add(
                    src,
                    dst,
                    {
                        "kind": "relationship",
                        "basis": "observed" if observed else "asserted",
                        "detail": r.rel_type.replace("_", " ")
                        + (f" ({r.protocol} {r.port})" if r.port else ""),
                        "technique": "",
                        "count": 1,
                        "first_seen": None,
                        "last_seen": None,
                        "evidence_ids": [],
                        "relationship_id": str(r.id),
                    },
                )

        if "account" in kinds:
            names = _names(db, ws, frontier)
            if names:
                computer = func.lower(EndpointEvent.computer)
                user = func.lower(EndpointEvent.user_name)
                on_frontier = or_(
                    computer.in_(list(names)), func.split_part(computer, ".", 1).in_(list(names))
                )
                accounts = {
                    (u, c)
                    for u, c in db.execute(
                        select(user, computer)
                        .where(
                            EndpointEvent.workspace_id == ws,
                            on_frontier,
                            user != "",
                            EndpointEvent.ts >= start,
                            EndpointEvent.ts < end,
                        )
                        .distinct()
                    )
                    if u not in SERVICE_ACCOUNTS and not u.endswith("$")
                }
                by_account: dict[str, set[uuid.UUID]] = {}
                for u, c in accounts:
                    owner = names.get(c) or names.get(c.split(".")[0])
                    if owner:
                        by_account.setdefault(u, set()).add(owner)
                if by_account:
                    seen_elsewhere = db.execute(
                        select(user, computer, func.count(), func.max(EndpointEvent.ts),
                               func.array_agg(func.distinct(EndpointEvent.evidence_id)))
                        .where(EndpointEvent.workspace_id == ws, user.in_(list(by_account)),
                               ~on_frontier, EndpointEvent.ts >= start, EndpointEvent.ts < end)
                        .group_by(user, computer)
                        .limit(EDGES_PER_HOP)
                    ).all()  # fmt: skip
                    hosts = builder.assets_for_hosts({r[1] for r in seen_elsewhere})
                    for u, c, n, last, ev in seen_elsewhere:
                        target = hosts.get(c)
                        if target is None:
                            continue
                        for src in sorted(by_account[u]):
                            add(
                                src,
                                target,
                                {
                                    "kind": "account",
                                    "basis": "inferred",
                                    "detail": f"account {u} also seen on {c}",
                                    "technique": "T1078",
                                    "count": int(n),
                                    "first_seen": None,
                                    "last_seen": last,
                                    "evidence_ids": _ev(ev),
                                },
                            )

        room = MAX_ASSETS - len(reach.hops)
        for a in sorted(new)[:room]:
            reach.hops[a] = hop
        if len(new) > room:
            reach.notes.append(f"Stopped at {MAX_ASSETS} assets.")
        reach.edges.extend(e for e in hop_edges if uuid.UUID(e["target"]) in reach.hops)
        frontier = {a for a in new if a in reach.hops}

    if unmapped:
        reach.notes.append(
            f"{len(unmapped)} destination addresses on admin ports belong to no single asset "
            "and are left out."
        )
    return reach
