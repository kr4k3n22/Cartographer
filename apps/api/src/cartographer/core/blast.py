"""Blast radius: which assets could be reached from a starting set, according to the records.

This is an inference built from three kinds of evidence, each kept apart and cited:

- ``admin``: observed connections from a reached asset's address to another asset's address on an
  administrative port (SSH, RDP, SMB, WinRM and so on) in the window, that were answered.
- ``relationship``: relationships an analyst or import recorded between assets.
- ``account``: an account seen in Sysmon records on a reached asset was also seen on another
  asset. Possible reuse of that account, not observed movement.
- ``directory``: an account with a session or processes on a reached asset holds a right on
  another computer in directory collector output (BloodHound): local admin, remote desktop,
  PowerShell remoting or DCOM, directly or through a group. Potential access, not use.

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
from cartographer.core.identity import RIGHT_TEXT, RIGHTS, split_name
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EndpointEvent,
    IdentifierKind,
    IdentityEdge,
    IdentityObject,
    Relationship,
    Verification,
)

KINDS = ("admin", "relationship", "account", "directory")
# The technique a directory right gives the holder, for the first step it enables.
RIGHT_TECHNIQUE = {
    "AdminTo": "T1021.002",
    "CanRDP": "T1021.001",
    "CanPSRemote": "T1021.006",
    "ExecuteDCOM": "T1021.003",
}
MAX_GROUP_DEPTH = 10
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
    kinds = kinds or set(KINDS)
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
                                    "account": u,
                                    "count": int(n),
                                    "first_seen": None,
                                    "last_seen": last,
                                    "evidence_ids": _ev(ev),
                                },
                            )

        if "directory" in kinds:
            for src, dst, edge in _directory(db, ws, frontier, builder, start, end):
                add(src, dst, edge)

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


def _directory(
    db: Session,
    ws: uuid.UUID,
    frontier: set[uuid.UUID],
    builder: _Builder,
    start: datetime,
    end: datetime,
) -> list[tuple[uuid.UUID, uuid.UUID, dict[str, Any]]]:
    """Rights on other computers held by accounts present on the frontier, from BloodHound.

    An account is present on a host when the collector saw a session there or Sysmon saw it
    run processes there in the window. Its rights, held directly or through groups, point at
    computers that are resolved to assets by name."""
    objects = {
        o.sid: o
        for o in db.scalars(select(IdentityObject).where(IdentityObject.workspace_id == ws))
    }
    if not objects:
        return []
    edges = list(db.scalars(select(IdentityEdge).where(IdentityEdge.workspace_id == ws)))
    computers = {sid: o.name.lower() for sid, o in objects.items() if o.object_type == "computer"}
    names = _names(db, ws, frontier)

    def on_frontier(name: str) -> uuid.UUID | None:
        return names.get(name) or names.get(name.split(".")[0])

    users_by_key: dict[str, str] = {}
    for sid, o in objects.items():
        if o.object_type != "user":
            continue
        raw = o.name if "@" in o.name or not (o.sam and o.domain) else f"{o.sam}@{o.domain}"
        parts = split_name(raw)
        if parts:
            users_by_key[f"{parts[1]}\\{parts[0]}" if parts[1] else parts[0]] = sid

    # (user SID, frontier asset) -> how the account was seen there, and the records.
    present: dict[tuple[str, uuid.UUID], tuple[str, list[str]]] = {}
    for e in edges:
        if e.kind == "HasSession" and e.source_sid in computers and e.target_sid in objects:
            host = on_frontier(computers[e.source_sid])
            if host is not None:
                present.setdefault((e.target_sid, host), ("session seen by the collector", []))[
                    1
                ].append(str(e.evidence_id))
    if names:
        computer = func.lower(EndpointEvent.computer)
        for raw, c, ev in db.execute(
            select(EndpointEvent.user_name, computer,
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, EndpointEvent.user_name != "",
                   EndpointEvent.ts >= start, EndpointEvent.ts < end,
                   or_(computer.in_(list(names)),
                       func.split_part(computer, ".", 1).in_(list(names))))
            .group_by(EndpointEvent.user_name, computer)
        ):  # fmt: skip
            parts = split_name(raw)
            host = on_frontier(c)
            if parts is None or host is None:
                continue
            found_sid = users_by_key.get(f"{parts[1]}\\{parts[0]}" if parts[1] else parts[0])
            if found_sid is not None:
                present.setdefault((found_sid, host), ("ran processes (Sysmon)", _ev(ev)))
    if not present:
        return []

    member_of: dict[str, set[str]] = {}
    rights: dict[str, list[IdentityEdge]] = {}
    for e in edges:
        if e.kind == "MemberOf":
            member_of.setdefault(e.source_sid, set()).add(e.target_sid)
        elif e.kind in RIGHTS:
            rights.setdefault(e.source_sid, []).append(e)

    def holders(sid: str) -> list[tuple[str, str]]:
        """The SID itself and every group it is in, with the group's name for the text."""
        out, seen, frontier_g = [(sid, "")], {sid}, list(member_of.get(sid, ()))
        for _ in range(MAX_GROUP_DEPTH):
            nxt: list[str] = []
            for g in frontier_g:
                if g in seen:
                    continue
                seen.add(g)
                o = objects.get(g)
                out.append((g, o.name if o else g))
                nxt.extend(member_of.get(g, ()))
            frontier_g = nxt
        return out

    found: list[tuple[uuid.UUID, str, str, str, str, IdentityEdge, list[str]]] = []
    for (sid, host), (how, ev) in sorted(present.items(), key=lambda x: (x[0][0], str(x[0][1]))):
        for holder, via in holders(sid):
            for r in rights.get(holder, ()):
                if r.target_sid in computers:
                    found.append((host, sid, how, via, computers[r.target_sid], r, ev))
    targets = builder.assets_for_hosts({f[4] for f in found})
    out: list[tuple[uuid.UUID, uuid.UUID, dict[str, Any]]] = []
    for host, sid, how, via, comp, r, ev in found:
        dst = targets.get(comp)
        if dst is None:
            continue
        account = objects[sid].name
        out.append(
            (
                host,
                dst,
                {
                    "kind": "directory",
                    "basis": "inferred",
                    "detail": f"{account} ({how}) {RIGHT_TEXT[r.kind]} on {comp}"
                    + (f" through group {via}" if via else ""),
                    "technique": RIGHT_TECHNIQUE[r.kind],
                    "account": account,
                    "right": r.kind,
                    "count": 1,
                    "first_seen": None,
                    "last_seen": None,
                    "evidence_ids": list(dict.fromkeys([str(r.evidence_id), *ev]))[:3],
                },
            )
        )
    return out
