"""The investigation graph: pivot from one entity to the records around it.

A node is an asset, an IP address, an account, a process (by image name), a host name that no
asset claims yet, a domain, an indicator or a finding. Expanding a node reads the stored records
that connect it to others and returns them as edges. Each edge says what it is based on:

- ``observed``: connection, protocol or endpoint records (with counts and evidence ids),
- ``asserted``: something an analyst entered (relationships, identifiers, links),
- ``inferred``: a relationship marked inferred or suspected.

Nothing here writes. Every query is scoped to one workspace, parameterized, and capped.
"""

import ipaddress
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from cartographer.core import indicators as ind
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EndpointEvent,
    Finding,
    IdentifierKind,
    Indicator,
    InvestigationLink,
    ProtocolEvent,
    Relationship,
    Verification,
)

NODE_TYPES = ("asset", "ip", "account", "process", "host", "domain", "indicator", "finding")
LIMIT = 40  # neighbours per kind of edge, per expansion
BASIS_OBSERVED = "observed"
BASIS_ASSERTED = "asserted"
BASIS_INFERRED = "inferred"


class GraphError(ValueError):
    pass


@dataclass
class Node:
    key: str
    type: str
    label: str
    detail: str = ""


@dataclass
class Edge:
    source: str
    target: str
    kind: str
    basis: str
    count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    evidence_ids: list[uuid.UUID] = field(default_factory=list)


@dataclass
class Expansion:
    node: Node
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    # Edge kinds where more neighbours exist than were returned.
    truncated: list[str] = field(default_factory=list)


def parse_key(key: str) -> tuple[str, str]:
    kind, _, value = key.partition(":")
    value = value.strip()
    if kind not in NODE_TYPES or not value or len(value) > 500:
        raise GraphError("The graph does not recognize that node.")
    if kind in ("asset", "indicator", "finding"):
        try:
            value = str(uuid.UUID(value))
        except ValueError as e:
            raise GraphError("The graph does not recognize that node.") from e
    elif kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as e:
            raise GraphError("Not an IP address.") from e
    else:
        value = value.lower()
    return kind, value


def _basename(column: Any) -> Any:
    return func.regexp_replace(func.lower(column), r"^.*[\\/]", "")


def _ev(ids: list[Any] | None) -> list[uuid.UUID]:
    return [i for i in (ids or []) if i][:3]


class _Builder:
    def __init__(self, db: Session, ws: uuid.UUID, center: Node) -> None:
        self.db = db
        self.ws = ws
        self.out = Expansion(node=center)
        self._seen: set[str] = set()

    def node(self, n: Node) -> str:
        if n.key not in self._seen and n.key != self.out.node.key:
            self._seen.add(n.key)
            self.out.nodes.append(n)
        return n.key

    def edge(self, e: Edge) -> None:
        self.out.edges.append(e)

    def capped(self, rows: Sequence[Any], kind: str) -> list[Any]:
        if len(rows) > LIMIT:
            self.out.truncated.append(kind)
        return list(rows[:LIMIT])

    # --- shared lookups -------------------------------------------------------------------

    def asset_nodes(self, ids: set[uuid.UUID]) -> dict[uuid.UUID, Node]:
        if not ids:
            return {}
        rows = self.db.execute(
            select(Asset.id, Asset.name, Asset.asset_type).where(
                Asset.workspace_id == self.ws, Asset.id.in_(ids)
            )
        ).all()
        return {r[0]: Node(f"asset:{r[0]}", "asset", r[1], r[2].replace("_", " ")) for r in rows}

    def assets_for_ips(self, ips: set[str]) -> dict[str, list[uuid.UUID]]:
        """Current owners of addresses, from identifiers an analyst or import recorded."""
        out: dict[str, list[uuid.UUID]] = {}
        if not ips:
            return out
        for value, asset_id in self.db.execute(
            select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
                AssetIdentifier.workspace_id == self.ws,
                AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
                AssetIdentifier.valid_to.is_(None),
                AssetIdentifier.value.in_(ips),
            )
        ):
            out.setdefault(value, []).append(asset_id)
        return out

    def assets_for_hosts(self, names: set[str]) -> dict[str, uuid.UUID]:
        """Assets whose host name, FQDN or NetBIOS name matches a computer name (or its first
        label). Only a name that exactly one asset claims is resolved."""
        if not names:
            return {}
        short = {n.split(".")[0] for n in names}
        value = func.lower(AssetIdentifier.value)
        rows = self.db.execute(
            select(value, AssetIdentifier.asset_id).where(
                AssetIdentifier.workspace_id == self.ws,
                AssetIdentifier.kind.in_(
                    [IdentifierKind.HOSTNAME, IdentifierKind.FQDN, IdentifierKind.NETBIOS]
                ),
                AssetIdentifier.valid_to.is_(None),
                or_(value.in_(names | short), func.split_part(value, ".", 1).in_(short)),
            )
        ).all()
        claims: dict[str, set[uuid.UUID]] = {}
        for v, asset_id in rows:
            for key in {v, v.split(".")[0]}:
                claims.setdefault(key, set()).add(asset_id)
        out: dict[str, uuid.UUID] = {}
        for n in names:
            owners = claims.get(n) or claims.get(n.split(".")[0]) or set()
            if len(owners) == 1:
                out[n] = next(iter(owners))
        return out

    def host_node(
        self, computer: str, resolved: dict[str, uuid.UUID], assets: dict[uuid.UUID, Node]
    ) -> str:
        aid = resolved.get(computer)
        if aid and aid in assets:
            return self.node(assets[aid])
        return self.node(
            Node(f"host:{computer}", "host", computer, "host name in records, no asset")
        )

    def ip_node(
        self, ip: str, owners: dict[str, list[uuid.UUID]], assets: dict[uuid.UUID, Node]
    ) -> str:
        names = [assets[a].label for a in owners.get(ip, []) if a in assets]
        return self.node(Node(f"ip:{ip}", "ip", ip, ", ".join(names)))


# --- expansions ---------------------------------------------------------------------------


def _expand_asset(b: _Builder, asset_id: uuid.UUID) -> None:
    db, ws, me = b.db, b.ws, b.out.node.key
    rels = b.capped(
        list(
            db.scalars(
                select(Relationship)
                .where(
                    Relationship.workspace_id == ws,
                    or_(
                        Relationship.source_asset_id == asset_id,
                        Relationship.target_asset_id == asset_id,
                    ),
                )
                .order_by(Relationship.updated_at.desc())
                .limit(LIMIT + 1)
            )
        ),
        "relationship",
    )
    others = {
        r.target_asset_id if r.source_asset_id == asset_id else r.source_asset_id for r in rels
    }
    assets = b.asset_nodes(others)
    for r in rels:
        other = r.target_asset_id if r.source_asset_id == asset_id else r.source_asset_id
        if other not in assets:
            continue
        key = b.node(assets[other])
        basis = (
            BASIS_OBSERVED
            if r.verification in (Verification.OBSERVED, Verification.CONFIRMED)
            else BASIS_INFERRED
            if r.verification in (Verification.INFERRED, Verification.SUSPECTED)
            else BASIS_ASSERTED
        )
        src, dst = (me, key) if r.source_asset_id == asset_id else (key, me)
        b.edge(Edge(src, dst, r.rel_type.replace("_", " "), basis))

    idents = db.execute(
        select(AssetIdentifier.kind, AssetIdentifier.value).where(
            AssetIdentifier.workspace_id == ws,
            AssetIdentifier.asset_id == asset_id,
            AssetIdentifier.valid_to.is_(None),
        )
    ).all()
    ips = sorted({v for k, v in idents if k in (IdentifierKind.IPV4, IdentifierKind.IPV6)})
    names = sorted(
        {
            v.lower()
            for k, v in idents
            if k in (IdentifierKind.HOSTNAME, IdentifierKind.FQDN, IdentifierKind.NETBIOS)
        }
        | {
            v.lower().split(".")[0]
            for k, v in idents
            if k in (IdentifierKind.HOSTNAME, IdentifierKind.FQDN)
        }
    )
    for ip in ips:
        b.edge(Edge(me, b.node(Node(f"ip:{ip}", "ip", ip)), "has address", BASIS_ASSERTED))

    if names:
        computer = func.lower(EndpointEvent.computer)
        on_host = or_(computer.in_(names), func.split_part(computer, ".", 1).in_(names))
        user = func.lower(EndpointEvent.user_name)
        rows = b.capped(
            db.execute(
                select(user, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                       func.array_agg(func.distinct(EndpointEvent.evidence_id)))
                .where(EndpointEvent.workspace_id == ws, on_host, user != "")
                .group_by(user).order_by(func.count().desc()).limit(LIMIT + 1)
            ).all(),
            "account seen",
        )  # fmt: skip
        for name, n, first, last, ev in rows:
            key = b.node(Node(f"account:{name}", "account", name))
            b.edge(Edge(key, me, "seen on", BASIS_OBSERVED, int(n), first, last, _ev(ev)))
        image = _basename(EndpointEvent.image)
        rows = b.capped(
            db.execute(
                select(image, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                       func.array_agg(func.distinct(EndpointEvent.evidence_id)))
                .where(EndpointEvent.workspace_id == ws, on_host, EndpointEvent.image != "")
                .group_by(image).order_by(func.count().desc()).limit(LIMIT + 1)
            ).all(),
            "process ran",
        )  # fmt: skip
        for name, n, first, last, ev in rows:
            key = b.node(Node(f"process:{name}", "process", name))
            b.edge(Edge(me, key, "ran", BASIS_OBSERVED, int(n), first, last, _ev(ev)))
    _expand_links(b, "asset", asset_id)


def _expand_links(b: _Builder, target_type: str, target_id: uuid.UUID) -> None:
    """Findings that cite this record (hypotheses stay on their own pages)."""
    rows = b.db.execute(
        select(
            InvestigationLink.source_id, InvestigationLink.role, Finding.title, Finding.verification
        )
        .join(Finding, Finding.id == InvestigationLink.source_id)
        .where(
            InvestigationLink.workspace_id == b.ws,
            InvestigationLink.source_type == "finding",
            InvestigationLink.target_type == target_type,
            InvestigationLink.target_id == target_id,
        )
        .limit(LIMIT)
    ).all()
    for fid, role, title, verification in rows:
        key = b.node(Node(f"finding:{fid}", "finding", title, verification))
        b.edge(Edge(key, b.out.node.key, role, BASIS_ASSERTED))


def _expand_ip(b: _Builder, ip: str) -> None:
    db, ws, me = b.db, b.ws, b.out.node.key
    owners = b.assets_for_ips({ip})
    assets = b.asset_nodes(set(owners.get(ip, [])))
    for a in assets.values():
        b.edge(Edge(b.node(a), me, "has address", BASIS_ASSERTED))

    peer = case((Conversation.orig_h == ip, Conversation.resp_h), else_=Conversation.orig_h)
    outbound = func.bool_or(Conversation.orig_h == ip)
    inbound = func.bool_or(Conversation.resp_h == ip)
    rows = b.capped(
        db.execute(
            select(peer, func.sum(Conversation.record_count), func.min(Conversation.ts),
                   func.max(func.coalesce(Conversation.last_ts, Conversation.ts)),
                   func.array_agg(func.distinct(Conversation.evidence_id)), outbound, inbound,
                   func.array_agg(func.distinct(Conversation.resp_p)))
            .where(Conversation.workspace_id == ws,
                   or_(Conversation.orig_h == ip, Conversation.resp_h == ip))
            .group_by(peer).order_by(func.sum(Conversation.record_count).desc()).limit(LIMIT + 1)
        ).all(),
        "connected",
    )  # fmt: skip
    peers = {r[0] for r in rows}
    owners = b.assets_for_ips(peers)
    peer_assets = b.asset_nodes({a for ids in owners.values() for a in ids})
    for other, n, first, last, ev, out_, in_, ports in rows:
        key = b.ip_node(other, owners, peer_assets)
        portlist = sorted(p for p in (ports or []) if p is not None)[:4]
        label = "connected" + (f" ({', '.join(str(p) for p in portlist)})" if portlist else "")
        # Direction follows who opened most connections; both is shown as connected each way.
        if out_ and not in_:
            b.edge(Edge(me, key, label, BASIS_OBSERVED, int(n), first, last, _ev(ev)))
        elif in_ and not out_:
            b.edge(Edge(key, me, label, BASIS_OBSERVED, int(n), first, last, _ev(ev)))
        else:
            b.edge(
                Edge(me, key, label + ", both ways", BASIS_OBSERVED, int(n), first, last, _ev(ev))
            )

    q = ProtocolEvent.detail["query"].astext
    rows = b.capped(
        db.execute(
            select(func.lower(q), func.count(), func.min(ProtocolEvent.ts),
                   func.max(ProtocolEvent.ts),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "dns",
                   ProtocolEvent.orig_h == ip, func.coalesce(q, "") != "")
            .group_by(func.lower(q)).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "looked up",
    )  # fmt: skip
    for name, n, first, last, ev in rows:
        b.edge(
            Edge(
                me,
                b.node(Node(f"domain:{name}", "domain", name)),
                "looked up",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )

    client = func.lower(ProtocolEvent.detail["client"].astext)
    rows = b.capped(
        db.execute(
            select(client, func.count(), func.min(ProtocolEvent.ts), func.max(ProtocolEvent.ts),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "kerberos",
                   ProtocolEvent.orig_h == ip, func.coalesce(client, "") != "")
            .group_by(client).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "kerberos",
    )  # fmt: skip
    for name, n, first, last, ev in rows:
        key = b.node(Node(f"account:{name}", "account", name))
        b.edge(Edge(key, me, "kerberos from", BASIS_OBSERVED, int(n), first, last, _ev(ev)))
    _expand_indicator_values(b, ["ipv4", "ipv6"], ip)


def _expand_indicator_values(b: _Builder, types: list[str], value: str) -> None:
    for iid, itype, disposition in b.db.execute(
        select(Indicator.id, Indicator.type, Indicator.disposition).where(
            Indicator.workspace_id == b.ws, Indicator.type.in_(types), Indicator.value == value
        )
    ):
        key = b.node(Node(f"indicator:{iid}", "indicator", value, f"{itype}, {disposition}"))
        b.edge(Edge(key, b.out.node.key, "matches", BASIS_ASSERTED))


def _expand_account(b: _Builder, account: str) -> None:
    db, ws, me = b.db, b.ws, b.out.node.key
    user = func.lower(EndpointEvent.user_name)
    computer = func.lower(EndpointEvent.computer)
    rows = b.capped(
        db.execute(
            select(computer, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, user == account, computer != "")
            .group_by(computer).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "seen on",
    )  # fmt: skip
    resolved = b.assets_for_hosts({r[0] for r in rows})
    assets = b.asset_nodes(set(resolved.values()))
    for name, n, first, last, ev in rows:
        b.edge(
            Edge(
                me,
                b.host_node(name, resolved, assets),
                "seen on",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )

    image = _basename(EndpointEvent.image)
    rows = b.capped(
        db.execute(
            select(image, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, user == account, EndpointEvent.image != "")
            .group_by(image).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "ran",
    )  # fmt: skip
    for name, n, first, last, ev in rows:
        b.edge(
            Edge(
                me,
                b.node(Node(f"process:{name}", "process", name)),
                "ran",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )

    client = func.lower(ProtocolEvent.detail["client"].astext)
    rows = b.capped(
        db.execute(
            select(ProtocolEvent.orig_h, func.count(), func.min(ProtocolEvent.ts),
                   func.max(ProtocolEvent.ts),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "kerberos",
                   client == account, ProtocolEvent.orig_h != "")
            .group_by(ProtocolEvent.orig_h).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "kerberos from",
    )  # fmt: skip
    owners = b.assets_for_ips({r[0] for r in rows})
    ip_assets = b.asset_nodes({a for ids in owners.values() for a in ids})
    for ip, n, first, last, ev in rows:
        b.edge(
            Edge(
                me,
                b.ip_node(ip, owners, ip_assets),
                "kerberos from",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )
    _expand_indicator_values(b, ["account"], account)


def _expand_process(b: _Builder, name: str) -> None:
    db, ws, me = b.db, b.ws, b.out.node.key
    image = _basename(EndpointEvent.image)
    computer = func.lower(EndpointEvent.computer)
    rows = b.capped(
        db.execute(
            select(computer, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, image == name, computer != "")
            .group_by(computer).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "ran on",
    )  # fmt: skip
    resolved = b.assets_for_hosts({r[0] for r in rows})
    assets = b.asset_nodes(set(resolved.values()))
    for host, n, first, last, ev in rows:
        b.edge(
            Edge(
                b.host_node(host, resolved, assets),
                me,
                "ran",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )

    user = func.lower(EndpointEvent.user_name)
    rows = b.capped(
        db.execute(
            select(user, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, image == name, user != "")
            .group_by(user).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "run by",
    )  # fmt: skip
    for account, n, first, last, ev in rows:
        b.edge(
            Edge(
                b.node(Node(f"account:{account}", "account", account)),
                me,
                "ran",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )

    parent = _basename(EndpointEvent.parent_image)
    rows = b.capped(
        db.execute(
            select(parent, func.count(), func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, image == name,
                   EndpointEvent.parent_image != "")
            .group_by(parent).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "started by",
    )  # fmt: skip
    for pname, n, ev in rows:
        if pname == name:
            continue
        key = b.node(Node(f"process:{pname}", "process", pname))
        b.edge(Edge(key, me, "started", BASIS_OBSERVED, int(n), evidence_ids=_ev(ev)))

    rows = b.capped(
        db.execute(
            select(EndpointEvent.resp_h, func.count(), func.min(EndpointEvent.ts),
                   func.max(EndpointEvent.ts),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, image == name, EndpointEvent.resp_h != "")
            .group_by(EndpointEvent.resp_h).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "connected to",
    )  # fmt: skip
    owners = b.assets_for_ips({r[0] for r in rows})
    ip_assets = b.asset_nodes({a for ids in owners.values() for a in ids})
    for ip, n, first, last, ev in rows:
        b.edge(
            Edge(
                me,
                b.ip_node(ip, owners, ip_assets),
                "connected to",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )
    _expand_indicator_values(b, ["filename"], name)


def _expand_host(b: _Builder, host: str) -> None:
    """A computer name from records that no single asset claims."""
    db, ws, me = b.db, b.ws, b.out.node.key
    computer = func.lower(EndpointEvent.computer)
    on_host = or_(computer == host, func.split_part(computer, ".", 1) == host.split(".")[0])
    for col, kind, node_type, direction in (
        (func.lower(EndpointEvent.user_name), "seen on", "account", "in"),
        (_basename(EndpointEvent.image), "ran", "process", "out"),
    ):
        rows = b.capped(
            db.execute(
                select(col, func.count(), func.min(EndpointEvent.ts), func.max(EndpointEvent.ts),
                       func.array_agg(func.distinct(EndpointEvent.evidence_id)))
                .where(EndpointEvent.workspace_id == ws, on_host, col != "")
                .group_by(col).order_by(func.count().desc()).limit(LIMIT + 1)
            ).all(),
            kind,
        )  # fmt: skip
        for v, n, first, last, ev in rows:
            key = b.node(Node(f"{node_type}:{v}", node_type, v))
            src, dst = (key, me) if direction == "in" else (me, key)
            b.edge(Edge(src, dst, kind, BASIS_OBSERVED, int(n), first, last, _ev(ev)))


def _expand_domain(b: _Builder, name: str) -> None:
    db, ws, me = b.db, b.ws, b.out.node.key
    q = func.lower(ProtocolEvent.detail["query"].astext)
    rows = b.capped(
        db.execute(
            select(ProtocolEvent.orig_h, func.count(), func.min(ProtocolEvent.ts),
                   func.max(ProtocolEvent.ts),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "dns", q == name,
                   ProtocolEvent.orig_h != "")
            .group_by(ProtocolEvent.orig_h).order_by(func.count().desc()).limit(LIMIT + 1)
        ).all(),
        "looked up by",
    )  # fmt: skip
    answers: dict[str, int] = {}
    for detail in db.scalars(
        select(ProtocolEvent.detail)
        .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "dns", q == name)
        .limit(500)
    ):
        for a in (detail or {}).get("answers") or []:
            try:
                norm = str(ipaddress.ip_address(str(a)))
            except ValueError:
                continue
            answers[norm] = answers.get(norm, 0) + 1
    owners = b.assets_for_ips({r[0] for r in rows} | set(answers))
    ip_assets = b.asset_nodes({a for ids in owners.values() for a in ids})
    for ip, n, first, last, ev in rows:
        b.edge(
            Edge(
                b.ip_node(ip, owners, ip_assets),
                me,
                "looked up",
                BASIS_OBSERVED,
                int(n),
                first,
                last,
                _ev(ev),
            )
        )
    for ip, n in sorted(answers.items(), key=lambda kv: -kv[1])[:LIMIT]:
        b.edge(Edge(me, b.ip_node(ip, owners, ip_assets), "resolved to", BASIS_OBSERVED, n))
    _expand_indicator_values(b, ["domain"], name)


def _expand_indicator(b: _Builder, indicator: Indicator) -> None:
    me = b.out.node.key
    t, v = indicator.type, indicator.value
    target: Node | None = None
    if t in ("ipv4", "ipv6"):
        target = Node(f"ip:{v}", "ip", v)
    elif t == "domain":
        target = Node(f"domain:{v}", "domain", v)
    elif t == "account":
        target = Node(f"account:{v}", "account", v)
    elif t == "filename":
        target = Node(f"process:{v}", "process", v)
    if target is not None:
        _, total = ind.matches(b.db, b.ws, t, v, limit=1)
        basis = BASIS_OBSERVED if total else BASIS_ASSERTED
        b.edge(
            Edge(me, b.node(target), "matches" if total else "watches for", basis, max(total, 1))
        )
    _expand_links(b, "indicator", indicator.id)


def _expand_finding(b: _Builder, finding: Finding) -> None:
    me = b.out.node.key
    links = list(
        b.db.scalars(
            select(InvestigationLink)
            .where(
                InvestigationLink.workspace_id == b.ws,
                InvestigationLink.source_type == "finding",
                InvestigationLink.source_id == finding.id,
                InvestigationLink.target_type.in_(["asset", "indicator", "finding"]),
            )
            .limit(LIMIT)
        )
    )
    assets = b.asset_nodes({lk.target_id for lk in links if lk.target_type == "asset"})
    inds = {
        i.id: i
        for i in b.db.scalars(
            select(Indicator).where(
                Indicator.workspace_id == b.ws,
                Indicator.id.in_([lk.target_id for lk in links if lk.target_type == "indicator"]),
            )
        )
    }
    finds = {
        f.id: f
        for f in b.db.scalars(
            select(Finding).where(
                Finding.workspace_id == b.ws,
                Finding.id.in_([lk.target_id for lk in links if lk.target_type == "finding"]),
            )
        )
    }
    for lk in links:
        node: Node | None = None
        if lk.target_type == "asset" and lk.target_id in assets:
            node = assets[lk.target_id]
        elif lk.target_type == "indicator" and lk.target_id in inds:
            i = inds[lk.target_id]
            node = Node(f"indicator:{i.id}", "indicator", i.value, f"{i.type}, {i.disposition}")
        elif lk.target_type == "finding" and lk.target_id in finds:
            f = finds[lk.target_id]
            node = Node(f"finding:{f.id}", "finding", f.title, f.verification)
        if node:
            b.edge(Edge(me, b.node(node), lk.role, BASIS_ASSERTED))


def describe(db: Session, ws: uuid.UUID, key: str) -> Node:
    kind, value = parse_key(key)
    if kind == "asset":
        a = db.get(Asset, uuid.UUID(value))
        if a is None or a.workspace_id != ws:
            raise GraphError("Asset not found.")
        return Node(f"asset:{a.id}", "asset", a.name, a.asset_type.replace("_", " "))
    if kind == "indicator":
        i = db.get(Indicator, uuid.UUID(value))
        if i is None or i.workspace_id != ws:
            raise GraphError("Indicator not found.")
        return Node(f"indicator:{i.id}", "indicator", i.value, f"{i.type}, {i.disposition}")
    if kind == "finding":
        f = db.get(Finding, uuid.UUID(value))
        if f is None or f.workspace_id != ws:
            raise GraphError("Finding not found.")
        return Node(f"finding:{f.id}", "finding", f.title, f.verification)
    return Node(f"{kind}:{value}", kind, value)


def expand(db: Session, ws: uuid.UUID, key: str) -> Expansion:
    center = describe(db, ws, key)
    kind, value = parse_key(center.key)
    b = _Builder(db, ws, center)
    if kind == "asset":
        _expand_asset(b, uuid.UUID(value))
    elif kind == "ip":
        _expand_ip(b, value)
    elif kind == "account":
        _expand_account(b, value)
    elif kind == "process":
        _expand_process(b, value)
    elif kind == "host":
        _expand_host(b, value)
    elif kind == "domain":
        _expand_domain(b, value)
    elif kind == "indicator":
        i = db.get(Indicator, uuid.UUID(value))
        assert i is not None
        _expand_indicator(b, i)
    elif kind == "finding":
        f = db.get(Finding, uuid.UUID(value))
        assert f is not None
        _expand_finding(b, f)
    return b.out


def shortest_path(
    db: Session, ws: uuid.UUID, start: str, goal: str, max_depth: int = 4, budget: int = 150
) -> tuple[list[Node], list[Edge], int] | None:
    """Breadth-first search over expansions, ignoring edge direction. Stops after ``budget``
    expansions. Returns the path's nodes and edges and how many nodes were expanded, or None."""
    a = describe(db, ws, start)
    z = describe(db, ws, goal)
    if a.key == z.key:
        return [a], [], 0
    parent: dict[str, tuple[str, Edge]] = {}
    nodes: dict[str, Node] = {a.key: a}
    frontier = [a.key]
    expanded = 0
    for _ in range(max_depth):
        nxt: list[str] = []
        for key in frontier:
            if expanded >= budget:
                return None
            expanded += 1
            ex = expand(db, ws, key)
            for n in ex.nodes:
                nodes.setdefault(n.key, n)
            for e in ex.edges:
                other = e.target if e.source == key else e.source
                if other in nodes and (other in parent or other == a.key):
                    continue
                parent[other] = (key, e)
                nxt.append(other)
                if other == z.key:
                    path = [z.key]
                    edges: list[Edge] = []
                    while path[-1] != a.key:
                        prev, edge = parent[path[-1]]
                        edges.append(edge)
                        path.append(prev)
                    path.reverse()
                    edges.reverse()
                    return [nodes.get(k) or z for k in path], edges, expanded
        frontier = nxt
        if not frontier:
            break
    return None
