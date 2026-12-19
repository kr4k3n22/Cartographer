"""Building the network map from evidence (ADR 0029, extended by ADR 0032).

Given the evidence an import produced (a scan, a capture, Zeek logs, a live or folder batch),
this does what an analyst would otherwise do by hand:

1. Review: a host proposal with no matching asset becomes a new asset; one that shares a MAC,
   host name, FQDN, serial or cloud id with exactly one asset is linked to it. A match on an IP
   address or a name only, or with several candidates, stays in Review.
2. Segments: every asset goes in a segment. An asset already in a segment stays there. Otherwise
   the narrowest segment whose CIDR holds its address is used; failing that, a /24 (IPv4) or /64
   (IPv6) segment is created and marked as inferred (source "inference"), named after the range.
3. Gateways: where connection records carry MAC addresses (captures, Zeek with mac-logging), a
   segment whose traffic to other networks all goes to one next-hop MAC, and where exactly one
   address in the segment uses that MAC, has that address as its gateway. Each host seen sending
   traffic out through it gets an inferred "routes_through" relationship to it, with the rule
   and counts in its description. Nothing is guessed from address patterns such as ".1".
4. Layout: each segment is drawn as a box with its members in a grid, its gateway first. Boxes
   already on the map grow to fit new members. Connections between hosts are not written as
   relationships: the observed-traffic layer draws them from the records.
"""

import ipaddress
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.core import audit, review
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    AssetSegment,
    Confidence,
    Conversation,
    Direction,
    EvidenceItem,
    HostObservation,
    IdentifierKind,
    IngestSource,
    MapNode,
    Relationship,
    ReviewState,
    Segment,
    SegmentKind,
    SourceKind,
    TopologyMap,
    Verification,
)

MAX_OBSERVATIONS = 5000
CELL_W, CELL_H, COLUMNS = 220.0, 90.0, 4
BOX_PAD_X, BOX_PAD_TOP, BOX_PAD_BOTTOM, BOX_GAP = 30.0, 60.0, 30.0, 120.0
# Gateway rule thresholds: enough distinct outside destinations, and one MAC carrying them.
GATEWAY_MIN_DESTINATIONS = 3
GATEWAY_MIN_SHARE = 0.9
MAX_MAC_ROWS = 200_000
AUTO_MAP_NAME = "Network map"

_STRONG = (
    "same MAC address",
    "same FQDN",
    "same hostname",
    "same serial number",
    "same cloud instance ID",
)

IpNet = ipaddress.IPv4Network | ipaddress.IPv6Network
IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


class BuildError(ValueError):
    pass


def strong(reason: str) -> bool:
    """A suggestion that rests on an identifier the device carries itself, with one candidate.
    An address or a name alone is not enough: addresses get reassigned, and capture labels come
    from DNS answers, which say what a name resolved to, not what the host calls itself."""
    return any(s in reason for s in _STRONG) and "candidate assets" not in reason


@dataclass
class Gateway:
    segment_id: uuid.UUID
    asset_id: uuid.UUID
    address: str
    mac: str
    hosts: int


@dataclass
class BuildResult:
    map_id: uuid.UUID
    map_created: bool = False
    accepted: int = 0
    linked: int = 0
    left_for_review: int = 0
    placed: int = 0
    already_on_map: int = 0
    groups: int = 0
    segments_created: int = 0
    relationships_created: int = 0
    gateways: list[Gateway] = field(default_factory=list)
    truncated: bool = False


def _ip(value: str | None) -> IpAddr | None:
    try:
        return ipaddress.ip_address(value or "")
    except ValueError:
        return None


def _default_net(ip: IpAddr) -> IpNet:
    return ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)


def _sort_ip(addr: str | None) -> tuple[int, int]:
    ip = _ip(addr)
    return (9, 0) if ip is None else (ip.version, int(ip))


def auto_map(db: Session, reviewer: review.Reviewer) -> tuple[TopologyMap, bool]:
    """The workspace's automatically built map, created on first use. Returns the map and
    whether it was created now."""
    m = db.scalar(
        select(TopologyMap)
        .where(TopologyMap.workspace_id == reviewer.workspace_id, TopologyMap.auto_built)
        .order_by(TopologyMap.created_at)
        .limit(1)
    )
    if m is not None:
        return m, False
    m = TopologyMap(
        workspace_id=reviewer.workspace_id,
        name=AUTO_MAP_NAME,
        description=(
            "Built by Cartographer from imported evidence. Segments and gateways marked inferred "
            "come from addresses and traffic; connections are on the observed-traffic layer."
        ),
        created_by=reviewer.user_id,
        auto_built=True,
    )
    db.add(m)
    db.flush()
    reviewer.log(db, "map.created", "map", m.id, new=audit.snapshot(m))
    return m, True


def _evidence_scope(
    db: Session, workspace_id: uuid.UUID, evidence_ids: list[uuid.UUID], source_id: uuid.UUID | None
) -> set[uuid.UUID]:
    ids: set[uuid.UUID] = set()
    for eid in evidence_ids:
        item = db.get(EvidenceItem, eid)
        if item is None or item.workspace_id != workspace_id:
            raise BuildError("Evidence not found.")
        ids.add(eid)
    if source_id is not None:
        src = db.get(IngestSource, source_id)
        if src is None or src.workspace_id != workspace_id:
            raise BuildError("Live source not found.")
        ids.update(
            db.scalars(select(EvidenceItem.id).where(EvidenceItem.ingest_source_id == src.id))
        )
    return ids


def build(
    db: Session,
    reviewer: review.Reviewer,
    *,
    evidence_ids: list[uuid.UUID],
    source_id: uuid.UUID | None = None,
    target: TopologyMap | None = None,
    map_name: str | None = None,
) -> BuildResult:
    """Review, segment, find gateways and lay out what the evidence proposed. Runs in the
    caller's transaction, under its row-level security. The caller commits."""
    ws = reviewer.workspace_id
    scope = _evidence_scope(db, ws, evidence_ids, source_id)
    created = False
    if target is None:
        if map_name is None:
            target, created = auto_map(db, reviewer)
        else:
            target = TopologyMap(
                workspace_id=ws,
                name=map_name,
                description=(
                    "Built from evidence. Inferred segments and gateways are marked; "
                    "connections are on the observed-traffic layer."
                ),
                created_by=reviewer.user_id,
            )
            db.add(target)
            db.flush()
            reviewer.log(db, "map.created", "map", target.id, new=audit.snapshot(target))
            created = True
    result = BuildResult(map_id=target.id, map_created=created)

    # 1. Review.
    to_place: dict[uuid.UUID, str | None] = {}

    def first_ip(obs: HostObservation) -> str | None:
        for ident in obs.data.get("identifiers", []):
            if ident.get("kind") in (IdentifierKind.IPV4.value, IdentifierKind.IPV6.value):
                return str(ident.get("value"))
        return None

    if scope:
        rows = list(
            db.scalars(
                select(HostObservation)
                .where(
                    HostObservation.workspace_id == ws,
                    HostObservation.evidence_id.in_(scope),
                    HostObservation.review_state != ReviewState.REJECTED,
                )
                .order_by(HostObservation.created_at)
                .limit(MAX_OBSERVATIONS + 1)
            )
        )
        result.truncated = len(rows) > MAX_OBSERVATIONS
        for obs in rows[:MAX_OBSERVATIONS]:
            ip = first_ip(obs)
            if obs.review_state == ReviewState.ACCEPTED:
                if obs.asset_id is not None:
                    to_place.setdefault(obs.asset_id, ip)
                continue
            if obs.suggested_asset_id is not None and not strong(obs.suggestion_reason):
                result.left_for_review += 1
                # The traffic layer draws connections by current address, so an asset that
                # holds the address is placed; one that only shares a name is not.
                if (
                    "address" in obs.suggestion_reason
                    and "candidate assets" not in obs.suggestion_reason
                ):
                    to_place.setdefault(obs.suggested_asset_id, ip)
                continue
            if obs.suggested_asset_id is not None:
                outcome = review.apply(db, reviewer, obs, "link", obs.suggested_asset_id)
            else:
                outcome = review.apply(db, reviewer, obs, "accept_new")
            if outcome == "accepted":
                result.accepted += 1
            elif outcome == "linked":
                result.linked += 1
            if obs.asset_id is not None:
                to_place.setdefault(obs.asset_id, ip)

    live = (
        set(db.scalars(select(Asset.id).where(Asset.workspace_id == ws, Asset.id.in_(to_place))))
        if to_place
        else set()
    )
    if live:
        for aid, value in db.execute(
            select(AssetIdentifier.asset_id, AssetIdentifier.value).where(
                AssetIdentifier.asset_id.in_(live),
                AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
                AssetIdentifier.valid_to.is_(None),
            )
        ):
            if not to_place.get(aid):
                to_place[aid] = str(value)

    # 2. Segments.
    segments = list(db.scalars(select(Segment).where(Segment.workspace_id == ws)))
    by_id = {s.id: s for s in segments}
    nets: list[tuple[IpNet, Segment]] = []
    for s in segments:
        if s.cidr:
            try:
                nets.append((ipaddress.ip_network(str(s.cidr), strict=False), s))
            except ValueError:
                continue
    member_of: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    if live:
        for aid, sid in db.execute(
            select(AssetSegment.asset_id, AssetSegment.segment_id).where(
                AssetSegment.asset_id.in_(live)
            )
        ):
            member_of[aid].append(sid)

    seg_of: dict[uuid.UUID, uuid.UUID | None] = {}
    for aid in live:
        if member_of.get(aid):
            seg_of[aid] = sorted(member_of[aid], key=str)[0]
            continue
        addr = _ip(to_place.get(aid))
        if addr is None:
            seg_of[aid] = None
            continue
        holding = [(n, s) for n, s in nets if n.version == addr.version and addr in n]
        if holding:
            seg = max(holding, key=lambda ns: ns[0].prefixlen)[1]
        else:
            net = _default_net(addr)
            seg = Segment(
                workspace_id=ws,
                kind=SegmentKind.SUBNET,
                name=str(net),
                cidr=str(net),
                description=(
                    "Inferred by Cartographer: addresses in this range were seen in imported "
                    "evidence. Not a recorded subnet or VLAN boundary; edit it to confirm."
                ),
                source_kind=SourceKind.INFERENCE,
                created_by=reviewer.user_id,
            )
            db.add(seg)
            db.flush()
            reviewer.log(db, "segment.created", "segment", seg.id, new=audit.snapshot(seg))
            nets.append((net, seg))
            by_id[seg.id] = seg
            result.segments_created += 1
        db.add(AssetSegment(asset_id=aid, segment_id=seg.id, workspace_id=ws))
        member_of[aid].append(seg.id)
        seg_of[aid] = seg.id
    db.flush()

    # 3. Gateways, from next-hop MACs in this evidence's connection records.
    gateway_of = _gateways(db, ws, scope, nets, reviewer, result)

    # 4. Layout.
    nodes = list(db.scalars(select(MapNode).where(MapNode.map_id == target.id)))
    on_map = {n.asset_id for n in nodes if n.asset_id}
    seg_nodes = {n.segment_id: n for n in nodes if n.segment_id}
    new_assets = [a for a in live if a not in on_map]
    result.placed = len(new_assets)
    result.already_on_map = len(live) - len(new_assets)
    groups: dict[uuid.UUID | None, list[uuid.UUID]] = defaultdict(list)
    for aid in new_assets:
        groups[seg_of.get(aid)].append(aid)
    result.groups = len(groups)

    right = max((n.x + (n.width or CELL_W) for n in nodes), default=-BOX_GAP) + BOX_GAP
    top = min((n.y for n in nodes), default=0.0)

    def order(sid: uuid.UUID | None, members: list[uuid.UUID]) -> list[uuid.UUID]:
        gw = gateway_of.get(sid) if sid else None
        return sorted(members, key=lambda a: (a != gw, _sort_ip(to_place.get(a))))

    def sort_key(sid: uuid.UUID | None) -> tuple[int, str]:
        if sid is None:
            return (1, "")
        return (0, str(by_id[sid].cidr or by_id[sid].name))

    for gid in sorted(groups, key=sort_key):
        members = order(gid, groups[gid])
        if gid is not None and gid in seg_nodes:
            # Grow an existing box downwards to hold the new members.
            box = seg_nodes[gid]
            ingide = [
                n
                for n in nodes
                if n.asset_id
                and box.x <= n.x <= box.x + (box.width or 0)
                and box.y <= n.y <= box.y + (box.height or 0)
            ]
            start_y = max((n.y for n in ingide), default=box.y + BOX_PAD_TOP - CELL_H) + CELL_H
            for i, aid in enumerate(members):
                db.add(
                    MapNode(
                        map_id=target.id,
                        workspace_id=ws,
                        asset_id=aid,
                        x=box.x + BOX_PAD_X + (i % COLUMNS) * CELL_W,
                        y=start_y + (i // COLUMNS) * CELL_H,
                    )
                )
            rows_added = (len(members) + COLUMNS - 1) // COLUMNS
            needed = start_y + rows_added * CELL_H + BOX_PAD_BOTTOM - box.y
            box.height = max(box.height or 0, needed)
            box.width = max(box.width or 0, BOX_PAD_X * 2 + COLUMNS * CELL_W)
            continue
        cols = min(len(members), COLUMNS)
        rows_n = (len(members) + COLUMNS - 1) // COLUMNS
        x0, y0 = right, top
        if gid is not None:
            width = BOX_PAD_X * 2 + max(cols, 2) * CELL_W
            height = BOX_PAD_TOP + rows_n * CELL_H + BOX_PAD_BOTTOM
            db.add(
                MapNode(
                    map_id=target.id,
                    workspace_id=ws,
                    segment_id=gid,
                    x=x0,
                    y=y0,
                    width=width,
                    height=height,
                )
            )
            ax, ay = x0 + BOX_PAD_X, y0 + BOX_PAD_TOP
        else:
            width = cols * CELL_W
            ax, ay = x0, y0
        for i, aid in enumerate(members):
            db.add(
                MapNode(
                    map_id=target.id,
                    workspace_id=ws,
                    asset_id=aid,
                    x=ax + (i % COLUMNS) * CELL_W,
                    y=ay + (i // COLUMNS) * CELL_H,
                )
            )
        right += width + BOX_GAP

    target.updated_at = datetime.now(UTC)
    db.flush()
    reviewer.log(
        db,
        "map.built_from_evidence",
        "map",
        target.id,
        new={
            "evidence_ids": sorted(str(e) for e in scope)[:500],
            "source_id": str(source_id) if source_id else None,
            "accepted": result.accepted,
            "linked": result.linked,
            "left_for_review": result.left_for_review,
            "placed": result.placed,
            "segments_created": result.segments_created,
            "relationships_created": result.relationships_created,
            "gateways": [g.address for g in result.gateways],
        },
    )
    return result


def _gateways(
    db: Session,
    ws: uuid.UUID,
    scope: set[uuid.UUID],
    nets: list[tuple[IpNet, Segment]],
    reviewer: review.Reviewer,
    result: BuildResult,
) -> dict[uuid.UUID, uuid.UUID]:
    """Segment id -> gateway asset id, from next-hop MACs. Adds inferred routes_through
    relationships from each host seen sending traffic out through the gateway."""
    if not scope or not nets:
        return {}
    rows = db.execute(
        select(Conversation.orig_h, Conversation.resp_h, Conversation.orig_l2, Conversation.resp_l2)
        .where(
            Conversation.workspace_id == ws,
            Conversation.evidence_id.in_(scope),
            (Conversation.orig_l2 != "") | (Conversation.resp_l2 != ""),
        )
        .limit(MAX_MAC_ROWS)
    ).all()
    if not rows:
        return {}

    def seg_for(ip: IpAddr | None) -> Segment | None:
        if ip is None:
            return None
        holding = [(n, s) for n, s in nets if n.version == ip.version and ip in n]
        return max(holding, key=lambda ns: ns[0].prefixlen)[1] if holding else None

    out_macs: dict[uuid.UUID, Counter[str]] = defaultdict(Counter)
    out_dests: dict[uuid.UUID, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    out_hosts: dict[uuid.UUID, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    mac_ips: dict[uuid.UUID, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for orig_h, resp_h, orig_l2, resp_l2 in rows:
        o, r = _ip(orig_h), _ip(resp_h)
        so, sr = seg_for(o), seg_for(r)
        if so is not None and orig_l2:
            mac_ips[so.id][orig_l2].add(str(o))
        if sr is not None and resp_l2:
            mac_ips[sr.id][resp_l2].add(str(r))
        if so is not None and resp_l2 and (sr is None or sr.id != so.id):
            out_macs[so.id][resp_l2] += 1
            out_dests[so.id][resp_l2].add(str(r))
            out_hosts[so.id][resp_l2].add(str(o))

    found: dict[uuid.UUID, uuid.UUID] = {}
    for sid, macs in out_macs.items():
        total = sum(macs.values())
        mac, n = macs.most_common(1)[0]
        dests = out_dests[sid][mac]
        if len(dests) < GATEWAY_MIN_DESTINATIONS or n / total < GATEWAY_MIN_SHARE:
            continue
        addrs = mac_ips[sid].get(mac, set())
        if len(addrs) != 1:
            continue  # the next hop's own address was not seen, or more than one claims it
        address = next(iter(addrs))
        gw = db.scalar(
            select(AssetIdentifier.asset_id).where(
                AssetIdentifier.workspace_id == ws,
                AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
                AssetIdentifier.value == address,
                AssetIdentifier.valid_to.is_(None),
            )
        )
        if gw is None:
            continue
        found[sid] = gw
        hosts = out_hosts[sid][mac] - {address}
        result.gateways.append(Gateway(sid, gw, address, mac, len(hosts)))
        host_assets = dict(
            db.execute(
                select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
                    AssetIdentifier.workspace_id == ws,
                    AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
                    AssetIdentifier.value.in_(hosts),
                    AssetIdentifier.valid_to.is_(None),
                )
            ).all()
        )
        existing = set(
            db.scalars(
                select(Relationship.source_asset_id).where(
                    Relationship.workspace_id == ws,
                    Relationship.target_asset_id == gw,
                    Relationship.rel_type == "routes_through",
                )
            )
        )
        note = (
            f"Inferred gateway: {n} of {total} connections from this segment to other networks "
            f"({len(dests)} destinations) went to next-hop MAC {mac}, which {address} uses in "
            f"the same records. Rule: one MAC carries at least "
            f"{int(GATEWAY_MIN_SHARE * 100)}% of outbound traffic to at least "
            f"{GATEWAY_MIN_DESTINATIONS} destinations, and exactly one local address uses it. "
            f"Evidence: {', '.join(sorted(str(e) for e in scope)[:5])}."
        )
        for host_asset in sorted(set(host_assets.values()) - existing - {gw}, key=str):
            rel = Relationship(
                workspace_id=ws,
                source_asset_id=host_asset,
                target_asset_id=gw,
                rel_type="routes_through",
                direction=Direction.DIRECTED,
                label="gateway (inferred)",
                description=note[:20000],
                confidence=Confidence.MODERATE,
                verification=Verification.INFERRED,
                source_kind=SourceKind.INFERENCE,
                created_by=reviewer.user_id,
                updated_by=reviewer.user_id,
            )
            db.add(rel)
            db.flush()
            reviewer.log(
                db, "relationship.created", "relationship", rel.id, new=audit.snapshot(rel)
            )
            result.relationships_created += 1
    return found
