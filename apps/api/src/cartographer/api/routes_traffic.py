"""Read-only views over conversations and protocol events from packet captures, Zeek logs and
flow exports.

Every query is filtered by the caller's workspace here and again by row-level security.
Nothing in these responses is inferred: it is what the sources recorded. Counts are of source
records (an aggregated export row counts as many records as it stands for), and records from
evidence derived from other imported evidence are left out so nothing is counted twice.
"""

import ipaddress
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import ColumnElement, Select, case, exists, func, literal, or_, select, union_all
from sqlalchemy.orm import Session, aliased

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import (
    Communication,
    ConversationDetail,
    ConversationOut,
    EndpointEventOut,
    MatchedEndpoint,
    PacketReference,
    Page,
    PairChange,
    PairList,
    ProtocolEventOut,
    TrafficComparison,
    TrafficHost,
    TrafficSource,
    TrafficSummary,
    WindowSummary,
)
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EndpointEvent,
    EvidenceFormat,
    EvidenceItem,
    IdentifierKind,
    IngestSource,
    ProtocolEvent,
)
from cartographer.core.parsers.zeek_capture import ANSWERED

router = APIRouter(tags=["traffic"])

Host = Annotated[str | None, Query(max_length=45)]
Limit = Annotated[int, Query(ge=1, le=1000)]
MAX_PAIRS = 200_000
# A pair counts as changed between windows when its records or bytes at least doubled or
# halved, ignoring differences smaller than these.
MIN_RECORD_CHANGE = 5
MIN_BYTE_CHANGE = 64 * 1024

PairKey = tuple[str, str, str, int]


def _unprocessable(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


def _host(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise _unprocessable("host must be an IP address.") from exc


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Scope:
    """Which records a view covers: one evidence item or all, a time range, and whether to
    keep records from derived evidence."""

    evidence_id: uuid.UUID | None = None
    start: datetime | None = None
    end: datetime | None = None
    include_derived: bool = False
    # All batches received from one live source.
    ingest_source_id: uuid.UUID | None = None


def scope_params(
    evidence_id: uuid.UUID | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    include_derived: bool = False,
    ingest_source_id: uuid.UUID | None = None,
) -> Scope:
    start, end = _utc(start), _utc(end)
    if start is not None and end is not None and start >= end:
        raise _unprocessable("The start time must be before the end time.")
    return Scope(evidence_id, start, end, include_derived, ingest_source_id)


def _live_batches(source_id: uuid.UUID) -> Select[uuid.UUID]:
    return select(EvidenceItem.id).where(EvidenceItem.ingest_source_id == source_id)


ScopeDep = Annotated[Scope, Depends(scope_params)]


def _derived_evidence(workspace_id: uuid.UUID) -> Select[uuid.UUID]:
    """Evidence derived from a parent that has itself been imported as traffic."""
    child = aliased(EvidenceItem)
    parent = aliased(EvidenceItem)
    return (
        select(child.id)
        .join(parent, parent.id == child.derived_from_id)
        .where(
            child.workspace_id == workspace_id,
            or_(
                exists(select(Conversation.id).where(Conversation.evidence_id == parent.id)),
                exists(select(ProtocolEvent.id).where(ProtocolEvent.evidence_id == parent.id)),
            ),
        )
    )


def _counts_matched_once(scope: Scope) -> bool:
    """Matched endpoint records are left out when a view spans sources. A view of one evidence
    item or one live source shows everything that source recorded."""
    return scope.evidence_id is None and scope.ingest_source_id is None


def _conversations(
    workspace_id: uuid.UUID,
    scope: Scope,
    host: str | None = None,
    peer: str | None = None,
    *,
    derived_only: bool = False,
) -> Select[Conversation]:
    query = select(Conversation).where(Conversation.workspace_id == workspace_id)
    if scope.ingest_source_id is not None:
        query = query.where(Conversation.evidence_id.in_(_live_batches(scope.ingest_source_id)))
    if scope.evidence_id is not None:
        query = query.where(Conversation.evidence_id == scope.evidence_id)
    elif derived_only:
        query = query.where(Conversation.evidence_id.in_(_derived_evidence(workspace_id)))
    elif not scope.include_derived:
        query = query.where(Conversation.evidence_id.not_in(_derived_evidence(workspace_id)))
    if _counts_matched_once(scope) and not derived_only:
        # Across sources, a connection both Sysmon and the sensor recorded is counted once,
        # from the sensor's record (ADR 0031).
        query = query.where(Conversation.matched_conversation_id.is_(None))
    # A record is in a window when its time range overlaps it. An aggregated row counts in
    # every window its range touches.
    if scope.start is not None:
        query = query.where(func.coalesce(Conversation.last_ts, Conversation.ts) >= scope.start)
    if scope.end is not None:
        query = query.where(Conversation.ts < scope.end)
    if host is not None:
        query = query.where(or_(Conversation.orig_h == host, Conversation.resp_h == host))
    if peer is not None:
        query = query.where(or_(Conversation.orig_h == peer, Conversation.resp_h == peer))
    return query


def _events(workspace_id: uuid.UUID, scope: Scope) -> Select[ProtocolEvent]:
    query = select(ProtocolEvent).where(ProtocolEvent.workspace_id == workspace_id)
    if scope.ingest_source_id is not None:
        query = query.where(ProtocolEvent.evidence_id.in_(_live_batches(scope.ingest_source_id)))
    if scope.evidence_id is not None:
        query = query.where(ProtocolEvent.evidence_id == scope.evidence_id)
    elif not scope.include_derived:
        query = query.where(ProtocolEvent.evidence_id.not_in(_derived_evidence(workspace_id)))
    if scope.start is not None:
        query = query.where(ProtocolEvent.ts >= scope.start)
    if scope.end is not None:
        query = query.where(ProtocolEvent.ts < scope.end)
    return query


def _answered_sub(base: Any) -> ColumnElement[bool]:
    """Same rule as zeek_capture.answered_row, in SQL."""
    return or_(
        base.c.conn_state.in_(sorted(ANSWERED)),
        (base.c.proto == "udp") & (func.coalesce(base.c.resp_pkts, 0) > 0),
        (base.c.conn_state == "")
        & ((func.coalesce(base.c.resp_bytes, 0) > 0) | (func.coalesce(base.c.resp_pkts, 0) > 0)),
    )


def _sources(db: Session, base: Any) -> list[TrafficSource]:
    rows = db.execute(
        select(
            base.c.evidence_id,
            func.sum(base.c.record_count),
            func.count(),
            func.min(base.c.ts),
            func.max(func.coalesce(base.c.last_ts, base.c.ts)),
        ).group_by(base.c.evidence_id)
    ).all()
    if not rows:
        return []
    items = {
        e.id: e
        for e in db.scalars(select(EvidenceItem).where(EvidenceItem.id.in_([r[0] for r in rows])))
    }
    out = []
    # Batches from one live source are listed as one source, not one entry per batch.
    live: dict[uuid.UUID, TrafficSource] = {}
    for ev_id, records, count, first, last in rows:
        item = items.get(ev_id)
        if item is None:
            continue
        if item.ingest_source_id is not None:
            agg = live.get(item.ingest_source_id)
            if agg is None:
                agg = live[item.ingest_source_id] = TrafficSource(
                    evidence_id=None,
                    ingest_source_id=item.ingest_source_id,
                    filename="",
                    format=item.detected_format,
                    records=0,
                    rows=0,
                    first_seen=first,
                    last_seen=last,
                    batches=0,
                )
            agg.records += int(records)
            agg.rows += count
            agg.batches += 1
            if first is not None:
                agg.first_seen = min(agg.first_seen or first, first)
            if last is not None:
                agg.last_seen = max(agg.last_seen or last, last)
            continue
        out.append(
            TrafficSource(
                evidence_id=ev_id,
                filename=item.filename,
                format=item.detected_format,
                records=int(records),
                rows=count,
                first_seen=first,
                last_seen=last,
                derived_from_id=item.derived_from_id,
            )
        )
    if live:
        names = dict(
            db.execute(
                select(IngestSource.id, IngestSource.name).where(IngestSource.id.in_(live))
            ).all()
        )
        for source_id, agg in live.items():
            agg.filename = f"{names.get(source_id, 'live source')} (live)"
            out.append(agg)
    return sorted(out, key=lambda s: s.first_seen or datetime.min.replace(tzinfo=UTC))


@router.get("/workspaces/{workspace_id}/traffic/summary", response_model=TrafficSummary)
def summary(access: CanRead, db: Db, scope: ScopeDep) -> TrafficSummary:
    base = _conversations(access.id, scope).subquery()
    row = db.execute(
        select(
            func.coalesce(func.sum(base.c.record_count), 0),
            func.count(),
            func.coalesce(func.sum(base.c.orig_bytes), 0)
            + func.coalesce(func.sum(base.c.resp_bytes), 0),
            func.min(base.c.ts),
            func.max(func.coalesce(base.c.last_ts, base.c.ts)),
        )
    ).one()
    by_proto: dict[str, int] = {
        proto: int(n)
        for proto, n in db.execute(
            select(base.c.proto, func.sum(base.c.record_count)).group_by(base.c.proto)
        ).all()
    }
    ends = union_all(
        select(base.c.orig_h.label("ip")), select(base.c.resp_h.label("ip"))
    ).subquery()
    hosts = db.scalar(select(func.count(func.distinct(ends.c.ip)))) or 0
    events = _events(access.id, scope).subquery()
    by_event: dict[str, int] = dict(
        db.execute(select(events.c.protocol, func.count()).group_by(events.c.protocol)).all()
    )
    excluded = 0
    if scope.evidence_id is None and not scope.include_derived:
        derived = _conversations(access.id, scope, derived_only=True).subquery()
        excluded = int(db.scalar(select(func.coalesce(func.sum(derived.c.record_count), 0))) or 0)
    matched = 0
    if _counts_matched_once(scope):
        mq = select(func.count()).where(
            Conversation.workspace_id == access.id,
            Conversation.matched_conversation_id.is_not(None),
        )
        if scope.start is not None:
            mq = mq.where(Conversation.ts >= scope.start)
        if scope.end is not None:
            mq = mq.where(Conversation.ts < scope.end)
        matched = int(db.scalar(mq) or 0)
    return TrafficSummary(
        matched_records=matched,
        conversations=int(row[0]),
        rows=row[1],
        bytes=int(row[2]),
        first_seen=row[3],
        last_seen=row[4],
        hosts=hosts,
        by_proto=by_proto,
        events_by_protocol=by_event,
        excluded_records=excluded,
        sources=_sources(db, base),
    )


@router.get("/workspaces/{workspace_id}/traffic/hosts", response_model=list[TrafficHost])
def hosts(access: CanRead, db: Db, scope: ScopeDep, limit: Limit = 500) -> list[TrafficHost]:
    """Every address seen in conversations, with what it started and what it answered."""
    base = _conversations(access.id, scope).subquery()
    answered = case((_answered_sub(base), base.c.record_count), else_=0)
    ends = union_all(
        select(
            base.c.orig_h.label("ip"),
            base.c.record_count.label("started"),
            literal(0).label("answered"),
            func.coalesce(base.c.orig_bytes, 0).label("sent"),
            func.coalesce(base.c.resp_bytes, 0).label("received"),
            base.c.resp_h.label("peer"),
            base.c.ts.label("ts"),
            func.coalesce(base.c.last_ts, base.c.ts).label("last"),
        ),
        select(
            base.c.resp_h,
            literal(0),
            answered,
            func.coalesce(base.c.resp_bytes, 0),
            func.coalesce(base.c.orig_bytes, 0),
            base.c.orig_h,
            base.c.ts,
            func.coalesce(base.c.last_ts, base.c.ts),
        ),
    ).subquery()
    rows = db.execute(
        select(
            ends.c.ip,
            func.sum(ends.c.started),
            func.sum(ends.c.answered),
            func.sum(ends.c.sent),
            func.sum(ends.c.received),
            func.count(func.distinct(ends.c.peer)),
            func.min(ends.c.ts),
            func.max(ends.c.last),
        )
        .group_by(ends.c.ip)
        .order_by((func.sum(ends.c.sent) + func.sum(ends.c.received)).desc(), ends.c.ip)
        .limit(limit)
    ).all()
    assets = _assets_for(db, access.id, [r[0] for r in rows])
    out = []
    for ip, started, ans, sent, received, peers, first, last in rows:
        asset = assets.get(ip)
        out.append(
            TrafficHost(
                ip=ip,
                started=int(started),
                answered=int(ans),
                bytes_sent=int(sent),
                bytes_received=int(received),
                peers=peers,
                first_seen=first,
                last_seen=last,
                asset_id=asset[0] if asset else None,
                asset_name=asset[1] if asset else "",
            )
        )
    return out


def _assets_for(
    db: Session, workspace_id: uuid.UUID, ips: list[str]
) -> dict[str, tuple[uuid.UUID, str]]:
    """Map addresses to assets that currently hold them as an identifier. An address held by
    more than one asset is left unmatched rather than guessed."""
    if not ips:
        return {}
    rows = db.execute(
        select(AssetIdentifier.value, Asset.id, Asset.name)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(
            AssetIdentifier.workspace_id == workspace_id,
            AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
            AssetIdentifier.valid_to.is_(None),
            AssetIdentifier.value.in_(ips),
        )
    ).all()
    found: dict[str, set[tuple[uuid.UUID, str]]] = {}
    for value, asset_id, name in rows:
        found.setdefault(value, set()).add((asset_id, name))
    return {ip: next(iter(s)) for ip, s in found.items() if len(s) == 1}


def _pairs(base: Any) -> Select[Any]:
    return select(
        base.c.orig_h,
        base.c.resp_h,
        base.c.proto,
        base.c.resp_p,
        func.max(base.c.service),
        func.sum(base.c.record_count),
        func.coalesce(func.sum(base.c.orig_bytes), 0),
        func.coalesce(func.sum(base.c.resp_bytes), 0),
        func.min(base.c.ts),
        func.max(func.coalesce(base.c.last_ts, base.c.ts)),
        func.sum(case((_answered_sub(base), base.c.record_count), else_=0)),
    ).group_by(base.c.orig_h, base.c.resp_h, base.c.proto, base.c.resp_p)


@router.get("/workspaces/{workspace_id}/traffic/communications", response_model=list[Communication])
def communications(
    access: CanRead, db: Db, scope: ScopeDep, host: Host = None, limit: Limit = 500
) -> list[Communication]:
    """Who talked to whom on which port, largest first."""
    base = _conversations(access.id, scope, _host(host)).subquery()
    total = func.coalesce(func.sum(base.c.orig_bytes), 0) + func.coalesce(
        func.sum(base.c.resp_bytes), 0
    )
    rows = db.execute(
        _pairs(base)
        .order_by(total.desc(), func.sum(base.c.record_count).desc(), base.c.orig_h, base.c.resp_h)
        .limit(limit)
    ).all()
    return [
        Communication(
            orig_h=r[0],
            resp_h=r[1],
            proto=r[2],
            resp_p=r[3],
            service=r[4] or "",
            conversations=int(r[5]),
            orig_bytes=int(r[6]),
            resp_bytes=int(r[7]),
            first_seen=r[8],
            last_seen=r[9],
            answered=int(r[10]),
        )
        for r in rows
    ]


def _window(
    db: Session, workspace_id: uuid.UUID, scope: Scope, host: str | None
) -> tuple[WindowSummary, dict[PairKey, Any], bool]:
    base = _conversations(workspace_id, scope, host).subquery()
    rows = db.execute(_pairs(base).limit(MAX_PAIRS + 1)).all()
    pairs: dict[PairKey, Any] = {(r[0], r[1], r[2], r[3]): r for r in rows[:MAX_PAIRS]}
    assert scope.start is not None and scope.end is not None
    summary = WindowSummary(
        start=scope.start,
        end=scope.end,
        records=sum(int(r[5]) for r in pairs.values()),
        pairs=len(pairs),
        bytes=sum(int(r[6]) + int(r[7]) for r in pairs.values()),
        sources=_sources(db, base),
    )
    return summary, pairs, len(rows) > MAX_PAIRS


def _moved(x: int, y: int, floor: int) -> bool:
    low, high = min(x, y), max(x, y)
    return high - low >= floor and high >= 2 * max(low, 1)


@router.get("/workspaces/{workspace_id}/traffic/compare", response_model=TrafficComparison)
def compare(
    access: CanRead,
    db: Db,
    a_start: datetime,
    a_end: datetime,
    b_start: datetime,
    b_end: datetime,
    evidence_id: uuid.UUID | None = None,
    host: Host = None,
    include_derived: bool = False,
    ingest_source_id: uuid.UUID | None = None,
    limit: Limit = 200,
) -> TrafficComparison:
    """Compare communicating pairs between window A and window B: pairs seen only in B, pairs
    seen only in A, and pairs whose records or bytes at least doubled or halved."""
    a = scope_params(evidence_id, a_start, a_end, include_derived, ingest_source_id)
    b = replace(a, start=_utc(b_start), end=_utc(b_end))
    if b.start is not None and b.end is not None and b.start >= b.end:
        raise _unprocessable("b_start must be before b_end.")
    ip = _host(host)
    a_sum, a_pairs, a_trunc = _window(db, access.id, a, ip)
    b_sum, b_pairs, b_trunc = _window(db, access.id, b, ip)

    def change(key: PairKey) -> PairChange:
        ra, rb = a_pairs.get(key), b_pairs.get(key)
        either = rb if rb is not None else ra
        return PairChange(
            orig_h=key[0],
            resp_h=key[1],
            proto=key[2],
            resp_p=key[3],
            service=(either[4] if either is not None else "") or "",
            a_records=int(ra[5]) if ra else 0,
            b_records=int(rb[5]) if rb else 0,
            a_bytes=int(ra[6]) + int(ra[7]) if ra else 0,
            b_bytes=int(rb[6]) + int(rb[7]) if rb else 0,
            a_first=ra[8] if ra else None,
            a_last=ra[9] if ra else None,
            b_first=rb[8] if rb else None,
            b_last=rb[9] if rb else None,
        )

    new = [change(k) for k in b_pairs.keys() - a_pairs.keys()]
    gone = [change(k) for k in a_pairs.keys() - b_pairs.keys()]
    both = [change(k) for k in a_pairs.keys() & b_pairs.keys()]
    changed = [
        c
        for c in both
        if _moved(c.a_records, c.b_records, MIN_RECORD_CHANGE)
        or _moved(c.a_bytes, c.b_bytes, MIN_BYTE_CHANGE)
    ]

    def ranked(items: list[PairChange], key: Any) -> PairList:
        items.sort(key=key, reverse=True)
        return PairList(total=len(items), items=items[:limit])

    return TrafficComparison(
        a=a_sum,
        b=b_sum,
        new_in_b=ranked(new, lambda c: (c.b_records, c.b_bytes, c.orig_h)),
        not_seen_in_b=ranked(gone, lambda c: (c.a_records, c.a_bytes, c.orig_h)),
        changed=ranked(changed, lambda c: (abs(c.b_records - c.a_records), c.orig_h)),
        unchanged=len(both) - len(changed),
        truncated=a_trunc or b_trunc,
    )


@router.get(
    "/workspaces/{workspace_id}/traffic/conversations", response_model=Page[ConversationOut]
)
def list_conversations(
    access: CanRead,
    db: Db,
    scope: ScopeDep,
    host: Host = None,
    peer: Host = None,
    proto: Annotated[str | None, Query(pattern="^(tcp|udp|icmp)$")] = None,
    port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    newest_first: bool = False,
) -> Page[ConversationOut]:
    query = _conversations(access.id, scope, _host(host), _host(peer))
    if proto is not None:
        query = query.where(Conversation.proto == proto)
    if port is not None:
        query = query.where(Conversation.resp_p == port)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    order = (
        (Conversation.ts.desc(), Conversation.uid)
        if newest_first
        else (
            Conversation.ts,
            Conversation.uid,
        )
    )
    rows = db.scalars(query.order_by(*order).offset(offset).limit(limit))
    return Page(
        items=[ConversationOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )


def _filters(c: Conversation) -> tuple[str, str]:
    """Filters that select this conversation's packets in tcpdump and in Wireshark. Every value
    comes from a validated address or an integer port, never from free text. A port of 0 means
    the source did not record one and is left out."""
    v6 = ":" in c.orig_h
    ip = "ipv6" if v6 else "ip"
    if c.proto in ("tcp", "udp"):
        ports = [p for p in (c.orig_p, c.resp_p) if p > 0]
        bpf = " and ".join(
            [f"{c.proto} and host {c.orig_h} and host {c.resp_h}"] + [f"port {p}" for p in ports]
        )
        display = " && ".join(
            [f"{ip}.addr == {c.orig_h} && {ip}.addr == {c.resp_h}"]
            + [f"{c.proto}.port == {p}" for p in ports]
        )
    elif c.proto == "icmp":
        icmp = "icmp6" if v6 else "icmp"
        bpf = f"{icmp} and host {c.orig_h} and host {c.resp_h}"
        display = f"{icmp} && {ip}.addr == {c.orig_h} && {ip}.addr == {c.resp_h}"
    else:
        bpf = f"host {c.orig_h} and host {c.resp_h}"
        display = f"{ip}.addr == {c.orig_h} && {ip}.addr == {c.resp_h}"
    return bpf, display


MATCH_RULE = (
    "Same protocol, addresses and ports, start times within a few seconds, and no other record "
    "fits either side."
)


def _endpoint(db: Session, workspace_id: uuid.UUID, row: Conversation) -> MatchedEndpoint:
    """The Sysmon network event stored with this endpoint connection record: same batch, time
    and addresses."""
    ev = db.scalar(
        select(EndpointEvent)
        .where(
            EndpointEvent.workspace_id == workspace_id,
            EndpointEvent.evidence_id == row.evidence_id,
            EndpointEvent.event_id == 3,
            EndpointEvent.ts == row.ts,
            EndpointEvent.orig_h == row.orig_h,
            EndpointEvent.orig_p == row.orig_p,
            EndpointEvent.resp_h == row.resp_h,
            EndpointEvent.resp_p == row.resp_p,
        )
        .limit(1)
    )
    out = MatchedEndpoint(
        rule=MATCH_RULE,
        conversation_id=row.id,
        evidence_id=row.evidence_id,
        delta_ms=row.match_delta_ms,
    )
    if ev is not None:
        out.computer, out.image, out.user_name = ev.computer, ev.image, ev.user_name
        out.process_guid = ev.process_guid
        if ev.process_guid:
            start = db.scalar(
                select(EndpointEvent.command_line).where(
                    EndpointEvent.workspace_id == workspace_id,
                    EndpointEvent.process_guid == ev.process_guid,
                    EndpointEvent.event_id == 1,
                )
            )
            out.command_line = start or ""
    return out


@router.get(
    "/workspaces/{workspace_id}/traffic/conversations/{conversation_id}",
    response_model=ConversationDetail,
)
def get_conversation(conversation_id: uuid.UUID, access: CanRead, db: Db) -> ConversationDetail:
    conv = db.get(Conversation, conversation_id)
    if conv is None or conv.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation not found.")
    item = db.get(EvidenceItem, conv.evidence_id)
    assert item is not None
    # Packets live in a capture: this record's own evidence, or the capture it was derived from.
    capture = item
    if item.detected_format != EvidenceFormat.PCAP and item.derived_from_id is not None:
        parent = db.get(EvidenceItem, item.derived_from_id)
        if parent is not None and parent.detected_format == EvidenceFormat.PCAP:
            capture = parent
    events = db.scalars(
        select(ProtocolEvent)
        .where(
            ProtocolEvent.workspace_id == access.id,
            ProtocolEvent.evidence_id == conv.evidence_id,
            ProtocolEvent.uid == conv.uid,
            ProtocolEvent.uid != "",
        )
        .order_by(ProtocolEvent.ts)
        .limit(500)
    )
    bpf, display = _filters(conv)
    end = conv.last_ts or conv.ts + timedelta(seconds=conv.duration or 0)
    endpoint_rows = (
        [conv]
        if conv.matched_conversation_id is not None
        else list(
            db.scalars(
                select(Conversation)
                .where(
                    Conversation.workspace_id == access.id,
                    Conversation.matched_conversation_id == conv.id,
                )
                .limit(10)
            )
        )
    )
    return ConversationDetail(
        endpoints=[_endpoint(db, access.id, r) for r in endpoint_rows],
        conversation=ConversationOut.model_validate(conv),
        events=[ProtocolEventOut.model_validate(e) for e in events],
        packets=PacketReference(
            evidence_id=capture.id,
            filename=capture.filename,
            sha256=capture.sha256,
            is_capture=capture.detected_format == EvidenceFormat.PCAP,
            bpf_filter=bpf,
            display_filter=display,
            start=conv.ts,
            end=end,
        ),
    )


@router.get("/workspaces/{workspace_id}/traffic/events", response_model=Page[ProtocolEventOut])
def list_events(
    access: CanRead,
    db: Db,
    scope: ScopeDep,
    protocol: Annotated[
        str | None, Query(pattern="^(dns|http|tls|dhcp|smb|kerberos|dce_rpc|rdp|ssh)$")
    ] = None,
    host: Host = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[ProtocolEventOut]:
    query = _events(access.id, scope)
    if protocol is not None:
        query = query.where(ProtocolEvent.protocol == protocol)
    ip = _host(host)
    if ip is not None:
        query = query.where(or_(ProtocolEvent.orig_h == ip, ProtocolEvent.resp_h == ip))
    if q:
        query = query.where(ProtocolEvent.summary.icontains(q, autoescape=True))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(ProtocolEvent.ts, ProtocolEvent.id).offset(offset).limit(limit)
    )
    return Page(
        items=[ProtocolEventOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.get(
    "/workspaces/{workspace_id}/traffic/endpoint-events", response_model=Page[EndpointEventOut]
)
def list_endpoint_events(
    access: CanRead,
    db: Db,
    scope: ScopeDep,
    kind: Annotated[
        str | None,
        Query(
            pattern="^(process_create|network_connect|process_access|file_create|registry_set"
            "|dns_query)$"
        ),
    ] = None,
    computer: Annotated[str | None, Query(max_length=253)] = None,
    host: Host = None,
    process_guid: Annotated[str | None, Query(max_length=64)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[EndpointEventOut]:
    """Sysmon events: process starts, connections with their process, process access, and
    credential file and registry writes. Command lines are shown as text, never run."""
    query = select(EndpointEvent).where(EndpointEvent.workspace_id == access.id)
    if scope.ingest_source_id is not None:
        query = query.where(EndpointEvent.evidence_id.in_(_live_batches(scope.ingest_source_id)))
    if scope.evidence_id is not None:
        query = query.where(EndpointEvent.evidence_id == scope.evidence_id)
    if scope.start is not None:
        query = query.where(EndpointEvent.ts >= scope.start)
    if scope.end is not None:
        query = query.where(EndpointEvent.ts < scope.end)
    if kind is not None:
        query = query.where(EndpointEvent.kind == kind)
    if computer:
        query = query.where(EndpointEvent.computer == computer.strip().lower())
    if process_guid:
        query = query.where(
            or_(
                EndpointEvent.process_guid == process_guid,
                EndpointEvent.parent_process_guid == process_guid,
            )
        )
    ip = _host(host)
    if ip is not None:
        query = query.where(or_(EndpointEvent.orig_h == ip, EndpointEvent.resp_h == ip))
    if q:
        query = query.where(
            or_(
                EndpointEvent.image.icontains(q, autoescape=True),
                EndpointEvent.command_line.icontains(q, autoescape=True),
                EndpointEvent.target.icontains(q, autoescape=True),
                EndpointEvent.user_name.icontains(q, autoescape=True),
            )
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(EndpointEvent.ts, EndpointEvent.id).offset(offset).limit(limit)
    )
    return Page(
        items=[EndpointEventOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )
