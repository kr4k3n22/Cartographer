"""Read-only views over conversations and protocol events reconstructed from packet captures.

Every query is filtered by the caller's workspace here and again by row-level security.
Nothing in these responses is inferred: it is what Zeek reported for the stored capture.
"""

import ipaddress
import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import Select, case, func, literal, or_, select, union_all
from sqlalchemy.orm import Session

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import (
    Communication,
    ConversationDetail,
    ConversationOut,
    PacketReference,
    Page,
    ProtocolEventOut,
    TrafficHost,
    TrafficSummary,
)
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EvidenceItem,
    IdentifierKind,
    ProtocolEvent,
)
from cartographer.core.parsers.zeek_capture import ANSWERED

router = APIRouter(tags=["traffic"])

Host = Annotated[str | None, Query(max_length=45)]
Limit = Annotated[int, Query(ge=1, le=1000)]


def _host(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "host must be an IP address."
        ) from exc


def _conversations(
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID | None,
    host: str | None,
    peer: str | None = None,
) -> Select[Conversation]:
    query = select(Conversation).where(Conversation.workspace_id == workspace_id)
    if evidence_id is not None:
        query = query.where(Conversation.evidence_id == evidence_id)
    if host is not None:
        query = query.where(or_(Conversation.orig_h == host, Conversation.resp_h == host))
    if peer is not None:
        query = query.where(or_(Conversation.orig_h == peer, Conversation.resp_h == peer))
    return query


@router.get("/workspaces/{workspace_id}/traffic/summary", response_model=TrafficSummary)
def summary(access: CanRead, db: Db, evidence_id: uuid.UUID | None = None) -> TrafficSummary:
    base = _conversations(access.id, evidence_id, None).subquery()
    row = db.execute(
        select(
            func.count(),
            func.coalesce(func.sum(base.c.orig_bytes), 0)
            + func.coalesce(func.sum(base.c.resp_bytes), 0),
            func.min(base.c.ts),
            func.max(base.c.ts),
        )
    ).one()
    by_proto: dict[str, int] = dict(
        db.execute(select(base.c.proto, func.count()).group_by(base.c.proto)).all()
    )
    ends = union_all(
        select(base.c.orig_h.label("ip")), select(base.c.resp_h.label("ip"))
    ).subquery()
    hosts = db.scalar(select(func.count(func.distinct(ends.c.ip)))) or 0
    events = select(ProtocolEvent.protocol, func.count()).where(
        ProtocolEvent.workspace_id == access.id
    )
    if evidence_id is not None:
        events = events.where(ProtocolEvent.evidence_id == evidence_id)
    by_event: dict[str, int] = dict(db.execute(events.group_by(ProtocolEvent.protocol)).all())
    return TrafficSummary(
        conversations=row[0],
        bytes=int(row[1]),
        first_seen=row[2],
        last_seen=row[3],
        hosts=hosts,
        by_proto=by_proto,
        events_by_protocol=by_event,
    )


@router.get("/workspaces/{workspace_id}/traffic/hosts", response_model=list[TrafficHost])
def hosts(
    access: CanRead,
    db: Db,
    evidence_id: uuid.UUID | None = None,
    limit: Limit = 500,
) -> list[TrafficHost]:
    """Every address seen in conversations, with what it started and what it answered."""
    base = _conversations(access.id, evidence_id, None).subquery()
    answered = case((_answered_sub(base), 1), else_=0)
    ends = union_all(
        select(
            base.c.orig_h.label("ip"),
            literal(1).label("started"),
            literal(0).label("answered"),
            func.coalesce(base.c.orig_bytes, 0).label("sent"),
            func.coalesce(base.c.resp_bytes, 0).label("received"),
            base.c.resp_h.label("peer"),
            base.c.ts.label("ts"),
        ),
        select(
            base.c.resp_h,
            literal(0),
            answered,
            func.coalesce(base.c.resp_bytes, 0),
            func.coalesce(base.c.orig_bytes, 0),
            base.c.orig_h,
            base.c.ts,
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
            func.max(ends.c.ts),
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


def _answered_sub(base: Any) -> Any:
    return or_(
        base.c.conn_state.in_(sorted(ANSWERED)),
        (base.c.proto == "udp") & (func.coalesce(base.c.resp_pkts, 0) > 0),
    )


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


@router.get("/workspaces/{workspace_id}/traffic/communications", response_model=list[Communication])
def communications(
    access: CanRead,
    db: Db,
    evidence_id: uuid.UUID | None = None,
    host: Host = None,
    limit: Limit = 500,
) -> list[Communication]:
    """Who talked to whom on which port, largest first."""
    base = _conversations(access.id, evidence_id, _host(host)).subquery()
    total = func.coalesce(func.sum(base.c.orig_bytes), 0) + func.coalesce(
        func.sum(base.c.resp_bytes), 0
    )
    rows = db.execute(
        select(
            base.c.orig_h,
            base.c.resp_h,
            base.c.proto,
            base.c.resp_p,
            func.max(base.c.service),
            func.count(),
            func.coalesce(func.sum(base.c.orig_bytes), 0),
            func.coalesce(func.sum(base.c.resp_bytes), 0),
            func.min(base.c.ts),
            func.max(base.c.ts),
            func.sum(case((_answered_sub(base), 1), else_=0)),
        )
        .group_by(base.c.orig_h, base.c.resp_h, base.c.proto, base.c.resp_p)
        .order_by(total.desc(), func.count().desc(), base.c.orig_h, base.c.resp_h)
        .limit(limit)
    ).all()
    return [
        Communication(
            orig_h=r[0],
            resp_h=r[1],
            proto=r[2],
            resp_p=r[3],
            service=r[4] or "",
            conversations=r[5],
            orig_bytes=int(r[6]),
            resp_bytes=int(r[7]),
            first_seen=r[8],
            last_seen=r[9],
            answered=int(r[10]),
        )
        for r in rows
    ]


@router.get(
    "/workspaces/{workspace_id}/traffic/conversations", response_model=Page[ConversationOut]
)
def list_conversations(
    access: CanRead,
    db: Db,
    evidence_id: uuid.UUID | None = None,
    host: Host = None,
    peer: Host = None,
    proto: Annotated[str | None, Query(pattern="^(tcp|udp|icmp)$")] = None,
    port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[ConversationOut]:
    query = _conversations(access.id, evidence_id, _host(host), _host(peer))
    if proto is not None:
        query = query.where(Conversation.proto == proto)
    if port is not None:
        query = query.where(Conversation.resp_p == port)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.order_by(Conversation.ts, Conversation.uid).offset(offset).limit(limit))
    return Page(
        items=[ConversationOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )


def _filters(c: Conversation) -> tuple[str, str]:
    """Filters that select this conversation's packets in tcpdump and in Wireshark. Every value
    comes from a validated address or an integer port, never from free text."""
    v6 = ":" in c.orig_h
    ip = "ipv6" if v6 else "ip"
    if c.proto in ("tcp", "udp"):
        bpf = (
            f"{c.proto} and host {c.orig_h} and host {c.resp_h} "
            f"and port {c.orig_p} and port {c.resp_p}"
        )
        display = (
            f"{ip}.addr == {c.orig_h} && {ip}.addr == {c.resp_h} && "
            f"{c.proto}.port == {c.orig_p} && {c.proto}.port == {c.resp_p}"
        )
    else:
        icmp = "icmp6" if v6 else "icmp"
        bpf = f"{icmp} and host {c.orig_h} and host {c.resp_h}"
        display = f"{icmp} && {ip}.addr == {c.orig_h} && {ip}.addr == {c.resp_h}"
    return bpf, display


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
    events = db.scalars(
        select(ProtocolEvent)
        .where(
            ProtocolEvent.workspace_id == access.id,
            ProtocolEvent.evidence_id == conv.evidence_id,
            ProtocolEvent.uid == conv.uid,
        )
        .order_by(ProtocolEvent.ts)
        .limit(500)
    )
    bpf, display = _filters(conv)
    end = conv.ts + timedelta(seconds=conv.duration or 0)
    return ConversationDetail(
        conversation=ConversationOut.model_validate(conv),
        events=[ProtocolEventOut.model_validate(e) for e in events],
        packets=PacketReference(
            evidence_id=item.id,
            filename=item.filename,
            sha256=item.sha256,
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
    evidence_id: uuid.UUID | None = None,
    protocol: Annotated[str | None, Query(pattern="^(dns|http|tls|dhcp|smb)$")] = None,
    host: Host = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[ProtocolEventOut]:
    query = select(ProtocolEvent).where(ProtocolEvent.workspace_id == access.id)
    if evidence_id is not None:
        query = query.where(ProtocolEvent.evidence_id == evidence_id)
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
