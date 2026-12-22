"""Workspace overview: counts with the denominator each one is taken from.

Every number here is a count of stored rows. Nothing is estimated, and each section says what it
counts so the page can print the denominator next to the number.
"""

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, distinct, exists, func, select, tuple_
from sqlalchemy.orm import Session

from cartographer.core import detections
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    EndpointEvent,
    EvidenceItem,
    Finding,
    HostObservation,
    Hypothesis,
    IdentifierKind,
    ImportJob,
    IngestSource,
    LifecycleState,
    ProtocolEvent,
    ReviewState,
)

MAX_DAYS = 92
# A source that had records before but none in this many hours before the end of the window is
# called quiet.
QUIET_HOURS = 24


def _utc(d: datetime) -> datetime:
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


def latest_record(db: Session, ws: uuid.UUID) -> datetime | None:
    """The newest timestamp across connection, protocol and endpoint records."""
    values = [
        db.scalar(select(func.max(Conversation.ts)).where(Conversation.workspace_id == ws)),
        db.scalar(select(func.max(ProtocolEvent.ts)).where(ProtocolEvent.workspace_id == ws)),
        db.scalar(select(func.max(EndpointEvent.ts)).where(EndpointEvent.workspace_id == ws)),
    ]
    present = [v for v in values if v is not None]
    return max(present) if present else None


def window(
    db: Session, ws: uuid.UUID, days: int, end: datetime | None
) -> tuple[datetime, datetime]:
    """``days`` whole UTC days ending with the day of ``end`` (default: the newest record, or
    now when there are none)."""
    end = _utc(end) if end else (latest_record(db, ws) or datetime.now(UTC))
    last_day = end.replace(hour=0, minute=0, second=0, microsecond=0)
    return last_day - timedelta(days=days - 1), last_day + timedelta(days=1)


def _assets(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    by_state = dict(
        db.execute(
            select(Asset.assessment_state, func.count())
            .where(Asset.workspace_id == ws)
            .group_by(Asset.assessment_state)
        ).all()
    )
    by_lifecycle = dict(
        db.execute(
            select(Asset.lifecycle_state, func.count())
            .where(Asset.workspace_id == ws)
            .group_by(Asset.lifecycle_state)
        ).all()
    )
    by_source = dict(
        db.execute(
            select(Asset.source_kind, func.count())
            .where(Asset.workspace_id == ws)
            .group_by(Asset.source_kind)
        ).all()
    )
    address = and_(
        AssetIdentifier.workspace_id == ws,
        AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
        AssetIdentifier.valid_to.is_(None),
    )
    not_retired = Asset.lifecycle_state != LifecycleState.RETIRED
    with_address = db.scalar(
        select(func.count(distinct(AssetIdentifier.asset_id)))
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(address, not_retired)
    )
    seen_ip = exists().where(
        Conversation.workspace_id == ws,
        Conversation.ts >= start,
        Conversation.ts < end,
        (Conversation.orig_h == AssetIdentifier.value)
        | (Conversation.resp_h == AssetIdentifier.value),
    )
    seen = db.scalar(
        select(func.count(distinct(AssetIdentifier.asset_id)))
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(address, not_retired, seen_ip)
    )
    unseen = db.execute(
        select(Asset.id, Asset.name)
        .where(
            Asset.workspace_id == ws,
            not_retired,
            Asset.id.in_(select(AssetIdentifier.asset_id).where(address)),
            ~Asset.id.in_(select(AssetIdentifier.asset_id).where(address, seen_ip)),
        )
        .order_by(Asset.name)
        .limit(10)
    ).all()
    return {
        "total": sum(by_state.values()),
        "by_assessment": {str(k): v for k, v in by_state.items()},
        "by_lifecycle": {str(k): v for k, v in by_lifecycle.items()},
        "by_source": {str(k): v for k, v in by_source.items()},
        "with_address": with_address or 0,
        "seen_in_window": seen or 0,
        "unseen_examples": [{"id": str(i), "name": n} for i, n in unseen],
    }


def _communications(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    in_window = and_(
        Conversation.workspace_id == ws,
        Conversation.ts >= start,
        Conversation.ts < end,
        # A connection Sysmon and the sensor both recorded counts once (ADR 0031).
        Conversation.matched_conversation_id.is_(None),
    )
    pair = tuple_(Conversation.orig_h, Conversation.resp_h)
    pairs = db.scalar(select(func.count(distinct(pair))).where(in_window)) or 0
    records = db.scalar(
        select(func.coalesce(func.sum(Conversation.record_count), 0)).where(in_window)
    )
    earlier = select(Conversation.orig_h, Conversation.resp_h).where(
        Conversation.workspace_id == ws, Conversation.ts < start
    )
    has_earlier = db.scalar(select(exists(earlier)))
    new_pairs = (
        db.scalar(select(func.count(distinct(pair))).where(in_window, ~pair.in_(earlier)))
        if has_earlier
        else None
    )
    return {
        "pairs": pairs,
        "records": int(records or 0),
        # None when there is nothing before the window to compare with.
        "new_pairs": new_pairs,
    }


def _findings(db: Session, ws: uuid.UUID) -> dict[str, Any]:
    rows = db.execute(
        select(Finding.verification, Finding.severity, Finding.review_status, func.count())
        .where(Finding.workspace_id == ws)
        .group_by(Finding.verification, Finding.severity, Finding.review_status)
    ).all()
    by_verification: Counter[str] = Counter()
    open_by_severity: Counter[str] = Counter()
    in_review = 0
    for verification, severity, review, n in rows:
        by_verification[verification] += n
        if verification != "disproven":
            open_by_severity[severity] += n
        if review == "in_review":
            in_review += n
    hypotheses = dict(
        db.execute(
            select(Hypothesis.status, func.count())
            .where(Hypothesis.workspace_id == ws)
            .group_by(Hypothesis.status)
        ).all()
    )
    return {
        "total": sum(by_verification.values()),
        "by_verification": dict(by_verification),
        "open_by_severity": dict(open_by_severity),
        "in_review": in_review,
        "hypotheses": {str(k): v for k, v in hypotheses.items()},
    }


def _detections(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    hits, _ = detections.run(db, ws, start, end, None)
    active = Counter(h.rule for h in hits if h.suppressed_by is None)
    titles = {h.rule: h.title for h in hits}
    return {
        "matches": sum(active.values()),
        "suppressed": sum(1 for h in hits if h.suppressed_by is not None),
        "by_rule": [
            {"id": rid, "title": titles[rid], "count": n} for rid, n in active.most_common(6)
        ],
    }


def _imports(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    uploaded = db.scalar(
        select(func.count()).where(
            EvidenceItem.workspace_id == ws,
            EvidenceItem.uploaded_at >= start,
            EvidenceItem.uploaded_at < end,
        )
    )
    jobs = dict(
        db.execute(
            select(ImportJob.status, func.count())
            .where(
                ImportJob.workspace_id == ws,
                ImportJob.created_at >= start,
                ImportJob.created_at < end,
            )
            .group_by(ImportJob.status)
        ).all()
    )
    failed = db.execute(
        select(
            ImportJob.id,
            ImportJob.evidence_id,
            EvidenceItem.filename,
            ImportJob.error,
            ImportJob.created_at,
        )
        .join(EvidenceItem, EvidenceItem.id == ImportJob.evidence_id)
        .where(ImportJob.workspace_id == ws, ImportJob.status == "failed")
        .order_by(ImportJob.created_at.desc())
        .limit(5)
    ).all()
    pending = db.scalar(
        select(func.count()).where(
            HostObservation.workspace_id == ws,
            HostObservation.review_state == ReviewState.PENDING,
        )
    )
    return {
        "evidence_uploaded": uploaded or 0,
        "jobs": {str(k): v for k, v in jobs.items()},
        "recent_failures": [
            {
                "evidence_id": str(r.evidence_id),
                "filename": r.filename,
                "error": r.error[:300],
                "at": r.created_at,
            }
            for r in failed
        ],
        "pending_observations": pending or 0,
    }


def _collection(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    days = (end - start).days
    day0 = start

    def series(rows: list[Any]) -> list[int]:
        out = [0] * days
        for day, n in rows:
            i = (_utc(day) - day0).days
            if 0 <= i < days:
                out[i] = int(n)
        return out

    sources: list[dict[str, Any]] = []
    day = func.date_trunc("day", Conversation.ts, "UTC")
    rows = db.execute(
        select(day, func.coalesce(func.sum(Conversation.record_count), 0))
        .where(
            Conversation.workspace_id == ws,
            Conversation.ts >= start,
            Conversation.ts < end,
            Conversation.matched_conversation_id.is_(None),
        )
        .group_by(day)
    ).all()
    last = db.scalar(select(func.max(Conversation.ts)).where(Conversation.workspace_id == ws))
    sources.append(
        {"id": "connections", "label": "Connections", "days": series(list(rows)), "last": last}
    )

    pday = func.date_trunc("day", ProtocolEvent.ts, "UTC")
    prows = db.execute(
        select(ProtocolEvent.protocol, pday, func.count())
        .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.ts >= start, ProtocolEvent.ts < end)
        .group_by(ProtocolEvent.protocol, pday)
    ).all()
    plast = dict(
        db.execute(
            select(ProtocolEvent.protocol, func.max(ProtocolEvent.ts))
            .where(ProtocolEvent.workspace_id == ws)
            .group_by(ProtocolEvent.protocol)
        ).all()
    )
    for proto in sorted(plast):
        sources.append(
            {
                "id": f"protocol:{proto}",
                "label": proto.upper() if len(proto) <= 4 else proto.capitalize(),
                "days": series([(d, n) for p, d, n in prows if p == proto]),
                "last": plast[proto],
            }
        )

    eday = func.date_trunc("day", EndpointEvent.ts, "UTC")
    erows = db.execute(
        select(eday, func.count())
        .where(EndpointEvent.workspace_id == ws, EndpointEvent.ts >= start, EndpointEvent.ts < end)
        .group_by(eday)
    ).all()
    elast = db.scalar(select(func.max(EndpointEvent.ts)).where(EndpointEvent.workspace_id == ws))
    if elast is not None:
        sources.append(
            {"id": "endpoint", "label": "Sysmon", "days": series(list(erows)), "last": elast}
        )
    sources = [s for s in sources if s["last"] is not None]

    live = db.execute(
        select(
            IngestSource.id,
            IngestSource.name,
            IngestSource.kind,
            IngestSource.last_seen_at,
            IngestSource.revoked_at,
        )
        .where(IngestSource.workspace_id == ws)
        .order_by(IngestSource.name)
    ).all()

    gaps: list[str] = []
    quiet_after = end - timedelta(hours=QUIET_HOURS)
    for s in sources:
        empty = sum(1 for n in s["days"] if n == 0)
        if s["last"] < quiet_after:
            gaps.append(f"{s['label']}: no records in the last {QUIET_HOURS} hours of the window.")
        if 0 < empty < days and any(s["days"]):
            gaps.append(f"{s['label']}: {empty} of {days} days with no records.")
        elif not any(s["days"]):
            gaps.append(f"{s['label']}: no records in the window (records exist before it).")
    for src in live:
        if src.revoked_at is None and (src.last_seen_at is None or src.last_seen_at < quiet_after):
            gaps.append(
                f"Live source {src.name}: no batch in the last {QUIET_HOURS} hours of the window."
                if src.last_seen_at
                else f"Live source {src.name}: has never sent a batch."
            )
    return {
        "day_starts": [day0 + timedelta(days=i) for i in range(days)],
        "sources": sources,
        "live_sources": [
            {
                "id": str(r.id),
                "name": r.name,
                "kind": str(r.kind),
                "last_seen_at": r.last_seen_at,
                "revoked": r.revoked_at is not None,
            }
            for r in live
        ],
        "gaps": gaps,
    }


def overview(db: Session, ws: uuid.UUID, days: int, end: datetime | None = None) -> dict[str, Any]:
    start, stop = window(db, ws, days, end)
    return {
        "start": start,
        "end": stop,
        "days": days,
        "assets": _assets(db, ws, start, stop),
        "communications": _communications(db, ws, start, stop),
        "findings": _findings(db, ws),
        "detections": _detections(db, ws, start, stop),
        "imports": _imports(db, ws, start, stop),
        "collection": _collection(db, ws, start, stop),
    }
