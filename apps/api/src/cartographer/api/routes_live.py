"""The live view of traffic: the newest connections between devices, pair by pair and one by
one, as live sources and folder sources deliver them (ADR 0035).

Everything here is what the sources recorded. The only comparison is with a baseline the
analyst chooses, and it says only whether the baseline had the pair before the window.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import case, func, select

from cartographer.api.deps import CanRead, Db
from cartographer.api.routes_traffic import (
    Host,
    Scope,
    _answered_sub,
    _assets_for,
    _conversations,
    _counts_matched_once,
    _host,
)
from cartographer.api.schemas import (
    ConversationOut,
    LiveBatch,
    LivePair,
    LiveTraffic,
)
from cartographer.core.models import (
    Baseline,
    BaselineEntry,
    BaselineStatus,
    Conversation,
    EvidenceItem,
    ImportJob,
    IngestSource,
    JobStatus,
)

router = APIRouter(tags=["traffic"])

SLICES = 30
MAX_PAIRS = 300
# Records stamped further ahead than this (a host with a wrong clock) do not set the window.
CLOCK_SLACK = timedelta(minutes=5)


@router.get("/workspaces/{workspace_id}/traffic/live", response_model=LiveTraffic)
def live(
    access: CanRead,
    db: Db,
    minutes: Annotated[int, Query(ge=1, le=1440)] = 15,
    evidence_id: uuid.UUID | None = None,
    ingest_source_id: uuid.UUID | None = None,
    host: Host = None,
    peer: Host = None,
    baseline_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> LiveTraffic:
    """The last ``minutes`` of connection records up to the newest one in scope: who talks to
    whom (pairs, with activity over the window) and the individual connections, newest first.
    ``host`` and ``peer`` narrow both to one device or one pair."""
    now = datetime.now(UTC)
    scope = Scope(evidence_id=evidence_id, ingest_source_id=ingest_source_id)
    h, p = _host(host), _host(peer)
    seen_end = func.coalesce(Conversation.last_ts, Conversation.ts)
    in_scope = _conversations(access.id, scope, h, p)

    base: Baseline | None = None
    if baseline_id is not None:
        base = db.get(Baseline, baseline_id)
        if base is None or base.workspace_id != access.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Baseline not found.")
        if base.status != BaselineStatus.READY:
            raise HTTPException(status.HTTP_409_CONFLICT, "That baseline is not ready yet.")

    batches = _batches(db, access.id, scope)
    recent = in_scope.where(Conversation.ts <= now + CLOCK_SLACK).subquery()
    newest = db.scalar(select(func.max(func.coalesce(recent.c.last_ts, recent.c.ts))))
    out = LiveTraffic(
        now=now,
        newest_record=newest,
        newest_batch=batches[0].finished_at if batches else None,
        window_start=None,
        window_end=None,
        slice_seconds=minutes * 60 / SLICES,
        pairs=[],
        pairs_total=0,
        connections=[],
        connections_total=0,
        batches=batches,
        matched_records=0,
        baseline_id=base.id if base else None,
        baseline_name=base.name if base else "",
        baseline_follows=bool(base and base.follows_new_data),
    )
    if newest is None:
        return out
    end = newest + timedelta(microseconds=1)
    start = end - timedelta(minutes=minutes)
    out.window_start, out.window_end = start, end
    window = in_scope.where(Conversation.ts < end, seen_end >= start).subquery()

    width = minutes * 60 / SLICES
    idx = func.greatest(
        0,
        func.least(func.floor(func.extract("epoch", window.c.ts - start) / width), SLICES - 1),
    ).label("idx")
    total_bytes = func.coalesce(func.sum(window.c.orig_bytes), 0) + func.coalesce(
        func.sum(window.c.resp_bytes), 0
    )
    pair_rows = db.execute(
        select(
            window.c.orig_h,
            window.c.resp_h,
            func.sum(window.c.record_count),
            func.sum(case((_answered_sub(window), window.c.record_count), else_=0)),
            total_bytes,
            func.min(window.c.ts),
            func.max(func.coalesce(window.c.last_ts, window.c.ts)),
        )
        .group_by(window.c.orig_h, window.c.resp_h)
        .order_by(func.max(func.coalesce(window.c.last_ts, window.c.ts)).desc())
        .limit(MAX_PAIRS + 1)
    ).all()
    out.pairs_total = int(
        db.scalar(
            select(func.count()).select_from(
                select(window.c.orig_h, window.c.resp_h)
                .group_by(window.c.orig_h, window.c.resp_h)
                .subquery()
            )
        )
        or 0
    )
    pair_rows = pair_rows[:MAX_PAIRS]
    keys = {(r[0], r[1]) for r in pair_rows}

    activity: dict[tuple[str, str], list[int]] = {k: [0] * SLICES for k in keys}
    services: dict[tuple[str, str], dict[str, int]] = {k: {} for k in keys}
    for orig, resp, i, n in db.execute(
        select(window.c.orig_h, window.c.resp_h, idx, func.sum(window.c.record_count)).group_by(
            window.c.orig_h, window.c.resp_h, idx
        )
    ).all():
        row = activity.get((orig, resp))
        if row is not None:
            row[int(i)] += int(n)
    for orig, resp, service, port, proto, n in db.execute(
        select(
            window.c.orig_h,
            window.c.resp_h,
            window.c.service,
            window.c.resp_p,
            window.c.proto,
            func.sum(window.c.record_count),
        ).group_by(
            window.c.orig_h, window.c.resp_h, window.c.service, window.c.resp_p, window.c.proto
        )
    ).all():
        found = services.get((orig, resp))
        if found is not None:
            name = f"{service} {port}/{proto}" if service else f"{port}/{proto}"
            found[name] = found.get(name, 0) + int(n)

    known = _known_pairs(db, base, keys, start) if base is not None else None
    assets = _assets_for(db, access.id, sorted({ip for k in keys for ip in k}))
    for orig, resp, n, answered, nbytes, first, last in pair_rows:
        o, r = assets.get(orig), assets.get(resp)
        svc = services[(orig, resp)]
        out.pairs.append(
            LivePair(
                orig_h=orig,
                resp_h=resp,
                orig_asset_id=o[0] if o else None,
                orig_asset_name=o[1] if o else "",
                resp_asset_id=r[0] if r else None,
                resp_asset_name=r[1] if r else "",
                connections=int(n),
                answered=int(answered),
                bytes=int(nbytes),
                services=sorted(svc, key=lambda x: -svc[x])[:8],
                first_seen=first,
                last_seen=last,
                activity=activity[(orig, resp)],
                known=None if known is None else (orig, resp) in known,
            )
        )

    out.connections_total = int(db.scalar(select(func.count()).select_from(window)) or 0)
    rows = db.scalars(
        select(Conversation)
        .where(Conversation.id.in_(select(window.c.id)))
        .order_by(Conversation.ts.desc(), Conversation.uid)
        .limit(limit)
    )
    out.connections = [ConversationOut.model_validate(c) for c in rows]
    if _counts_matched_once(scope):
        out.matched_records = int(
            db.scalar(
                select(func.count()).where(
                    Conversation.workspace_id == access.id,
                    Conversation.matched_conversation_id.is_not(None),
                    Conversation.ts < end,
                    seen_end >= start,
                )
            )
            or 0
        )
    return out


def _known_pairs(
    db: Any, base: Baseline, keys: set[tuple[str, str]], start: datetime
) -> set[tuple[str, str]]:
    """Pairs the baseline had (originator talked to responder) before the window. For a fixed
    baseline that is its training window; a following baseline counts only what it had first
    seen before the live window began."""
    if not keys:
        return set()
    query = select(BaselineEntry.subject, BaselineEntry.value).where(
        BaselineEntry.baseline_id == base.id,
        BaselineEntry.facet == "peer_out",
        BaselineEntry.subject.in_(sorted({k[0] for k in keys})),
    )
    if base.follows_new_data:
        query = query.where(BaselineEntry.first_seen < start)
    return {(s, v) for s, v in db.execute(query).all() if (s, v) in keys}


def _batches(db: Any, workspace_id: uuid.UUID, scope: Scope) -> list[LiveBatch]:
    """The ten newest finished imports in scope that wrote connection records."""
    query = (
        select(ImportJob, EvidenceItem.filename, EvidenceItem.external_path, IngestSource.name)
        .join(EvidenceItem, EvidenceItem.id == ImportJob.evidence_id)
        .outerjoin(IngestSource, IngestSource.id == EvidenceItem.ingest_source_id)
        .where(
            ImportJob.workspace_id == workspace_id,
            ImportJob.status == JobStatus.SUCCEEDED,
            ImportJob.finished_at.is_not(None),
            select(Conversation.id).where(Conversation.job_id == ImportJob.id).exists(),
        )
    )
    if scope.evidence_id is not None:
        query = query.where(ImportJob.evidence_id == scope.evidence_id)
    if scope.ingest_source_id is not None:
        query = query.where(EvidenceItem.ingest_source_id == scope.ingest_source_id)
    rows = db.execute(query.order_by(ImportJob.finished_at.desc()).limit(10)).all()
    counts: dict[uuid.UUID, int] = {}
    if rows:
        counts = {
            job_id: int(n)
            for job_id, n in db.execute(
                select(Conversation.job_id, func.sum(Conversation.record_count))
                .where(Conversation.job_id.in_([r[0].id for r in rows]))
                .group_by(Conversation.job_id)
            ).all()
        }
    return [
        LiveBatch(
            job_id=job.id,
            evidence_id=job.evidence_id,
            filename=filename,
            live_source=source or "",
            folder=bool(external_path),
            finished_at=job.finished_at,
            records=counts.get(job.id, 0),
        )
        for job, filename, external_path, source in rows
    ]
