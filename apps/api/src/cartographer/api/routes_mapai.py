"""AI proposals for a map's structure (ADR 0034): ask, read, accept and reject.

Asking needs edit permission and AI available for the workspace (ADR 0015). The records are
gathered and split here; each chunk is one AI request in the call log, run by the worker. The
answers become suggestions that change nothing until an analyst accepts them.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    AiMapAccept,
    AiMapChunkOut,
    AiMapFact,
    AiMapProposalRequest,
    AiMapReject,
    AiMapRunDetail,
    AiMapRunOut,
    AiMapSuggestionOut,
)
from cartographer.core import ai, audit, jobs, mapai
from cartographer.core.models import (
    AiMapRun,
    AiMapSuggestion,
    AiRequest,
    Asset,
    Conversation,
    Segment,
    TopologyMap,
    User,
)

router = APIRouter(tags=["ai"])
MAX_RUNS_LISTED = 50


def _names(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    out = {a: n for a, n in db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(ids)))}
    out.update(
        {s: n for s, n in db.execute(select(Segment.id, Segment.name).where(Segment.id.in_(ids)))}
    )
    return out


def _requests(db: Session, runs: list[AiMapRun]) -> dict[str, AiRequest]:
    ids = [uuid.UUID(c["request_id"]) for r in runs for c in r.chunks if c.get("request_id")]
    if not ids:
        return {}
    return {str(q.id): q for q in db.scalars(select(AiRequest).where(AiRequest.id.in_(ids)))}


def _run_out(db: Session, run: AiMapRun, reqs: dict[str, AiRequest]) -> AiMapRunOut:
    chunks = []
    for c in run.chunks:
        q = reqs.get(c["request_id"])
        chunks.append(
            AiMapChunkOut(
                request_id=uuid.UUID(c["request_id"]),
                status=q.status if q else "failed",
                error=q.error if q else "Request missing.",
                segments=c["segments"],
                assets=c["assets"],
                facts=len(c["facts"]),
                duration_ms=q.duration_ms if q else None,
            )
        )
    states = {c.status for c in chunks}
    if states & {"queued", "running"}:
        st = "running"
    elif states == {"failed"} or not chunks:
        st = "failed"
    else:
        st = "done"
    first = reqs.get(run.chunks[0]["request_id"]) if run.chunks else None
    user = db.get(User, run.requested_by)
    return AiMapRunOut(
        id=run.id,
        map_id=run.map_id,
        status=st,
        window_start=run.window_start,
        window_end=run.window_end,
        created_at=run.created_at,
        requested_by_name=user.username if user else "",
        model=first.model if first else "",
        location=first.location if first else "",
        chunks=chunks,
        counts=mapai.counts(db, run.id),
        facts=len(run.facts),
    )


def _suggestions_out(db: Session, rows: list[AiMapSuggestion]) -> list[AiMapSuggestionOut]:
    runs = {
        r.id: r
        for r in db.scalars(select(AiMapRun).where(AiMapRun.id.in_({s.run_id for s in rows})))
    }
    reqs = {
        q.id: q
        for q in db.scalars(select(AiRequest).where(AiRequest.id.in_({s.request_id for s in rows})))
    }
    ids: set[uuid.UUID] = set()
    for s in rows:
        ids |= {i for i in (s.segment_id, s.asset_id, s.source_asset_id, s.target_asset_id) if i}
        ids |= set(s.member_ids)
    names = _names(db, ids)
    reviewers = {
        u.id: u.username
        for u in db.scalars(
            select(User).where(User.id.in_({s.reviewed_by for s in rows if s.reviewed_by}))
        )
    }
    out = []
    for s in rows:
        run = runs[s.run_id]
        q = reqs.get(s.request_id)
        mine = {i for i in (s.segment_id, s.asset_id, s.source_asset_id, s.target_asset_id) if i}
        out.append(
            AiMapSuggestionOut(
                id=s.id,
                run_id=s.run_id,
                request_id=s.request_id,
                kind=s.kind,
                state=s.state,
                confidence=s.confidence,
                payload=s.payload,
                problem=s.problem,
                facts=[
                    AiMapFact(id=f, text=str(run.facts[f]["text"]))
                    for f in s.fact_ids
                    if f in run.facts
                ],
                segment_id=s.segment_id,
                asset_id=s.asset_id,
                source_asset_id=s.source_asset_id,
                target_asset_id=s.target_asset_id,
                member_ids=s.member_ids,
                names={str(i): names[i] for i in mine | set(s.member_ids) if i in names},
                model=q.model if q else "",
                location=q.location if q else "",
                applied=s.applied,
                review_note=s.review_note,
                created_at=s.created_at,
                reviewed_by_name=reviewers.get(s.reviewed_by, "") if s.reviewed_by else "",
                reviewed_at=s.reviewed_at,
            )
        )
    return out


@router.post(
    "/workspaces/{workspace_id}/ai/map-proposals",
    response_model=AiMapRunOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def propose(body: AiMapProposalRequest, access: CanEdit, db: Db) -> AiMapRunOut:
    """Gather the records about a map (the workspace's automatic map by default) and ask the
    model to propose names, roles, groups and relationships, citing them."""
    cfg = ai.load_settings(db)
    state = ai.availability(cfg, access.workspace)
    if not state.available:
        raise HTTPException(status.HTTP_409_CONFLICT, state.reason)
    map_id = body.map_id
    if map_id is None:
        map_id = db.scalar(
            select(TopologyMap.id)
            .where(TopologyMap.workspace_id == access.id, TopologyMap.auto_built)
            .order_by(TopologyMap.created_at)
            .limit(1)
        )
    try:
        assets, segments = mapai.scope(db, access.id, map_id)
    except mapai.ScopeError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    if not assets:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "There are no assets on this map yet. Import evidence or place assets first.",
        )
    latest = db.scalar(
        select(func.max(Conversation.ts)).where(Conversation.workspace_id == access.id)
    )
    end = (latest + timedelta(seconds=1)) if latest else datetime.now(UTC)
    start = end - timedelta(days=body.days)
    budget = mapai.Budget.for_context(cfg.context_window)
    pack = mapai.gather(db, access.id, assets, segments, start, end, budget)
    run = mapai.start_run(db, access.id, map_id, pack, start, end, access.actor.id)
    chunks = []
    for chunk in pack.chunks:
        req = ai.new_request(
            db,
            cfg,
            workspace_id=access.id,
            user_id=access.actor.id,
            feature=mapai.FEATURE,
            subject_type="ai_map_run",
            subject_id=run.id,
            input_text=mapai.user_input(pack, chunk, describe_schema=not cfg.structured_output),
        )
        chunks.append(
            {"request_id": str(req.id), "segments": chunk.segments, "assets": chunk.assets,
             "facts": chunk.facts, "entities": chunk.entities}
        )  # fmt: skip
    run.chunks = chunks
    audit.record(
        db,
        action="ai.map_proposals_requested",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="ai_map_run",
        object_id=run.id,
        new={"map_id": str(map_id) if map_id else None, "assets": len(assets),
             "segments": len(segments), "facts": len(pack.facts), "requests": len(chunks),
             "truncated": pack.truncated, "model": cfg.model, "location": cfg.location,
             "window_start": start.isoformat(), "window_end": end.isoformat()},
        correlation_id=access.actor.correlation_id,
    )  # fmt: skip
    db.commit()
    # Parts go to the model one after another: the worker queues the next part when one
    # finishes. Sent together, they would wait on each other inside a single-slot model server
    # and the waiting would count against each request's timeout.
    if chunks and not jobs.enqueue_ai(uuid.UUID(str(chunks[0]["request_id"])), access.actor.id):
        mapai.fail_queued(
            db, run, "The job queue could not be reached. Nothing was sent to the model."
        )
        db.commit()
    db.expire_all()  # the worker may already have finished some requests
    out = _run_out(db, run, _requests(db, [run]))
    if pack.truncated:
        out.note = (
            f"Only the first {mapai.MAX_ASSETS} assets were included; "
            f"{pack.truncated} were left out."
        )
    return out


def _run(db: Session, access: WorkspaceAccess, run_id: uuid.UUID) -> AiMapRun:
    run = db.get(AiMapRun, run_id)
    if run is None or run.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal run not found.")
    return run


@router.get("/workspaces/{workspace_id}/ai/map-proposals", response_model=list[AiMapRunOut])
def list_runs(access: CanRead, db: Db, map_id: uuid.UUID | None = None) -> list[AiMapRunOut]:
    q = select(AiMapRun).where(AiMapRun.workspace_id == access.id)
    if map_id is not None:
        q = q.where(AiMapRun.map_id == map_id)
    runs = list(db.scalars(q.order_by(AiMapRun.created_at.desc()).limit(MAX_RUNS_LISTED)))
    reqs = _requests(db, runs)
    return [_run_out(db, r, reqs) for r in runs]


@router.get("/workspaces/{workspace_id}/ai/map-proposals/{run_id}", response_model=AiMapRunDetail)
def get_run(run_id: uuid.UUID, access: CanRead, db: Db) -> AiMapRunDetail:
    run = _run(db, access, run_id)
    base = _run_out(db, run, _requests(db, [run]))
    rows = list(
        db.scalars(
            select(AiMapSuggestion)
            .where(AiMapSuggestion.run_id == run.id)
            .order_by(AiMapSuggestion.kind, AiMapSuggestion.created_at)
        )
    )
    return AiMapRunDetail(**base.model_dump(), suggestions=_suggestions_out(db, rows))


@router.get(
    "/workspaces/{workspace_id}/ai/map-suggestions", response_model=list[AiMapSuggestionOut]
)
def list_suggestions(
    access: CanRead,
    db: Db,
    map_id: uuid.UUID | None = None,
    state: Literal["pending", "accepted", "rejected", "discarded", "superseded"] = "pending",
    limit: Annotated[int, Query(ge=1, le=1000)] = 500,
) -> list[AiMapSuggestionOut]:
    """Suggestions in one state, newest first; with map_id, only those from runs on that map."""
    q = select(AiMapSuggestion).where(
        AiMapSuggestion.workspace_id == access.id, AiMapSuggestion.state == state
    )
    if map_id is not None:
        q = q.join(AiMapRun, AiMapRun.id == AiMapSuggestion.run_id).where(AiMapRun.map_id == map_id)
    rows = list(db.scalars(q.order_by(AiMapSuggestion.created_at.desc()).limit(limit)))
    return _suggestions_out(db, rows)


def _pending(db: Session, access: WorkspaceAccess, suggestion_id: uuid.UUID) -> AiMapSuggestion:
    s = db.get(AiMapSuggestion, suggestion_id)
    if s is None or s.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Suggestion not found.")
    if s.state != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This suggestion is already {s.state}.")
    return s


@router.post(
    "/workspaces/{workspace_id}/ai/map-suggestions/{suggestion_id}/accept",
    response_model=AiMapSuggestionOut,
)
def accept(
    suggestion_id: uuid.UUID, body: AiMapAccept, access: CanEdit, db: Db
) -> AiMapSuggestionOut:
    """Make the suggested change as the analyst's decision. Fields in the body replace the
    suggested values first."""
    s = _pending(db, access, suggestion_id)
    try:
        mapai.accept(
            db,
            s,
            actor_id=access.actor.id,
            actor_name=access.actor.name,
            edits=body.model_dump(),
            correlation_id=access.actor.correlation_id,
        )
    except mapai.ApplyError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    db.commit()
    return _suggestions_out(db, [s])[0]


@router.post(
    "/workspaces/{workspace_id}/ai/map-suggestions/{suggestion_id}/reject",
    response_model=AiMapSuggestionOut,
)
def reject(
    suggestion_id: uuid.UUID, body: AiMapReject, access: CanEdit, db: Db
) -> AiMapSuggestionOut:
    s = _pending(db, access, suggestion_id)
    s.state = "rejected"
    s.review_note = body.note
    s.reviewed_by = access.actor.id
    s.reviewed_at = datetime.now(UTC)
    audit.record(
        db,
        action="ai_map_suggestion.rejected",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="ai_map_suggestion",
        object_id=s.id,
        new={"kind": s.kind, "payload": s.payload, "note": body.note},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return _suggestions_out(db, [s])[0]
