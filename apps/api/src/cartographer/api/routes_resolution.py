"""Entity resolution: merge candidates, not-the-same decisions, merge, split and undo."""

import uuid
from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    AssetBrief,
    CandidateEvidence,
    DecisionCreate,
    DecisionOut,
    MergeCandidate,
    MergeRequest,
    ResolutionActionOut,
    SplitRequest,
    UndoResult,
)
from cartographer.core import audit, resolution
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    HostObservation,
    ResolutionAction,
    ResolutionDecision,
    User,
)

router = APIRouter(tags=["resolution"])


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    obj_type: str,
    obj_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type=obj_type,
        object_id=obj_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _error(exc: Exception) -> HTTPException:
    if isinstance(exc, LookupError):
        return HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    if isinstance(exc, resolution.ResolutionConflictError):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))


def _counts(db: Session, model: Any, column: Any, ids: set[uuid.UUID]) -> Counter[uuid.UUID]:
    if not ids:
        return Counter()
    rows = db.execute(select(column, func.count()).where(column.in_(ids)).group_by(column)).all()
    return Counter({row[0]: row[1] for row in rows})


def _candidates_out(db: Session, cands: list[resolution.Candidate]) -> list[MergeCandidate]:
    ids = {c.asset_a.id for c in cands} | {c.asset_b.id for c in cands}
    idents = _counts(db, AssetIdentifier, AssetIdentifier.asset_id, ids)
    obs = _counts(db, HostObservation, HostObservation.asset_id, ids)

    def brief(a: Asset) -> AssetBrief:
        return AssetBrief(
            id=a.id,
            name=a.name,
            asset_type=a.asset_type,
            source_kind=a.source_kind,
            identifier_count=idents[a.id],
            observation_count=obs[a.id],
        )

    def ev(items: list[resolution.Evidence]) -> list[CandidateEvidence]:
        return [
            CandidateEvidence(
                kind=e.kind,
                detail=e.detail,
                a_values=e.a_values,
                b_values=e.b_values,
                sources=e.sources,
            )
            for e in items
        ]

    return [
        MergeCandidate(
            asset_a=brief(c.asset_a),
            asset_b=brief(c.asset_b),
            confidence=c.confidence,
            ip_only=c.ip_only,
            supporting=ev(c.supporting),
            conflicting=ev(c.conflicting),
            rationale=c.rationale,
            decision=DecisionOut.model_validate(c.decision) if c.decision else None,
        )
        for c in cands
    ]


_MOVED_KEYS = {
    "identifiers": "identifiers",
    "relationships_moved": "relationships",
    "relationships_removed": "relationships_removed",
    "map_nodes_moved": "map_positions",
    "map_nodes_removed": "map_positions_removed",
    "segments_added": "segments_added",
    "tags_added": "tags_added",
    "host_observations": "observations",
    "service_observations": "services",
    "notes": "notes",
}


def _actions_out(db: Session, actions: list[ResolutionAction]) -> list[ResolutionActionOut]:
    users = {a.created_by for a in actions}
    names = (
        dict(db.execute(select(User.id, User.username).where(User.id.in_(users))).all())
        if users
        else {}
    )
    asset_ids = {a.source_asset_id for a in actions} | {a.target_asset_id for a in actions}
    existing = (
        set(db.scalars(select(Asset.id).where(Asset.id.in_(asset_ids)))) if asset_ids else set()
    )
    out = []
    for a in actions:
        item = ResolutionActionOut.model_validate(a)
        item.created_by_name = names.get(a.created_by, "")
        item.moved = {
            label: len(a.details[key]) for key, label in _MOVED_KEYS.items() if a.details.get(key)
        }
        item.source_exists = a.source_asset_id in existing
        item.target_exists = a.target_asset_id in existing
        out.append(item)
    return out


@router.get("/workspaces/{workspace_id}/resolution/candidates", response_model=list[MergeCandidate])
def list_candidates(
    access: CanRead,
    db: Db,
    asset_id: uuid.UUID | None = None,
    include_dismissed: bool = False,
    include_ip_only: bool = True,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[MergeCandidate]:
    cands = resolution.candidates(
        db,
        access.id,
        include_dismissed=include_dismissed,
        include_ip_only=include_ip_only,
        asset_id=asset_id,
        limit=limit,
    )
    return _candidates_out(db, cands)


@router.get("/workspaces/{workspace_id}/resolution/compare", response_model=MergeCandidate)
def compare_assets(a: uuid.UUID, b: uuid.UUID, access: CanRead, db: Db) -> MergeCandidate:
    try:
        cand = resolution.compare(db, access.id, a, b)
    except (LookupError, resolution.ResolutionError) as exc:
        raise _error(exc) from exc
    return _candidates_out(db, [cand])[0]


@router.post(
    "/workspaces/{workspace_id}/resolution/decisions",
    response_model=DecisionOut,
    status_code=status.HTTP_201_CREATED,
)
def create_decision(body: DecisionCreate, access: CanEdit, db: Db) -> DecisionOut:
    try:
        decision = resolution.dismiss(
            db, access.id, body.asset_a_id, body.asset_b_id, body.reason, access.actor.id
        )
    except (LookupError, resolution.ResolutionError) as exc:
        raise _error(exc) from exc
    _log(
        db,
        access,
        "resolution.not_same",
        "resolution_decision",
        decision.id,
        new=audit.snapshot(decision),
    )
    db.commit()
    return DecisionOut.model_validate(decision)


@router.delete(
    "/workspaces/{workspace_id}/resolution/decisions/{decision_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_decision(decision_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    decision = db.get(ResolutionDecision, decision_id)
    if decision is None or decision.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Decision not found.")
    _log(
        db,
        access,
        "resolution.not_same_removed",
        "resolution_decision",
        decision.id,
        prior=audit.snapshot(decision),
    )
    db.delete(decision)
    db.commit()


@router.post(
    "/workspaces/{workspace_id}/resolution/merge",
    response_model=ResolutionActionOut,
    status_code=status.HTTP_201_CREATED,
)
def merge_assets(body: MergeRequest, access: CanEdit, db: Db) -> ResolutionActionOut:
    try:
        action = resolution.merge(
            db, access.id, body.source_asset_id, body.target_asset_id, body.reason, access.actor.id
        )
    except (LookupError, resolution.ResolutionError) as exc:
        raise _error(exc) from exc
    summary = {"action_id": str(action.id), "reason": action.reason}
    _log(
        db,
        access,
        "asset.merged",
        "asset",
        action.target_asset_id,
        prior=action.details["source"],
        new={**summary, "merged_from": str(action.source_asset_id)},
    )
    _log(
        db,
        access,
        "asset.merged_away",
        "asset",
        action.source_asset_id,
        prior=action.details["source"],
        new={**summary, "merged_into": str(action.target_asset_id)},
    )
    db.commit()
    return _actions_out(db, [action])[0]


@router.post(
    "/workspaces/{workspace_id}/assets/{asset_id}/split",
    response_model=ResolutionActionOut,
    status_code=status.HTTP_201_CREATED,
)
def split_asset(
    asset_id: uuid.UUID, body: SplitRequest, access: CanEdit, db: Db
) -> ResolutionActionOut:
    try:
        action, new = resolution.split(
            db,
            access.id,
            asset_id,
            name=body.name,
            asset_type=body.asset_type,
            identifier_ids=body.identifier_ids,
            host_observation_ids=body.host_observation_ids,
            reason=body.reason,
            actor_id=access.actor.id,
        )
    except (LookupError, resolution.ResolutionError) as exc:
        raise _error(exc) from exc
    moved = {k: action.details[k] for k in ("identifiers", "host_observations")}
    _log(
        db,
        access,
        "asset.split",
        "asset",
        asset_id,
        new={
            "action_id": str(action.id),
            "new_asset_id": str(new.id),
            "reason": body.reason,
            **moved,
        },
    )
    _log(
        db,
        access,
        "asset.created",
        "asset",
        new.id,
        new={**audit.snapshot(new), "split_from": str(asset_id), "action_id": str(action.id)},
    )
    db.commit()
    return _actions_out(db, [action])[0]


@router.get(
    "/workspaces/{workspace_id}/resolution/actions", response_model=list[ResolutionActionOut]
)
def list_actions(
    access: CanRead,
    db: Db,
    asset_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> list[ResolutionActionOut]:
    return _actions_out(db, resolution.history(db, access.id, asset_id, limit))


@router.post(
    "/workspaces/{workspace_id}/resolution/actions/{action_id}/undo", response_model=UndoResult
)
def undo_action(action_id: uuid.UUID, access: CanEdit, db: Db) -> UndoResult:
    try:
        action, skipped = resolution.undo(db, access.id, action_id, access.actor.id)
    except (LookupError, resolution.ResolutionError) as exc:
        raise _error(exc) from exc
    verb = "asset.merge_undone" if action.kind == "merge" else "asset.split_undone"
    _log(
        db,
        access,
        verb,
        "asset",
        action.source_asset_id,
        new={"action_id": str(action.id), "not_restored": skipped},
    )
    _log(
        db,
        access,
        verb,
        "asset",
        action.target_asset_id,
        new={"action_id": str(action.id), "not_restored": skipped},
    )
    db.commit()
    return UndoResult(action=_actions_out(db, [action])[0], not_restored=skipped)
