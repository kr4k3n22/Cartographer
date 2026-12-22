"""Server role inference: run it, list results, and accept or reject suggestions."""

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    Page,
    RoleAssessmentOut,
    RoleAssessRequest,
    RoleAssessResult,
    RoleDecision,
)
from cartographer.core import audit, roles
from cartographer.core.models import Asset, RoleAssessment

router = APIRouter(tags=["roles"])
MAX_WINDOW_DAYS = 92


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _record(
    db: Session, access: WorkspaceAccess, action: str, obj_type: str, obj_id: uuid.UUID | None,
    prior: dict[str, object] | None = None, new: dict[str, object] | None = None,
) -> None:  # fmt: skip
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


@router.post(
    "/workspaces/{workspace_id}/role-assessments",
    response_model=RoleAssessResult,
    status_code=status.HTTP_201_CREATED,
)
def run(body: RoleAssessRequest, access: CanEdit, db: Db) -> RoleAssessResult:
    """Score the chosen assets (all by default) from records in the window (the 30 days up to
    the newest stored session by default). Earlier pending suggestions are superseded."""
    now = datetime.now(UTC)
    if body.start and body.end:
        start, end = _utc(body.start), _utc(body.end)
    else:
        start, end = roles.default_window(db, access.id, now)
    if start >= end:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The start time must be before the end time."
        )
    if (end - start).days > MAX_WINDOW_DAYS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"A window can be at most {MAX_WINDOW_DAYS} days.",
        )
    assets = roles.assets_to_assess(db, access.id, body.asset_ids)
    if body.asset_ids and len(assets) != len(set(body.asset_ids)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    by_asset = roles.addresses(db, [a.id for a in assets])
    observed = roles.observe(
        db, access.id, sorted({ip for ips in by_asset.values() for ip in ips}), start, end
    )
    pending = 0
    for asset in assets:
        obs = [observed[ip] for ip in by_asset.get(asset.id, [])]
        if obs:
            obs[0].scanned = roles.scanned(db, asset.id)
        else:
            extra = roles.Observed(scanned=roles.scanned(db, asset.id))
            obs = [extra] if extra.scanned else []
        if not obs:
            continue  # no address and no scan: nothing to assess
        result = roles.assess(obs)
        suggested = roles.suggestion(result, asset.asset_type)
        if suggested and db.scalar(
            select(func.count()).where(
                RoleAssessment.asset_id == asset.id,
                RoleAssessment.state == "rejected",
                RoleAssessment.suggested_type == suggested,
            )
        ):
            # An analyst already said no to this type for this asset: keep the scores for
            # reference but do not ask again.
            result["basis"]["previously_rejected"] = suggested
            suggested = ""
        db.execute(
            update(RoleAssessment)
            .where(RoleAssessment.asset_id == asset.id, RoleAssessment.state == "pending")
            .values(state="superseded")
        )
        db.add(
            RoleAssessment(
                workspace_id=access.id,
                asset_id=asset.id,
                window_start=start,
                window_end=end,
                method=roles.METHOD,
                server_score=result["server_score"],
                roles=result["roles"],
                basis=result["basis"],
                current_type=asset.asset_type,
                suggested_type=suggested,
                state="pending" if suggested else "informational",
                created_by=access.actor.id,
            )
        )
        pending += bool(suggested)
    assessed = sum(1 for a in assets if by_asset.get(a.id) or roles.scanned(db, a.id))
    _record(
        db, access, "role_assessment.run", "workspace", access.id,
        new={"window_start": start.isoformat(), "window_end": end.isoformat(),
             "assessed": assessed, "pending": pending, "method": roles.METHOD},
    )  # fmt: skip
    db.commit()
    return RoleAssessResult(window_start=start, window_end=end, assessed=assessed, pending=pending)


def _out(db: Session, items: list[RoleAssessment]) -> list[RoleAssessmentOut]:
    names = dict(
        db.execute(
            select(Asset.id, Asset.name).where(Asset.id.in_({i.asset_id for i in items}))
        ).all()
    )
    out = []
    for item in items:
        o = RoleAssessmentOut.model_validate(item)
        o.asset_name = names.get(item.asset_id, "")
        out.append(o)
    return out


@router.get("/workspaces/{workspace_id}/role-assessments", response_model=Page[RoleAssessmentOut])
def list_assessments(
    access: CanRead,
    db: Db,
    state: Annotated[
        str | None, Query(pattern="^(pending|accepted|rejected|superseded|informational)$")
    ] = None,
    asset_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[RoleAssessmentOut]:
    q = select(RoleAssessment).where(RoleAssessment.workspace_id == access.id)
    if state:
        q = q.where(RoleAssessment.state == state)
    if asset_id:
        q = q.where(RoleAssessment.asset_id == asset_id)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    order = (
        (RoleAssessment.server_score.desc(), RoleAssessment.created_at.desc())
        if state == "pending"
        else (RoleAssessment.created_at.desc(),)
    )
    items = list(db.scalars(q.order_by(*order).offset(offset).limit(limit)))
    return Page(items=_out(db, items), total=total, offset=offset, limit=limit)


def _pending(db: Session, ws: uuid.UUID, assessment_id: uuid.UUID) -> RoleAssessment:
    item = db.get(RoleAssessment, assessment_id)
    if item is None or item.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Role assessment not found.")
    if item.state != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This suggestion is {item.state}.")
    return item


@router.post(
    "/workspaces/{workspace_id}/role-assessments/{assessment_id}/accept",
    response_model=RoleAssessmentOut,
)
def accept(
    assessment_id: uuid.UUID, body: RoleDecision, access: CanEdit, db: Db
) -> RoleAssessmentOut:
    """Set the asset's type from the suggestion (or the type the analyst picks instead). The
    new type is recorded as the analyst's decision, with the assessment it came from."""
    item = _pending(db, access.id, assessment_id)
    asset = db.get(Asset, item.asset_id)
    assert asset is not None
    new_type = body.asset_type or item.suggested_type
    prior = {"asset_type": asset.asset_type, "version": asset.version}
    asset.asset_type = new_type
    asset.version += 1
    asset.updated_at = datetime.now(UTC)
    asset.updated_by = access.actor.id
    item.state, item.review_note = "accepted", body.note.strip()
    item.reviewed_by, item.reviewed_at = access.actor.id, datetime.now(UTC)
    _record(
        db, access, "asset.updated", "asset", asset.id, prior,
        {"asset_type": new_type, "version": asset.version,
         "reason": f"Accepted role assessment {item.id}"},
    )  # fmt: skip
    _record(
        db, access, "role_assessment.accepted", "role_assessment", item.id,
        new={"asset_type": new_type, "note": item.review_note},
    )  # fmt: skip
    db.commit()
    return _out(db, [item])[0]


@router.post(
    "/workspaces/{workspace_id}/role-assessments/{assessment_id}/reject",
    response_model=RoleAssessmentOut,
)
def reject(
    assessment_id: uuid.UUID, body: RoleDecision, access: CanEdit, db: Db
) -> RoleAssessmentOut:
    item = _pending(db, access.id, assessment_id)
    item.state, item.review_note = "rejected", body.note.strip()
    item.reviewed_by, item.reviewed_at = access.actor.id, datetime.now(UTC)
    _record(
        db, access, "role_assessment.rejected", "role_assessment", item.id,
        new={"suggested_type": item.suggested_type, "note": item.review_note},
    )  # fmt: skip
    db.commit()
    return _out(db, [item])[0]
