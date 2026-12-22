"""Device identification (ADR 0033): run it, list results, and accept or reject suggestions."""

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    DeviceIdentificationOut,
    DeviceIdentifyRequest,
    DeviceIdentifyResult,
    Page,
    RoleDecision,
)
from cartographer.core import audit, device_id
from cartographer.core.models import Asset, DeviceIdentification

router = APIRouter(tags=["devices"])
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
    "/workspaces/{workspace_id}/device-identifications",
    response_model=DeviceIdentifyResult,
    status_code=status.HTTP_201_CREATED,
)
def run(body: DeviceIdentifyRequest, access: CanEdit, db: Db) -> DeviceIdentifyResult:
    """Identify the chosen assets (all by default) from records in the window (the 30 days up
    to the newest stored session by default). Earlier undecided results are superseded."""
    start = _utc(body.start) if body.start else None
    end = _utc(body.end) if body.end else None
    if (start is None) != (end is None):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Give both a start and an end time."
        )
    if start and end:
        if start >= end:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "The start time must be before the end time."
            )
        if (end - start).days > MAX_WINDOW_DAYS:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"A window can be at most {MAX_WINDOW_DAYS} days.",
            )
    if body.asset_ids:
        found = db.scalar(
            select(func.count()).where(
                Asset.workspace_id == access.id, Asset.id.in_(set(body.asset_ids))
            )
        )
        if found != len(set(body.asset_ids)):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    result = device_id.run(
        db, access.id, access.actor.id, access.actor.name, asset_ids=body.asset_ids,
        start=start, end=end, correlation_id=access.actor.correlation_id,
    )  # fmt: skip
    db.commit()
    return DeviceIdentifyResult(
        window_start=result.start,
        window_end=result.end,
        identified=result.identified,
        pending=result.pending,
    )


def _out(db: Session, items: list[DeviceIdentification]) -> list[DeviceIdentificationOut]:
    names = dict(
        db.execute(
            select(Asset.id, Asset.name).where(Asset.id.in_({i.asset_id for i in items}))
        ).all()
    )
    out = []
    for item in items:
        o = DeviceIdentificationOut.model_validate(item)
        o.asset_name = names.get(item.asset_id, "")
        out.append(o)
    return out


@router.get(
    "/workspaces/{workspace_id}/device-identifications",
    response_model=Page[DeviceIdentificationOut],
)
def list_identifications(
    access: CanRead,
    db: Db,
    state: Annotated[
        str | None, Query(pattern="^(pending|accepted|rejected|superseded|informational)$")
    ] = None,
    asset_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[DeviceIdentificationOut]:
    q = select(DeviceIdentification).where(DeviceIdentification.workspace_id == access.id)
    if state:
        q = q.where(DeviceIdentification.state == state)
    if asset_id:
        q = q.where(DeviceIdentification.asset_id == asset_id)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    order = (
        (DeviceIdentification.confidence.desc(), DeviceIdentification.created_at.desc())
        if state == "pending"
        else (DeviceIdentification.created_at.desc(),)
    )
    items = list(db.scalars(q.order_by(*order).offset(offset).limit(limit)))
    return Page(items=_out(db, items), total=total, offset=offset, limit=limit)


def _pending(db: Session, ws: uuid.UUID, item_id: uuid.UUID) -> DeviceIdentification:
    item = db.get(DeviceIdentification, item_id)
    if item is None or item.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Device identification not found.")
    if item.state != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This suggestion is {item.state}.")
    return item


@router.post(
    "/workspaces/{workspace_id}/device-identifications/{item_id}/accept",
    response_model=DeviceIdentificationOut,
)
def accept(
    item_id: uuid.UUID, body: RoleDecision, access: CanEdit, db: Db
) -> DeviceIdentificationOut:
    """Set the asset's type from the suggestion (or the type the analyst picks instead). The
    type is then the analyst's decision; the identification it came from stays inferred."""
    item = _pending(db, access.id, item_id)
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
         "reason": f"Accepted device identification {item.id}"},
    )  # fmt: skip
    _record(
        db, access, "device_identification.accepted", "device_identification", item.id,
        new={"asset_type": new_type, "label": item.label, "note": item.review_note},
    )  # fmt: skip
    db.commit()
    return _out(db, [item])[0]


@router.post(
    "/workspaces/{workspace_id}/device-identifications/{item_id}/reject",
    response_model=DeviceIdentificationOut,
)
def reject(
    item_id: uuid.UUID, body: RoleDecision, access: CanEdit, db: Db
) -> DeviceIdentificationOut:
    item = _pending(db, access.id, item_id)
    item.state, item.review_note = "rejected", body.note.strip()
    item.reviewed_by, item.reviewed_at = access.actor.id, datetime.now(UTC)
    _record(
        db, access, "device_identification.rejected", "device_identification", item.id,
        new={"suggested_type": item.suggested_type, "label": item.label,
             "note": item.review_note},
    )  # fmt: skip
    db.commit()
    return _out(db, [item])[0]
