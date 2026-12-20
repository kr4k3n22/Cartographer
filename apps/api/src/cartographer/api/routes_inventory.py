"""Segments, assets, identifiers and relationships."""

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import (
    AssetCreate,
    AssetCreated,
    AssetOut,
    AssetSummary,
    AssetUpdate,
    DeviceBrief,
    DuplicateWarning,
    IdentifierIn,
    IdentifierOut,
    Page,
    RelationshipCreate,
    RelationshipOut,
    RelationshipUpdate,
    SegmentCreate,
    SegmentOut,
    SegmentUpdate,
)
from cartographer.core import audit, device_id, inventory
from cartographer.core.identifiers import IdentifierError, normalize
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    AssetNote,
    AssetSegment,
    Relationship,
    Segment,
)

router = APIRouter(tags=["inventory"])


def _bad(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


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


def _cidr(value: str | None) -> str | None:
    if value is None or value.strip() == "":
        return None
    try:
        return str(ipaddress.ip_network(value.strip(), strict=True))
    except ValueError as exc:
        raise _bad(f"Not a valid network in CIDR form: {value}") from exc


# --- segments -------------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/segments", response_model=list[SegmentOut])
def list_segments(access: CanRead, db: Db) -> list[Segment]:
    return list(
        db.scalars(
            select(Segment)
            .where(Segment.workspace_id == access.id)
            .order_by(Segment.kind, Segment.name)
        )
    )


def _get_segment(db: Session, workspace_id: uuid.UUID, segment_id: uuid.UUID) -> Segment:
    seg = db.get(Segment, segment_id)
    if seg is None or seg.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Segment not found.")
    return seg


@router.post(
    "/workspaces/{workspace_id}/segments",
    response_model=SegmentOut,
    status_code=status.HTTP_201_CREATED,
)
def create_segment(body: SegmentCreate, access: CanEdit, db: Db) -> Segment:
    if body.parent_id is not None:
        _get_segment(db, access.id, body.parent_id)
    seg = Segment(
        **body.model_dump(exclude={"cidr"}),
        cidr=_cidr(body.cidr),
        workspace_id=access.id,
        created_by=access.actor.id,
    )
    db.add(seg)
    db.flush()
    _log(db, access, "segment.created", "segment", seg.id, new=audit.snapshot(seg))
    db.commit()
    return seg


@router.patch("/workspaces/{workspace_id}/segments/{segment_id}", response_model=SegmentOut)
def update_segment(segment_id: uuid.UUID, body: SegmentUpdate, access: CanEdit, db: Db) -> Segment:
    seg = _get_segment(db, access.id, segment_id)
    check_version(seg.version, body.version)
    prior = audit.snapshot(seg)
    changes = body.model_dump(exclude_unset=True, exclude={"version"})
    if "cidr" in changes:
        changes["cidr"] = _cidr(changes["cidr"])
    if changes.get("parent_id") is not None:
        if changes["parent_id"] == seg.id:
            raise _bad("A segment cannot be its own parent.")
        _get_segment(db, access.id, changes["parent_id"])
    for field, value in changes.items():
        setattr(seg, field, value)
    seg.version += 1
    seg.updated_at = datetime.now(UTC)
    _log(db, access, "segment.updated", "segment", seg.id, prior, audit.snapshot(seg))
    db.commit()
    return seg


@router.delete(
    "/workspaces/{workspace_id}/segments/{segment_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_segment(segment_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    seg = _get_segment(db, access.id, segment_id)
    _log(db, access, "segment.deleted", "segment", seg.id, prior=audit.snapshot(seg))
    db.delete(seg)
    db.commit()


# --- assets ---------------------------------------------------------------------------------


def _summaries(db: Session, assets: list[Asset]) -> list[AssetSummary]:
    ids = [a.id for a in assets]
    ips = inventory.primary_ips(db, ids)
    segs = inventory.segment_ids_for(db, ids)
    devices = device_id.latest(db, ids)
    out = []
    for a in assets:
        s = AssetSummary.model_validate(a)
        s.primary_ip = ips.get(a.id)
        s.segment_ids = segs.get(a.id, [])
        if (d := devices.get(a.id)) is not None and d.label:
            s.device = DeviceBrief(
                label=d.label, device_class=d.device_class, os=d.os, os_version=d.os_version,
                vendor=d.vendor, model=d.model, confidence=d.confidence,
                level=device_id.level(d.confidence), state=d.state, identified_at=d.created_at,
            )  # fmt: skip
        out.append(s)
    return out


def _detail(db: Session, asset: Asset) -> AssetOut:
    summary = _summaries(db, [asset])[0]
    idents = db.scalars(
        select(AssetIdentifier)
        .where(AssetIdentifier.asset_id == asset.id)
        .order_by(AssetIdentifier.kind, AssetIdentifier.value)
    )
    return AssetOut(
        **summary.model_dump(),
        description=asset.description,
        custom_fields=asset.custom_fields,
        identifiers=[IdentifierOut.model_validate(i) for i in idents],
        created_at=asset.created_at,
        created_by=asset.created_by,
        updated_by=asset.updated_by,
    )


def _get_asset(db: Session, workspace_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    return asset


def _normalized(idents: list[IdentifierIn]) -> list[tuple[Any, str]]:
    try:
        return [(i.kind, normalize(i.kind, i.value)) for i in idents]
    except IdentifierError as exc:
        raise _bad(str(exc)) from exc


@router.get("/workspaces/{workspace_id}/assets", response_model=Page[AssetSummary])
def list_assets(
    access: CanRead,
    db: Db,
    q: Annotated[str | None, Query(max_length=200)] = None,
    asset_type: Annotated[str | None, Query(max_length=64)] = None,
    segment_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    sort: Annotated[str, Query(pattern=r"^-?(name|asset_type|updated_at|criticality)$")] = "name",
) -> Page[AssetSummary]:
    query = select(Asset).where(Asset.workspace_id == access.id)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        ident_match = select(AssetIdentifier.asset_id).where(
            AssetIdentifier.workspace_id == access.id, AssetIdentifier.value.ilike(pattern)
        )
        query = query.where(or_(Asset.name.ilike(pattern), Asset.id.in_(ident_match)))
    if asset_type:
        query = query.where(Asset.asset_type == asset_type)
    if segment_id:
        query = query.where(
            Asset.id.in_(select(AssetSegment.asset_id).where(AssetSegment.segment_id == segment_id))
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    column = getattr(Asset, sort.lstrip("-"))
    order = column.desc() if sort.startswith("-") else column.asc()
    assets = list(db.scalars(query.order_by(order, Asset.id).offset(offset).limit(limit)))
    return Page[AssetSummary](items=_summaries(db, assets), total=total, offset=offset, limit=limit)


@router.post(
    "/workspaces/{workspace_id}/assets",
    response_model=AssetCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_asset(body: AssetCreate, access: CanEdit, db: Db) -> AssetCreated:
    idents = _normalized(body.identifiers)
    duplicates = inventory.find_duplicates(db, access.id, body.name, idents)
    asset = Asset(
        **body.model_dump(exclude={"identifiers", "segment_ids"}),
        workspace_id=access.id,
        created_by=access.actor.id,
        updated_by=access.actor.id,
    )
    db.add(asset)
    db.flush()
    inventory.add_identifiers(db, asset, idents, access.actor.id)
    try:
        inventory.set_segments(db, asset, body.segment_ids)
    except LookupError as exc:
        raise _bad(str(exc)) from exc
    db.flush()
    detail = _detail(db, asset)
    _log(db, access, "asset.created", "asset", asset.id, new=detail.model_dump(mode="json"))
    db.commit()
    return AssetCreated(
        asset=detail,
        duplicate_warnings=[
            DuplicateWarning(asset_id=a.id, asset_name=a.name, reason=r) for a, r in duplicates
        ],
    )


@router.get("/workspaces/{workspace_id}/assets/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: uuid.UUID, access: CanRead, db: Db) -> AssetOut:
    return _detail(db, _get_asset(db, access.id, asset_id))


@router.patch("/workspaces/{workspace_id}/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: uuid.UUID, body: AssetUpdate, access: CanEdit, db: Db) -> AssetOut:
    asset = _get_asset(db, access.id, asset_id)
    check_version(asset.version, body.version)
    prior = _detail(db, asset).model_dump(mode="json")
    changes = body.model_dump(exclude_unset=True, exclude={"version", "segment_ids"})
    for field, value in changes.items():
        setattr(asset, field, value)
    if body.segment_ids is not None:
        try:
            inventory.set_segments(db, asset, body.segment_ids)
        except LookupError as exc:
            raise _bad(str(exc)) from exc
    asset.version += 1
    asset.updated_at = datetime.now(UTC)
    asset.updated_by = access.actor.id
    db.flush()
    detail = _detail(db, asset)
    _log(db, access, "asset.updated", "asset", asset.id, prior, detail.model_dump(mode="json"))
    db.commit()
    return detail


@router.delete(
    "/workspaces/{workspace_id}/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_asset(asset_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    asset = _get_asset(db, access.id, asset_id)
    _log(
        db,
        access,
        "asset.deleted",
        "asset",
        asset.id,
        prior=_detail(db, asset).model_dump(mode="json"),
    )
    # Notes go with the asset; keep each one's text and author in the audit trail.
    for note in db.scalars(select(AssetNote).where(AssetNote.asset_id == asset.id)):
        _log(db, access, "asset_note.deleted", "asset_note", note.id, prior=audit.snapshot(note))
    db.delete(asset)
    db.commit()


@router.post(
    "/workspaces/{workspace_id}/assets/{asset_id}/identifiers",
    response_model=AssetOut,
    status_code=status.HTTP_201_CREATED,
)
def add_identifier(asset_id: uuid.UUID, body: IdentifierIn, access: CanEdit, db: Db) -> AssetOut:
    asset = _get_asset(db, access.id, asset_id)
    if body.valid_to and body.valid_from and body.valid_to < body.valid_from:
        raise _bad("valid_to is before valid_from.")
    try:
        created = inventory.add_identifiers(db, asset, [(body.kind, body.value)], access.actor.id)
    except IdentifierError as exc:
        raise _bad(str(exc)) from exc
    for ident in created:
        ident.valid_from = body.valid_from
        ident.valid_to = body.valid_to
        db.flush()
        _log(db, access, "asset.identifier_added", "asset", asset.id, new=audit.snapshot(ident))
    db.commit()
    return _detail(db, asset)


@router.delete(
    "/workspaces/{workspace_id}/assets/{asset_id}/identifiers/{identifier_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_identifier(
    asset_id: uuid.UUID, identifier_id: uuid.UUID, access: CanEdit, db: Db
) -> None:
    ident = db.get(AssetIdentifier, identifier_id)
    if ident is None or ident.asset_id != asset_id or ident.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Identifier not found.")
    _log(db, access, "asset.identifier_removed", "asset", asset_id, prior=audit.snapshot(ident))
    db.delete(ident)
    db.commit()


# --- relationships --------------------------------------------------------------------------


def _get_rel(db: Session, workspace_id: uuid.UUID, rel_id: uuid.UUID) -> Relationship:
    rel = db.get(Relationship, rel_id)
    if rel is None or rel.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Relationship not found.")
    return rel


@router.get("/workspaces/{workspace_id}/relationships", response_model=Page[RelationshipOut])
def list_relationships(
    access: CanRead,
    db: Db,
    asset_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> Page[RelationshipOut]:
    query = select(Relationship).where(Relationship.workspace_id == access.id)
    if asset_id:
        query = query.where(
            or_(Relationship.source_asset_id == asset_id, Relationship.target_asset_id == asset_id)
        )
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(Relationship.created_at, Relationship.id).offset(offset).limit(limit)
    )
    return Page[RelationshipOut](
        items=[RelationshipOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )


@router.post(
    "/workspaces/{workspace_id}/relationships",
    response_model=RelationshipOut,
    status_code=status.HTTP_201_CREATED,
)
def create_relationship(body: RelationshipCreate, access: CanEdit, db: Db) -> Relationship:
    _get_asset(db, access.id, body.source_asset_id)
    _get_asset(db, access.id, body.target_asset_id)
    rel = Relationship(
        **body.model_dump(),
        workspace_id=access.id,
        created_by=access.actor.id,
        updated_by=access.actor.id,
    )
    db.add(rel)
    db.flush()
    _log(db, access, "relationship.created", "relationship", rel.id, new=audit.snapshot(rel))
    db.commit()
    return rel


@router.get(
    "/workspaces/{workspace_id}/relationships/{relationship_id}", response_model=RelationshipOut
)
def get_relationship(relationship_id: uuid.UUID, access: CanRead, db: Db) -> Relationship:
    return _get_rel(db, access.id, relationship_id)


@router.patch(
    "/workspaces/{workspace_id}/relationships/{relationship_id}", response_model=RelationshipOut
)
def update_relationship(
    relationship_id: uuid.UUID, body: RelationshipUpdate, access: CanEdit, db: Db
) -> Relationship:
    rel = _get_rel(db, access.id, relationship_id)
    check_version(rel.version, body.version)
    prior = audit.snapshot(rel)
    for field, value in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(rel, field, value)
    rel.version += 1
    rel.updated_at = datetime.now(UTC)
    rel.updated_by = access.actor.id
    _log(db, access, "relationship.updated", "relationship", rel.id, prior, audit.snapshot(rel))
    db.commit()
    return rel


@router.delete(
    "/workspaces/{workspace_id}/relationships/{relationship_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_relationship(relationship_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    rel = _get_rel(db, access.id, relationship_id)
    _log(db, access, "relationship.deleted", "relationship", rel.id, prior=audit.snapshot(rel))
    db.delete(rel)
    db.commit()
