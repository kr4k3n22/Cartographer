"""Baselines, deviations from them, analyst suppressions, and snapshot comparison."""

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    AccountSeenOut,
    BaselineChange,
    BaselineComparison,
    BaselineCreate,
    BaselineEntryOut,
    BaselineOut,
    BaselineRef,
    BaselineUpdateOut,
    DeviationOut,
    DeviationPage,
    DeviceProfile,
    Page,
    ProfileFacet,
    SummaryFacet,
    SuppressionCreate,
    SuppressionOut,
)
from cartographer.core import audit, baseline, detections, jobs, profile
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Baseline,
    BaselineEntry,
    BaselineStatus,
    BaselineSuppression,
    BaselineUpdate,
    EvidenceItem,
    IdentifierKind,
    ImportJob,
    IngestSource,
    User,
)

router = APIRouter(tags=["baselines"])

MAX_TRAINING = timedelta(days=366)
MAX_WINDOW = timedelta(days=92)
DEVIATION_FACETS = ("new_host", *baseline.BASE_LEVEL.keys())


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


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _unprocessable(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


def _names(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    rows = db.execute(select(User.id, User.display_name).where(User.id.in_(ids))).all()
    return {r[0]: r[1] for r in rows}


def _out(db: Session, items: list[Baseline]) -> list[BaselineOut]:
    names = _names(db, {b.created_by for b in items})
    out = []
    for b in items:
        item = BaselineOut.model_validate(b)
        item.created_by_name = names.get(b.created_by, "")
        out.append(item)
    return out


def _get(db: Session, ws: uuid.UUID, baseline_id: uuid.UUID) -> Baseline:
    item = db.get(Baseline, baseline_id)
    if item is None or item.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Baseline not found.")
    return item


def _ready(db: Session, ws: uuid.UUID, baseline_id: uuid.UUID) -> Baseline:
    item = _get(db, ws, baseline_id)
    if item.status != BaselineStatus.READY:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"This baseline is {item.status.value}, not ready yet."
        )
    return item


@router.get("/workspaces/{workspace_id}/baselines", response_model=list[BaselineOut])
def list_baselines(access: CanRead, db: Db) -> list[BaselineOut]:
    items = list(
        db.scalars(
            select(Baseline)
            .where(Baseline.workspace_id == access.id)
            .order_by(Baseline.created_at.desc())
        )
    )
    return _out(db, items)


@router.post(
    "/workspaces/{workspace_id}/baselines",
    response_model=BaselineOut,
    status_code=status.HTTP_201_CREATED,
)
def create_baseline(body: BaselineCreate, access: CanEdit, db: Db) -> BaselineOut:
    start = _utc(body.train_start)
    if body.follows_new_data:
        # Reads everything from the start on; the end moves with the newest record read.
        end = datetime.now(UTC)
    elif body.train_end is None:
        raise _unprocessable("A fixed baseline needs train_end.")
    else:
        end = _utc(body.train_end)
    if start >= end:
        raise _unprocessable("train_start must be before train_end (or before now).")
    if not body.follows_new_data and end - start > MAX_TRAINING:
        # A following baseline grows past any limit anyway; its start only sets where it
        # begins reading.
        raise _unprocessable("A training window can be at most 366 days.")
    item = Baseline(
        workspace_id=access.id,
        name=body.name,
        description=body.description,
        train_start=start,
        train_end=end,
        created_by=access.actor.id,
        follows_new_data=body.follows_new_data,
    )
    db.add(item)
    db.flush()
    db.refresh(item)
    _log(db, access, "baseline.created", "baseline", item.id, new=audit.snapshot(item))
    db.commit()
    jobs.enqueue_baseline(item.id, access.actor.id)
    db.refresh(item)
    return _out(db, [item])[0]


@router.get("/workspaces/{workspace_id}/baselines/compare", response_model=BaselineComparison)
def compare_baselines(
    a: uuid.UUID,
    b: uuid.UUID,
    access: CanRead,
    db: Db,
    limit: Annotated[int, Query(ge=1, le=2000)] = 500,
) -> BaselineComparison:
    """What changed between two baseline snapshots: entries only in B and entries only in A."""
    first, second = _ready(db, access.id, a), _ready(db, access.id, b)
    result = baseline.compare(db, first, second, limit)
    outs = _out(db, [first, second])
    return BaselineComparison(
        a=outs[0],
        b=outs[1],
        added=[BaselineEntryOut.model_validate(e) for e in result["added"]],
        added_by_facet=result["added_by_facet"],
        dropped=[BaselineEntryOut.model_validate(e) for e in result["dropped"]],
        dropped_by_facet=result["dropped_by_facet"],
    )


@router.get("/workspaces/{workspace_id}/baselines/{baseline_id}", response_model=BaselineOut)
def get_baseline(baseline_id: uuid.UUID, access: CanRead, db: Db) -> BaselineOut:
    return _out(db, [_get(db, access.id, baseline_id)])[0]


@router.post("/workspaces/{workspace_id}/baselines/{baseline_id}/retry", response_model=BaselineOut)
def retry_baseline(baseline_id: uuid.UUID, access: CanEdit, db: Db) -> BaselineOut:
    item = _get(db, access.id, baseline_id)
    if item.status not in (BaselineStatus.FAILED, BaselineStatus.QUEUED):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Only a failed or queued baseline is retried."
        )
    item.status = BaselineStatus.QUEUED
    item.error = ""
    _log(db, access, "baseline.retried", "baseline", item.id)
    db.commit()
    jobs.enqueue_baseline(item.id, access.actor.id)
    db.refresh(item)
    return _out(db, [item])[0]


@router.patch("/workspaces/{workspace_id}/baselines/{baseline_id}", response_model=BaselineOut)
def change_baseline(
    baseline_id: uuid.UUID, body: BaselineChange, access: CanEdit, db: Db
) -> BaselineOut:
    """Stop following new data (the baseline keeps what it has read and stays fixed from then
    on), or start following. Starting recomputes the baseline from its start time, so the
    imports it has read are known exactly; until then it is queued."""
    item = _get(db, access.id, baseline_id)
    if body.follows_new_data == item.follows_new_data:
        return _out(db, [item])[0]
    if item.status == BaselineStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, "Wait until the baseline is computed.")
    prior = audit.snapshot(item)
    item.follows_new_data = body.follows_new_data
    if body.follows_new_data:
        item.status = BaselineStatus.QUEUED
        item.error = ""
    db.flush()
    _log(db, access, "baseline.following_changed", "baseline", item.id, prior,
         audit.snapshot(item))  # fmt: skip
    db.commit()
    if body.follows_new_data:
        jobs.enqueue_baseline(item.id, access.actor.id)
    db.refresh(item)
    return _out(db, [item])[0]


@router.get(
    "/workspaces/{workspace_id}/baselines/{baseline_id}/updates",
    response_model=list[BaselineUpdateOut],
)
def baseline_updates(
    baseline_id: uuid.UUID,
    access: CanRead,
    db: Db,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[BaselineUpdateOut]:
    """The imports a following baseline read after it was computed, newest first."""
    item = _get(db, access.id, baseline_id)
    rows = db.execute(
        select(BaselineUpdate, EvidenceItem.id, EvidenceItem.filename, IngestSource.name)
        .join(ImportJob, ImportJob.id == BaselineUpdate.job_id)
        .join(EvidenceItem, EvidenceItem.id == ImportJob.evidence_id)
        .outerjoin(IngestSource, IngestSource.id == EvidenceItem.ingest_source_id)
        .where(
            BaselineUpdate.workspace_id == access.id,
            BaselineUpdate.baseline_id == item.id,
            BaselineUpdate.initial.is_(False),
        )
        .order_by(BaselineUpdate.created_at.desc(), BaselineUpdate.id.desc())
        .limit(limit)
    ).all()
    return [
        BaselineUpdateOut(
            job_id=u.job_id,
            evidence_id=evidence_id,
            filename=filename,
            live_source=source or "",
            created_at=u.created_at,
            added=u.added,
            changed=u.changed,
            removed=u.removed,
            unpaired=u.unpaired,
        )
        for u, evidence_id, filename, source in rows
    ]


@router.delete(
    "/workspaces/{workspace_id}/baselines/{baseline_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_baseline(baseline_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    item = _get(db, access.id, baseline_id)
    _log(db, access, "baseline.deleted", "baseline", item.id, prior=audit.snapshot(item))
    db.delete(item)
    db.commit()


@router.get(
    "/workspaces/{workspace_id}/baselines/{baseline_id}/entries",
    response_model=Page[BaselineEntryOut],
)
def baseline_entries(
    baseline_id: uuid.UUID,
    access: CanRead,
    db: Db,
    facet: Annotated[str | None, Query(max_length=32)] = None,
    subject: Annotated[str | None, Query(max_length=300)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[BaselineEntryOut]:
    """What the baseline contains, most frequent first."""
    item = _ready(db, access.id, baseline_id)
    query = select(BaselineEntry).where(BaselineEntry.baseline_id == item.id)
    if facet:
        query = query.where(BaselineEntry.facet == facet)
    if subject:
        query = query.where(BaselineEntry.subject == subject)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(BaselineEntry.count.desc(), BaselineEntry.id).offset(offset).limit(limit)
    )
    return Page[BaselineEntryOut](
        items=[BaselineEntryOut.model_validate(r) for r in rows],
        total=total,
        offset=offset,
        limit=limit,
    )


def _assets_for(db: Session, ws: uuid.UUID, ips: set[str]) -> dict[str, tuple[uuid.UUID, str]]:
    if not ips:
        return {}
    rows = db.execute(
        select(AssetIdentifier.value, Asset.id, Asset.name)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(
            Asset.workspace_id == ws,
            AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
            AssetIdentifier.valid_to.is_(None),
            AssetIdentifier.value.in_(ips),
        )
    ).all()
    return {r[0]: (r[1], r[2]) for r in rows}


@router.get(
    "/workspaces/{workspace_id}/baselines/{baseline_id}/deviations",
    response_model=DeviationPage,
)
def baseline_deviations(
    baseline_id: uuid.UUID,
    start: datetime,
    end: datetime,
    access: CanRead,
    db: Db,
    facet: Annotated[list[str] | None, Query()] = None,
    subject: Annotated[str | None, Query(max_length=300)] = None,
    level: Annotated[str | None, Query(pattern="^(low|medium|high)$")] = None,
    include_suppressed: bool = False,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> DeviationPage:
    """What happened in [start, end) that the baseline did not contain."""
    item = _ready(db, access.id, baseline_id)
    start, end = _utc(start), _utc(end)
    if start >= end:
        raise _unprocessable("The start time must be before the end time.")
    if end - start > MAX_WINDOW:
        raise _unprocessable("A comparison window can be at most 92 days.")
    for f in facet or []:
        if f not in DEVIATION_FACETS:
            raise _unprocessable(f"Unknown facet {f!r}.")
    devs, info = baseline.deviations(
        db, item, baseline.Window(start, end), facets=facet or None, subject=subject
    )
    suppressed = sum(1 for d in devs if d.suppressed_by is not None)
    if not include_suppressed:
        devs = [d for d in devs if d.suppressed_by is None]
    if level:
        devs = [d for d in devs if d.level == level]
    by_facet = dict(Counter(d.facet for d in devs))
    page = devs[offset : offset + limit]
    address_subjects = {
        d.subject for d in page if baseline.FACETS.get(d.facet, ("address",))[0] == "address"
    }
    address_subjects |= {d.subject for d in page if d.facet == "new_host"}
    assets = _assets_for(db, access.id, address_subjects)
    items = []
    for d in page:
        asset = assets.get(d.subject)
        items.append(
            DeviationOut(
                facet=d.facet,
                subject=d.subject,
                value=d.value,
                count=d.count,
                first_seen=d.first_seen,
                last_seen=d.last_seen,
                evidence_ids=d.evidence_ids,
                level=d.level,
                reason=d.reason,
                peer_group=d.peer_group,
                group_hosts=d.group_hosts,
                suppressed_by=d.suppressed_by,
                asset_id=asset[0] if asset else None,
                asset_name=asset[1] if asset else "",
            )
        )
    return DeviationPage(
        baseline_id=item.id,
        start=start,
        end=end,
        items=items,
        total=len(devs),
        offset=offset,
        limit=limit,
        suppressed=suppressed,
        by_facet=by_facet,
        truncated_facets=info["truncated_facets"],
        skipped_facets=info["skipped_facets"],
        reference_changed=info["reference_changed"],
    )


# --- analyst tuning -----------------------------------------------------------------------------


def _suppressions_out(db: Session, rows: list[BaselineSuppression]) -> list[SuppressionOut]:
    names = _names(db, {r.created_by for r in rows})
    out = []
    for r in rows:
        item = SuppressionOut.model_validate(r)
        item.created_by_name = names.get(r.created_by, "")
        out.append(item)
    return out


@router.get("/workspaces/{workspace_id}/baseline-suppressions", response_model=list[SuppressionOut])
def list_suppressions(access: CanRead, db: Db) -> list[SuppressionOut]:
    rows = list(
        db.scalars(
            select(BaselineSuppression)
            .where(BaselineSuppression.workspace_id == access.id)
            .order_by(BaselineSuppression.created_at.desc())
        )
    )
    return _suppressions_out(db, rows)


@router.post(
    "/workspaces/{workspace_id}/baseline-suppressions",
    response_model=SuppressionOut,
    status_code=status.HTTP_201_CREATED,
)
def create_suppression(body: SuppressionCreate, access: CanEdit, db: Db) -> SuppressionOut:
    rule = body.facet.removeprefix("rule:")
    if body.facet not in DEVIATION_FACETS and not (
        body.facet.startswith("rule:") and rule in detections.rules_for(db, access.id, True)
    ):
        raise _unprocessable(f"Unknown facet {body.facet!r}.")
    if not body.subject and not body.value:
        raise _unprocessable("Name a subject, a value or both; a whole facet cannot be hidden.")
    expires = _utc(body.expires_at) if body.expires_at else None
    if expires is not None and expires <= datetime.now(UTC):
        raise _unprocessable("expires_at must be in the future.")
    row = BaselineSuppression(
        workspace_id=access.id,
        facet=body.facet,
        subject=body.subject,
        value=body.value,
        reason=body.reason,
        expires_at=expires,
        created_by=access.actor.id,
    )
    db.add(row)
    db.flush()
    db.refresh(row)
    _log(
        db,
        access,
        "baseline_suppression.created",
        "baseline_suppression",
        row.id,
        new=audit.snapshot(row),
    )
    db.commit()
    return _suppressions_out(db, [row])[0]


@router.delete(
    "/workspaces/{workspace_id}/baseline-suppressions/{suppression_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_suppression(suppression_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    row = db.get(BaselineSuppression, suppression_id)
    if row is None or row.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Suppression not found.")
    _log(
        db,
        access,
        "baseline_suppression.deleted",
        "baseline_suppression",
        row.id,
        prior=audit.snapshot(row),
    )
    db.delete(row)
    db.commit()


@router.get(
    "/workspaces/{workspace_id}/baselines/{baseline_id}/summary",
    response_model=dict[str, SummaryFacet],
)
def baseline_summary(baseline_id: uuid.UUID, access: CanRead, db: Db) -> dict[str, Any]:
    """Network-wide view: per kind of behaviour, how many subjects and the most shared values."""
    item = _ready(db, access.id, baseline_id)
    return profile.network_summary(db, item.id)


@router.get("/workspaces/{workspace_id}/assets/{asset_id}/profile", response_model=DeviceProfile)
def device_profile(
    asset_id: uuid.UUID,
    access: CanRead,
    db: Db,
    baseline_id: uuid.UUID | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> DeviceProfile:
    """One device's part of a baseline (the newest ready one unless named) and the accounts seen
    on it in records."""
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    if start and end and _utc(start) >= _utc(end):
        raise _unprocessable("The start time must be before the end time.")
    if baseline_id is not None:
        chosen: Baseline | None = _ready(db, access.id, baseline_id)
    else:
        chosen = db.scalars(
            select(Baseline)
            .where(Baseline.workspace_id == access.id, Baseline.status == BaselineStatus.READY)
            .order_by(Baseline.train_end.desc(), Baseline.created_at.desc())
            .limit(1)
        ).first()
    ident = profile.identity(db, asset)
    facets = profile.device_baseline(db, chosen.id, ident) if chosen else {}
    accounts = profile.accounts_seen(
        db, access.id, ident, _utc(start) if start else None, _utc(end) if end else None
    )
    return DeviceProfile(
        asset_id=asset.id,
        addresses=ident.addresses,
        names=ident.names,
        baseline=BaselineRef.model_validate(chosen) if chosen else None,
        facets={k: ProfileFacet.model_validate(v) for k, v in facets.items()},
        accounts=[AccountSeenOut.model_validate(a) for a in accounts],
    )
