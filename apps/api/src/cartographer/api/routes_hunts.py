"""Hunt notebooks.

A hunt holds a hypothesis, the ATT&CK techniques it is about, entries (analyst notes and
hunting views saved with the rows they showed) and a conclusion. Everything an analyst writes is
an analyst assertion with its author and time. Entries are append-only: a wrong one is
retracted with a reason and stays visible. Every change is audited.
"""

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.routes_hunting import compute, window
from cartographer.api.schemas import (
    HuntConclude,
    HuntCreate,
    HuntDetail,
    HuntEntryCreate,
    HuntEntryOut,
    HuntOut,
    HuntReopen,
    HuntRetract,
    HuntSnapshotRow,
    HuntUpdate,
    Page,
)
from cartographer.core import audit, hunts
from cartographer.core.models import Hunt, HuntEntry, User, WorkspaceRole

router = APIRouter(tags=["hunts"])

# Besides its author, these roles may change anyone's hunt or retract anyone's entry.
MODERATORS = {WorkspaceRole.WORKSPACE_ADMIN, WorkspaceRole.LEAD_ANALYST}


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    object_type: str,
    object_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type=object_type,
        object_id=object_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _names(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = db.execute(select(User.id, User.display_name).where(User.id.in_(wanted))).all()
    return {r[0]: r[1] for r in rows}


def _may_change(access: WorkspaceAccess, author: uuid.UUID) -> bool:
    if access.role == WorkspaceRole.REVIEWER:
        return False
    return author == access.actor.id or access.role in MODERATORS


def _hunt(db: Session, ws: uuid.UUID, hunt_id: uuid.UUID) -> Hunt:
    hunt = db.get(Hunt, hunt_id)
    if hunt is None or hunt.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hunt not found.")
    return hunt


def _require_author(access: WorkspaceAccess, author: uuid.UUID, what: str) -> None:
    if not _may_change(access, author):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Only the {what}'s author, a lead analyst or a workspace administrator can do that.",
        )


def _hunts_out(db: Session, access: WorkspaceAccess, items: list[Hunt]) -> list[HuntOut]:
    names = _names(db, [u for h in items for u in (h.created_by, h.updated_by, h.concluded_by)])
    counts: dict[uuid.UUID, int] = {}
    if items:
        counts = {
            r[0]: int(r[1])
            for r in db.execute(
                select(HuntEntry.hunt_id, func.count())
                .where(
                    HuntEntry.hunt_id.in_([h.id for h in items]), HuntEntry.retracted_at.is_(None)
                )
                .group_by(HuntEntry.hunt_id)
            ).all()
        }
    return [
        HuntOut(
            id=h.id,
            title=h.title,
            hypothesis=h.hypothesis,
            techniques=list(h.techniques),
            status=h.status,
            outcome=h.outcome,
            conclusion=h.conclusion,
            created_at=h.created_at,
            created_by=h.created_by,
            created_by_name=names.get(h.created_by, ""),
            updated_at=h.updated_at,
            updated_by_name=names.get(h.updated_by, "") if h.updated_by else "",
            concluded_at=h.concluded_at,
            concluded_by_name=names.get(h.concluded_by, "") if h.concluded_by else "",
            version=h.version,
            entries=counts.get(h.id, 0),
            can_edit=_may_change(access, h.created_by),
        )
        for h in items
    ]


def _entries_out(
    db: Session, access: WorkspaceAccess, entries: list[HuntEntry]
) -> list[HuntEntryOut]:
    names = _names(db, [u for e in entries for u in (e.created_by, e.retracted_by)])
    out = []
    for e in entries:
        snap = e.snapshot or {}
        out.append(
            HuntEntryOut(
                id=e.id,
                kind=e.kind,
                body=e.body,
                view=e.view,
                window_start=e.window_start,
                window_end=e.window_end,
                snapshot_rows=[HuntSnapshotRow.model_validate(r) for r in snap.get("rows", [])],
                snapshot_total=int(snap.get("total", 0)),
                snapshot_records=int(snap.get("records", 0)),
                snapshot_truncated=bool(snap.get("truncated", False)),
                evidence_ids=[uuid.UUID(x) for x in e.evidence_ids],
                created_at=e.created_at,
                created_by=e.created_by,
                created_by_name=names.get(e.created_by, ""),
                retracted_at=e.retracted_at,
                retracted_by_name=names.get(e.retracted_by, "") if e.retracted_by else "",
                retract_reason=e.retract_reason,
                can_retract=e.retracted_at is None and _may_change(access, e.created_by),
            )
        )
    return out


def _detail(db: Session, access: WorkspaceAccess, hunt: Hunt) -> HuntDetail:
    entries = list(
        db.scalars(
            select(HuntEntry).where(HuntEntry.hunt_id == hunt.id).order_by(HuntEntry.created_at)
        )
    )
    return HuntDetail(
        hunt=_hunts_out(db, access, [hunt])[0], entries=_entries_out(db, access, entries)
    )


@router.get("/workspaces/{workspace_id}/hunts", response_model=Page[HuntOut])
def list_hunts(
    access: CanRead,
    db: Db,
    status_: Annotated[str | None, Query(alias="status", pattern="^(open|concluded)$")] = None,
    technique: Annotated[str | None, Query(pattern=r"^T\d{4}(\.\d{3})?$")] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Page[HuntOut]:
    query = select(Hunt).where(Hunt.workspace_id == access.id)
    if status_:
        query = query.where(Hunt.status == status_)
    if technique:
        query = query.where(Hunt.techniques.contains([technique]))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = list(
        db.scalars(query.order_by(Hunt.status, Hunt.created_at.desc()).offset(offset).limit(limit))
    )
    return Page[HuntOut](
        items=_hunts_out(db, access, items), total=total, offset=offset, limit=limit
    )


@router.post(
    "/workspaces/{workspace_id}/hunts",
    response_model=HuntDetail,
    status_code=status.HTTP_201_CREATED,
)
def create_hunt(body: HuntCreate, access: CanEdit, db: Db) -> HuntDetail:
    hunt = Hunt(
        workspace_id=access.id,
        title=body.title,
        hypothesis=body.hypothesis,
        techniques=sorted(set(body.techniques)),
        created_by=access.actor.id,
    )
    db.add(hunt)
    db.flush()
    db.refresh(hunt)
    _log(db, access, "hunt.created", "hunt", hunt.id, new=audit.snapshot(hunt))
    db.commit()
    return _detail(db, access, hunt)


@router.get("/workspaces/{workspace_id}/hunts/{hunt_id}", response_model=HuntDetail)
def get_hunt(hunt_id: uuid.UUID, access: CanRead, db: Db) -> HuntDetail:
    return _detail(db, access, _hunt(db, access.id, hunt_id))


@router.patch("/workspaces/{workspace_id}/hunts/{hunt_id}", response_model=HuntDetail)
def update_hunt(hunt_id: uuid.UUID, body: HuntUpdate, access: CanEdit, db: Db) -> HuntDetail:
    hunt = _hunt(db, access.id, hunt_id)
    _require_author(access, hunt.created_by, "hunt")
    check_version(hunt.version, body.version)
    prior = audit.snapshot(hunt)
    if body.title is not None:
        hunt.title = body.title
    if body.hypothesis is not None:
        hunt.hypothesis = body.hypothesis
    if body.techniques is not None:
        hunt.techniques = sorted(set(body.techniques))
    hunt.updated_at = datetime.now(UTC)
    hunt.updated_by = access.actor.id
    hunt.version += 1
    db.flush()
    _log(db, access, "hunt.updated", "hunt", hunt.id, prior=prior, new=audit.snapshot(hunt))
    db.commit()
    return _detail(db, access, hunt)


@router.post("/workspaces/{workspace_id}/hunts/{hunt_id}/conclude", response_model=HuntDetail)
def conclude_hunt(hunt_id: uuid.UUID, body: HuntConclude, access: CanEdit, db: Db) -> HuntDetail:
    hunt = _hunt(db, access.id, hunt_id)
    _require_author(access, hunt.created_by, "hunt")
    check_version(hunt.version, body.version)
    if hunt.status != "open":
        raise HTTPException(status.HTTP_409_CONFLICT, "This hunt is already concluded.")
    prior = audit.snapshot(hunt)
    now = datetime.now(UTC)
    hunt.status, hunt.outcome, hunt.conclusion = "concluded", body.outcome, body.conclusion
    hunt.concluded_at, hunt.concluded_by = now, access.actor.id
    hunt.updated_at, hunt.updated_by = now, access.actor.id
    hunt.version += 1
    db.flush()
    _log(db, access, "hunt.concluded", "hunt", hunt.id, prior=prior, new=audit.snapshot(hunt))
    db.commit()
    return _detail(db, access, hunt)


@router.post("/workspaces/{workspace_id}/hunts/{hunt_id}/reopen", response_model=HuntDetail)
def reopen_hunt(hunt_id: uuid.UUID, body: HuntReopen, access: CanEdit, db: Db) -> HuntDetail:
    """Reopen a concluded hunt. The earlier conclusion stays in the audit log."""
    hunt = _hunt(db, access.id, hunt_id)
    _require_author(access, hunt.created_by, "hunt")
    check_version(hunt.version, body.version)
    if hunt.status != "concluded":
        raise HTTPException(status.HTTP_409_CONFLICT, "This hunt is already open.")
    prior = audit.snapshot(hunt)
    hunt.status, hunt.outcome = "open", None
    hunt.concluded_at = hunt.concluded_by = None
    hunt.updated_at, hunt.updated_by = datetime.now(UTC), access.actor.id
    hunt.version += 1
    db.flush()
    _log(db, access, "hunt.reopened", "hunt", hunt.id, prior=prior, new=audit.snapshot(hunt))
    db.commit()
    return _detail(db, access, hunt)


@router.post(
    "/workspaces/{workspace_id}/hunts/{hunt_id}/entries",
    response_model=HuntDetail,
    status_code=status.HTTP_201_CREATED,
)
def add_entry(hunt_id: uuid.UUID, body: HuntEntryCreate, access: CanEdit, db: Db) -> HuntDetail:
    """Add a note, or save a hunting view. A saved view is computed here from the stored
    records for the given window (default: the latest week), not taken from the client."""
    hunt = _hunt(db, access.id, hunt_id)
    if hunt.status != "open":
        raise HTTPException(status.HTTP_409_CONFLICT, "Reopen the hunt to add to it.")
    if body.kind == "note":
        if not body.body or body.view or body.start or body.end:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "A note needs text and nothing else."
            )
        entry = HuntEntry(
            workspace_id=access.id, hunt_id=hunt.id, kind="note", body=body.body,
            created_by=access.actor.id,
        )  # fmt: skip
    else:
        if body.view is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Name the view to save.")
        start, end = window(db, access.id, body.start, body.end)
        data = compute(db, access.id, body.view, start, end)
        snap, evidence = hunts.snapshot(body.view, data)
        entry = HuntEntry(
            workspace_id=access.id, hunt_id=hunt.id, kind="view", body=body.body,
            view=body.view, window_start=start, window_end=end, snapshot=snap,
            evidence_ids=evidence, created_by=access.actor.id,
        )  # fmt: skip
    db.add(entry)
    db.flush()
    db.refresh(entry)
    _log(db, access, "hunt_entry.created", "hunt_entry", entry.id, new=audit.snapshot(entry))
    db.commit()
    return _detail(db, access, hunt)


@router.post(
    "/workspaces/{workspace_id}/hunts/{hunt_id}/entries/{entry_id}/retract",
    response_model=HuntDetail,
)
def retract_entry(
    hunt_id: uuid.UUID, entry_id: uuid.UUID, body: HuntRetract, access: CanEdit, db: Db
) -> HuntDetail:
    hunt = _hunt(db, access.id, hunt_id)
    entry = db.get(HuntEntry, entry_id)
    if entry is None or entry.hunt_id != hunt.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Entry not found.")
    _require_author(access, entry.created_by, "entry")
    if entry.retracted_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This entry is already retracted.")
    prior = audit.snapshot(entry)
    entry.retracted_at, entry.retracted_by = datetime.now(UTC), access.actor.id
    entry.retract_reason = body.reason
    db.flush()
    _log(
        db, access, "hunt_entry.retracted", "hunt_entry", entry.id,
        prior=prior, new=audit.snapshot(entry),
    )  # fmt: skip
    db.commit()
    return _detail(db, access, hunt)
