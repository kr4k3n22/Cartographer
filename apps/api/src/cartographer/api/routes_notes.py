"""Analyst notes on assets.

Notes are analyst assertions. They are stored and returned as plain text with their author and
time, kept apart from observed and inferred values, and every change is audited. Editing keeps the
earlier text as a revision.
"""

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import NoteCreate, NoteOut, NoteRevisionOut, NoteUpdate, Page
from cartographer.core import audit
from cartographer.core.models import Asset, AssetNote, AssetNoteRevision, User, WorkspaceRole

router = APIRouter(tags=["notes"])

# Besides its author, these roles may edit or delete anyone's note in the workspace.
MODERATORS = {WorkspaceRole.WORKSPACE_ADMIN, WorkspaceRole.LEAD_ANALYST}


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    note_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="asset_note",
        object_id=note_id,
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


def _can_edit(access: WorkspaceAccess, note: AssetNote) -> bool:
    if access.role == WorkspaceRole.REVIEWER:
        return False
    return note.created_by == access.actor.id or access.role in MODERATORS


def _out(
    db: Session, access: WorkspaceAccess, notes: list[AssetNote], asset_names: bool = False
) -> list[NoteOut]:
    names = _names(db, [u for n in notes for u in (n.created_by, n.updated_by)])
    ids = [n.id for n in notes]
    counts: dict[uuid.UUID, int] = {}
    if ids:
        counts = {
            r[0]: int(r[1])
            for r in db.execute(
                select(AssetNoteRevision.note_id, func.count())
                .where(AssetNoteRevision.note_id.in_(ids))
                .group_by(AssetNoteRevision.note_id)
            ).all()
        }
    assets: dict[uuid.UUID, str] = {}
    if asset_names and notes:
        assets = {
            r[0]: r[1]
            for r in db.execute(
                select(Asset.id, Asset.name).where(Asset.id.in_({n.asset_id for n in notes}))
            ).all()
        }
    return [
        NoteOut(
            id=n.id,
            asset_id=n.asset_id,
            asset_name=assets.get(n.asset_id, ""),
            body=n.body,
            pinned=n.pinned,
            created_at=n.created_at,
            created_by=n.created_by,
            created_by_name=names.get(n.created_by, ""),
            updated_at=n.updated_at,
            updated_by=n.updated_by,
            updated_by_name=names.get(n.updated_by, "") if n.updated_by else "",
            version=n.version,
            revisions=counts.get(n.id, 0),
            can_edit=_can_edit(access, n),
        )
        for n in notes
    ]


def _asset(db: Session, workspace_id: uuid.UUID, asset_id: uuid.UUID) -> Asset:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    return asset


def _note(db: Session, workspace_id: uuid.UUID, note_id: uuid.UUID) -> AssetNote:
    note = db.get(AssetNote, note_id)
    if note is None or note.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Note not found.")
    return note


def _require_editor(access: WorkspaceAccess, note: AssetNote) -> None:
    if not _can_edit(access, note):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only the note's author, a lead analyst or a workspace administrator can change it.",
        )


@router.get("/workspaces/{workspace_id}/assets/{asset_id}/notes", response_model=list[NoteOut])
def list_asset_notes(asset_id: uuid.UUID, access: CanRead, db: Db) -> list[NoteOut]:
    _asset(db, access.id, asset_id)
    notes = list(
        db.scalars(
            select(AssetNote)
            .where(AssetNote.asset_id == asset_id)
            .order_by(AssetNote.pinned.desc(), AssetNote.created_at.desc())
        )
    )
    return _out(db, access, notes)


@router.post(
    "/workspaces/{workspace_id}/assets/{asset_id}/notes",
    response_model=NoteOut,
    status_code=status.HTTP_201_CREATED,
)
def create_note(asset_id: uuid.UUID, body: NoteCreate, access: CanEdit, db: Db) -> NoteOut:
    _asset(db, access.id, asset_id)
    note = AssetNote(
        workspace_id=access.id,
        asset_id=asset_id,
        body=body.body,
        pinned=body.pinned,
        created_by=access.actor.id,
    )
    db.add(note)
    db.flush()
    db.refresh(note)
    _log(db, access, "asset_note.created", note.id, new=audit.snapshot(note))
    db.commit()
    return _out(db, access, [note])[0]


@router.get("/workspaces/{workspace_id}/notes", response_model=Page[NoteOut])
def search_notes(
    access: CanRead,
    db: Db,
    q: Annotated[str | None, Query(max_length=200)] = None,
    author: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Page[NoteOut]:
    """Notes across the workspace, newest first, optionally containing some text."""
    query = select(AssetNote).where(AssetNote.workspace_id == access.id)
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(AssetNote.body.ilike(f"%{escaped}%", escape="\\"))
    if author is not None:
        query = query.where(or_(AssetNote.created_by == author, AssetNote.updated_by == author))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    notes = list(
        db.scalars(query.order_by(AssetNote.created_at.desc()).offset(offset).limit(limit))
    )
    return Page[NoteOut](
        items=_out(db, access, notes, asset_names=True), total=total, offset=offset, limit=limit
    )


@router.patch("/workspaces/{workspace_id}/notes/{note_id}", response_model=NoteOut)
def update_note(note_id: uuid.UUID, body: NoteUpdate, access: CanEdit, db: Db) -> NoteOut:
    note = _note(db, access.id, note_id)
    _require_editor(access, note)
    check_version(note.version, body.version)
    prior = audit.snapshot(note)
    now = datetime.now(UTC)
    if body.body is not None and body.body != note.body:
        db.add(
            AssetNoteRevision(
                workspace_id=access.id,
                note_id=note.id,
                version=note.version,
                body=note.body,
                written_at=note.updated_at or note.created_at,
                written_by=note.updated_by or note.created_by,
                replaced_by=access.actor.id,
            )
        )
        note.body = body.body
    if body.pinned is not None:
        note.pinned = body.pinned
    if audit.snapshot(note) == prior:
        return _out(db, access, [note])[0]
    note.updated_at = now
    note.updated_by = access.actor.id
    note.version += 1
    db.flush()
    _log(db, access, "asset_note.updated", note.id, prior=prior, new=audit.snapshot(note))
    db.commit()
    return _out(db, access, [note])[0]


@router.get(
    "/workspaces/{workspace_id}/notes/{note_id}/revisions", response_model=list[NoteRevisionOut]
)
def note_revisions(note_id: uuid.UUID, access: CanRead, db: Db) -> list[NoteRevisionOut]:
    _note(db, access.id, note_id)
    revs = list(
        db.scalars(
            select(AssetNoteRevision)
            .where(AssetNoteRevision.note_id == note_id)
            .order_by(AssetNoteRevision.version.desc())
        )
    )
    names = _names(db, [u for r in revs for u in (r.written_by, r.replaced_by)])
    return [
        NoteRevisionOut(
            version=r.version,
            body=r.body,
            written_at=r.written_at,
            written_by=r.written_by,
            written_by_name=names.get(r.written_by, ""),
            replaced_at=r.replaced_at,
            replaced_by=r.replaced_by,
            replaced_by_name=names.get(r.replaced_by, ""),
        )
        for r in revs
    ]


@router.delete("/workspaces/{workspace_id}/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_note(note_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    note = _note(db, access.id, note_id)
    _require_editor(access, note)
    prior = audit.snapshot(note)
    db.delete(note)
    _log(db, access, "asset_note.deleted", note_id, prior=prior)
    db.commit()
