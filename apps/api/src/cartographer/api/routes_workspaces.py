"""Workspaces, membership, investigations and the workspace audit trail."""

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select

from cartographer.api.deps import CanEdit, CanManage, CanRead, CurrentActor, Db, check_version
from cartographer.api.schemas import (
    AuditOut,
    InvestigationCreate,
    InvestigationOut,
    InvestigationUpdate,
    MemberOut,
    MemberSet,
    Page,
    WorkspaceCreate,
    WorkspaceOut,
    WorkspaceUpdate,
)
from cartographer.core import audit
from cartographer.core.models import (
    AuditEvent,
    Investigation,
    User,
    Workspace,
    WorkspaceMembership,
    WorkspaceRole,
)

router = APIRouter(tags=["workspaces"])


def _out(ws: Workspace, role: WorkspaceRole | None) -> WorkspaceOut:
    out = WorkspaceOut.model_validate(ws)
    out.role = role
    return out


@router.get("/workspaces", response_model=list[WorkspaceOut])
def list_workspaces(actor: CurrentActor, db: Db) -> list[WorkspaceOut]:
    rows = db.execute(
        select(Workspace, WorkspaceMembership.role)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(WorkspaceMembership.user_id == actor.id)
        .order_by(Workspace.name)
    ).all()
    return [_out(ws, role) for ws, role in rows]


@router.post("/workspaces", response_model=WorkspaceOut, status_code=status.HTTP_201_CREATED)
def create_workspace(body: WorkspaceCreate, actor: CurrentActor, db: Db) -> WorkspaceOut:
    if not actor.user.is_system_admin:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only system administrators create workspaces."
        )
    ws = Workspace(**body.model_dump(), created_by=actor.id)
    db.add(ws)
    db.flush()
    db.add(
        WorkspaceMembership(
            workspace_id=ws.id, user_id=actor.id, role=WorkspaceRole.WORKSPACE_ADMIN
        )
    )
    audit.record(
        db,
        action="workspace.created",
        actor_id=actor.id,
        actor_name=actor.name,
        workspace_id=ws.id,
        object_type="workspace",
        object_id=ws.id,
        new=audit.snapshot(ws),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    return _out(ws, WorkspaceRole.WORKSPACE_ADMIN)


@router.get("/workspaces/{workspace_id}", response_model=WorkspaceOut)
def get_workspace(access: CanRead) -> WorkspaceOut:
    return _out(access.workspace, access.role)


@router.patch("/workspaces/{workspace_id}", response_model=WorkspaceOut)
def update_workspace(body: WorkspaceUpdate, access: CanManage, db: Db) -> WorkspaceOut:
    ws = db.get(Workspace, access.id)
    assert ws is not None
    check_version(ws.version, body.version)
    prior = audit.snapshot(ws)
    for field, value in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(ws, field, value)
    ws.version += 1
    ws.updated_at = datetime.now(UTC)
    audit.record(
        db,
        action="workspace.updated",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=ws.id,
        object_type="workspace",
        object_id=ws.id,
        prior=prior,
        new=audit.snapshot(ws),
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return _out(ws, access.role)


@router.get("/workspaces/{workspace_id}/members", response_model=list[MemberOut])
def list_members(access: CanRead, db: Db) -> list[MemberOut]:
    rows = db.execute(
        select(WorkspaceMembership, User)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(WorkspaceMembership.workspace_id == access.id)
        .order_by(User.username)
    ).all()
    return [
        MemberOut(
            user_id=u.id,
            username=u.username,
            display_name=u.display_name,
            role=m.role,
            is_service=u.is_service,
            can_scan=m.can_scan,
        )
        for m, u in rows
    ]


def _admin_count(db: Db, workspace_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count()).where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.role == WorkspaceRole.WORKSPACE_ADMIN,
            )
        )
        or 0
    )


@router.put("/workspaces/{workspace_id}/members/{user_id}", response_model=MemberOut)
def set_member(user_id: uuid.UUID, body: MemberSet, access: CanManage, db: Db) -> MemberOut:
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    if user.is_service:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This account belongs to a live source. Manage it from the Live sources page.",
        )
    membership = db.get(WorkspaceMembership, (access.id, user_id))
    prior = None if membership is None else {"role": membership.role.value}
    if membership is None:
        membership = WorkspaceMembership(workspace_id=access.id, user_id=user_id, role=body.role)
        db.add(membership)
    else:
        if (
            membership.role == WorkspaceRole.WORKSPACE_ADMIN
            and body.role != WorkspaceRole.WORKSPACE_ADMIN
            and _admin_count(db, access.id) <= 1
        ):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A workspace needs at least one workspace administrator."
            )
        membership.role = body.role
    audit.record(
        db,
        action="workspace.member_set",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="user",
        object_id=user_id,
        prior=prior,
        new={"role": body.role.value},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    if body.role == WorkspaceRole.REVIEWER and membership.can_scan:
        # Reviewers only read; scanning goes with the role change.
        membership.can_scan = False
    return MemberOut(
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=body.role,
        can_scan=membership.can_scan,
    )


@router.delete(
    "/workspaces/{workspace_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT
)
def remove_member(user_id: uuid.UUID, access: CanManage, db: Db) -> None:
    membership = db.get(WorkspaceMembership, (access.id, user_id))
    if membership is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "That user is not a member of this workspace."
        )
    user = db.get(User, user_id)
    if user is not None and user.is_service:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This account belongs to a live source. Revoke the source instead.",
        )
    if membership.role == WorkspaceRole.WORKSPACE_ADMIN and _admin_count(db, access.id) <= 1:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A workspace needs at least one workspace administrator."
        )
    db.delete(membership)
    audit.record(
        db,
        action="workspace.member_removed",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="user",
        object_id=user_id,
        prior={"role": membership.role.value},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()


# --- investigations -------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/investigations", response_model=list[InvestigationOut])
def list_investigations(access: CanRead, db: Db) -> list[Investigation]:
    return list(
        db.scalars(
            select(Investigation)
            .where(Investigation.workspace_id == access.id)
            .order_by(Investigation.created_at.desc())
        )
    )


@router.post(
    "/workspaces/{workspace_id}/investigations",
    response_model=InvestigationOut,
    status_code=status.HTTP_201_CREATED,
)
def create_investigation(body: InvestigationCreate, access: CanEdit, db: Db) -> Investigation:
    inv = Investigation(**body.model_dump(), workspace_id=access.id, created_by=access.actor.id)
    db.add(inv)
    db.flush()
    audit.record(
        db,
        action="investigation.created",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="investigation",
        object_id=inv.id,
        new=audit.snapshot(inv),
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return inv


def _get_investigation(db: Db, workspace_id: uuid.UUID, inv_id: uuid.UUID) -> Investigation:
    inv = db.get(Investigation, inv_id)
    if inv is None or inv.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Investigation not found.")
    return inv


@router.get(
    "/workspaces/{workspace_id}/investigations/{investigation_id}", response_model=InvestigationOut
)
def get_investigation(investigation_id: uuid.UUID, access: CanRead, db: Db) -> Investigation:
    return _get_investigation(db, access.id, investigation_id)


@router.patch(
    "/workspaces/{workspace_id}/investigations/{investigation_id}", response_model=InvestigationOut
)
def update_investigation(
    investigation_id: uuid.UUID, body: InvestigationUpdate, access: CanEdit, db: Db
) -> Investigation:
    inv = _get_investigation(db, access.id, investigation_id)
    check_version(inv.version, body.version)
    prior = audit.snapshot(inv)
    for field, value in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(inv, field, value)
    inv.version += 1
    inv.updated_at = datetime.now(UTC)
    audit.record(
        db,
        action="investigation.updated",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="investigation",
        object_id=inv.id,
        prior=prior,
        new=audit.snapshot(inv),
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return inv


# --- audit ----------------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/audit", response_model=Page[AuditOut])
def workspace_audit(
    access: CanRead,
    db: Db,
    object_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[AuditOut]:
    query = select(AuditEvent).where(AuditEvent.workspace_id == access.id)
    if object_id is not None:
        query = query.where(AuditEvent.object_id == object_id)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.order_by(AuditEvent.occurred_at.desc()).offset(offset).limit(limit))
    return Page[AuditOut](
        items=[AuditOut.model_validate(r) for r in rows], total=total, offset=offset, limit=limit
    )
