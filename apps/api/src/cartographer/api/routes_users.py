"""User administration (system administrators) and the member picker directory."""

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import delete, func, select

from cartographer.api.deps import CurrentActor, Db, SystemAdmin
from cartographer.api.schemas import (
    PasswordReset,
    UserCreate,
    UserDirectoryEntry,
    UserOut,
    UserUpdate,
)
from cartographer.core import audit
from cartographer.core.models import User, UserSession, WorkspaceMembership, WorkspaceRole
from cartographer.core.passwords import hash_password, password_problem

router = APIRouter(tags=["users"])


@router.get("/users", response_model=list[UserOut])
def list_users(_: SystemAdmin, db: Db) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username)))


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, actor: SystemAdmin, db: Db) -> User:
    if db.scalar(select(User.id).where(func.lower(User.username) == body.username)):
        raise HTTPException(status.HTTP_409_CONFLICT, "That username is taken.")
    if problem := password_problem(body.password, body.username):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)
    user = User(
        username=body.username,
        display_name=body.display_name,
        password_hash=hash_password(body.password),
        is_system_admin=body.is_system_admin,
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        action="user.created",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="user",
        object_id=user.id,
        new=audit.snapshot(user),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, actor: SystemAdmin, db: Db) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    if user.is_service:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This account belongs to a live source. Manage it on the Live sources page.",
        )
    if user.id == actor.id and (body.is_active is False or body.is_system_admin is False):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "You cannot deactivate or demote your own account."
        )
    prior = audit.snapshot(user)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(user, field, value)
    if body.is_active is False:
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    audit.record(
        db,
        action="user.updated",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="user",
        object_id=user.id,
        prior=prior,
        new=audit.snapshot(user),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    return user


@router.post("/users/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(user_id: uuid.UUID, body: PasswordReset, actor: SystemAdmin, db: Db) -> None:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found.")
    if user.is_service:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Service accounts for live sources cannot have a password."
        )
    if problem := password_problem(body.new_password, user.username):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)
    user.password_hash = hash_password(body.new_password)
    user.failed_logins = 0
    user.locked_until = None
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    audit.record(
        db,
        action="user.password_reset",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="user",
        object_id=user.id,
        correlation_id=actor.correlation_id,
    )
    db.commit()


@router.get("/directory", response_model=list[UserDirectoryEntry])
def directory(actor: CurrentActor, db: Db) -> list[User]:
    """Active users, for adding workspace members. Workspace and system admins only."""
    is_ws_admin = db.scalar(
        select(func.count()).where(
            WorkspaceMembership.user_id == actor.id,
            WorkspaceMembership.role == WorkspaceRole.WORKSPACE_ADMIN,
        )
    )
    if not actor.user.is_system_admin and not is_ws_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Workspace administrator role required.")
    return list(
        db.scalars(select(User).where(User.is_active, ~User.is_service).order_by(User.username))
    )
