"""Request dependencies: database session, authenticated actor, workspace authorization."""

import hmac
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Path, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.core.db import new_session
from cartographer.core.models import (
    User,
    UserSession,
    Workspace,
    WorkspaceMembership,
    WorkspaceRole,
)
from cartographer.core.permissions import Permission, allows
from cartographer.core.tokens import token_hash

SESSION_COOKIE = "cartographer_session"
CSRF_COOKIE = "cartographer_csrf"
CSRF_HEADER = "x-csrf-token"
SESSION_IDLE = timedelta(hours=8)
SESSION_ABSOLUTE = timedelta(days=7)
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_db() -> Iterator[Session]:
    session = new_session()
    try:
        yield session
    finally:
        session.close()


Db = Annotated[Session, Depends(get_db)]


@dataclass(frozen=True)
class Actor:
    user: User
    session: UserSession
    correlation_id: str

    @property
    def id(self) -> uuid.UUID:
        return self.user.id

    @property
    def name(self) -> str:
        return self.user.username


def _unauthenticated() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not signed in.")


def current_actor(request: Request, db: Db) -> Actor:
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw:
        raise _unauthenticated()
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == token_hash(raw))
    ).first()
    now = datetime.now(UTC)
    if row is None:
        raise _unauthenticated()
    sess, user = row
    if not user.is_active or sess.expires_at <= now or sess.last_seen_at + SESSION_IDLE <= now:
        db.delete(sess)
        db.commit()
        raise _unauthenticated()
    if request.method in UNSAFE_METHODS:
        supplied = request.headers.get(CSRF_HEADER, "")
        if not hmac.compare_digest(supplied, sess.csrf_token):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token.")
    sess.last_seen_at = now
    db.commit()
    # Every later transaction in this request runs with row-level security for this user.
    db.info["user_id"] = user.id
    return Actor(user=user, session=sess, correlation_id=request.state.correlation_id)


CurrentActor = Annotated[Actor, Depends(current_actor)]


def require_system_admin(actor: CurrentActor) -> Actor:
    if not actor.user.is_system_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "System administrator role required.")
    return actor


SystemAdmin = Annotated[Actor, Depends(require_system_admin)]


@dataclass(frozen=True)
class WorkspaceAccess:
    actor: Actor
    workspace: Workspace
    role: WorkspaceRole

    @property
    def id(self) -> uuid.UUID:
        return self.workspace.id


def workspace_access(permission: Permission) -> Callable[..., WorkspaceAccess]:
    def dependency(
        actor: CurrentActor, db: Db, workspace_id: Annotated[uuid.UUID, Path()]
    ) -> WorkspaceAccess:
        row = db.execute(
            select(Workspace, WorkspaceMembership.role)
            .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
            .where(Workspace.id == workspace_id, WorkspaceMembership.user_id == actor.id)
        ).first()
        if row is None:
            # Same answer whether the workspace is missing or the user is not a member.
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found.")
        workspace, role = row
        if not allows(role, permission):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, f"Your role ({role.value}) does not allow this."
            )
        return WorkspaceAccess(actor=actor, workspace=workspace, role=role)

    return dependency


CanRead = Annotated[WorkspaceAccess, Depends(workspace_access(Permission.READ))]
CanEdit = Annotated[WorkspaceAccess, Depends(workspace_access(Permission.EDIT))]
CanManage = Annotated[WorkspaceAccess, Depends(workspace_access(Permission.MANAGE))]


def check_version(current: int, supplied: int) -> None:
    """Optimistic concurrency: reject an edit made against an older version."""
    if current != supplied:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This record was changed by someone else (version {current}, you sent {supplied}). "
            "Reload and apply your change again.",
        )
