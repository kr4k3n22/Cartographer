"""First-run setup, sign-in, sign-out, password change and display preferences."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select

from cartographer.api.deps import SESSION_ABSOLUTE, SESSION_COOKIE, CurrentActor, Db
from cartographer.api.schemas import (
    LoginRequest,
    Me,
    PasswordChange,
    PreferencesUpdate,
    SetupRequest,
    SetupStatus,
    UserOut,
)
from cartographer.core import audit
from cartographer.core.models import SetupToken, User, UserSession
from cartographer.core.passwords import hash_password, password_problem, verify_password
from cartographer.core.settings import get_settings
from cartographer.core.tokens import new_token, token_hash

router = APIRouter(tags=["auth"])

MAX_FAILED_LOGINS = 10
LOCKOUT = timedelta(minutes=15)


def _start_session(db: Db, response: Response, user: User) -> UserSession:
    raw = new_token()
    now = datetime.now(UTC)
    sess = UserSession(
        token_hash=token_hash(raw),
        user_id=user.id,
        csrf_token=new_token(),
        expires_at=now + SESSION_ABSOLUTE,
        last_seen_at=now,
    )
    db.add(sess)
    response.set_cookie(
        SESSION_COOKIE,
        raw,
        max_age=int(SESSION_ABSOLUTE.total_seconds()),
        httponly=True,
        samesite="strict",
        secure=get_settings().cookie_secure,
        path="/",
    )
    return sess


@router.get("/setup/status", response_model=SetupStatus)
def setup_status(db: Db) -> SetupStatus:
    count = db.scalar(select(func.count()).select_from(User)) or 0
    return SetupStatus(setup_required=count == 0)


@router.post("/setup", response_model=Me, status_code=status.HTTP_201_CREATED)
def setup(body: SetupRequest, request: Request, response: Response, db: Db) -> Me:
    """Create the first administrator. Needs the one-time token printed by the migrate job."""
    if db.scalar(select(func.count()).select_from(User)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Setup has already been completed.")
    token = db.get(SetupToken, token_hash(body.token))
    if token is None or token.expires_at <= datetime.now(UTC):
        audit.record(
            db,
            action="setup.failed",
            actor_id=None,
            outcome="failure",
            correlation_id=request.state.correlation_id,
        )
        db.commit()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Setup token is invalid or expired.")
    if problem := password_problem(body.password, body.username):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)
    user = User(
        username=body.username,
        display_name=body.display_name,
        password_hash=hash_password(body.password),
        is_system_admin=True,
    )
    db.add(user)
    db.execute(delete(SetupToken))
    db.flush()
    sess = _start_session(db, response, user)
    audit.record(
        db,
        action="setup.admin_created",
        actor_id=user.id,
        actor_name=user.username,
        object_type="user",
        object_id=user.id,
        new=audit.snapshot(user),
        correlation_id=request.state.correlation_id,
    )
    db.commit()
    return Me(user=UserOut.model_validate(user), csrf_token=sess.csrf_token)


@router.post("/auth/login", response_model=Me)
def login(body: LoginRequest, request: Request, response: Response, db: Db) -> Me:
    user = db.scalar(select(User).where(func.lower(User.username) == body.username.strip().lower()))
    now = datetime.now(UTC)
    failure = HTTPException(status.HTTP_401_UNAUTHORIZED, "Username or password is incorrect.")
    if user is not None and user.locked_until is not None and user.locked_until > now:
        # Still verify, so a locked account takes as long to answer as any other.
        verify_password(user.password_hash, body.password)
        audit.record(
            db,
            action="auth.login_locked",
            actor_id=user.id,
            actor_name=user.username,
            outcome="failure",
            correlation_id=request.state.correlation_id,
        )
        db.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again later.",
        )
    ok = verify_password(user.password_hash if user else None, body.password)
    if user is None or not ok or not user.is_active or user.is_service:
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= MAX_FAILED_LOGINS:
                user.locked_until = now + LOCKOUT
                user.failed_logins = 0
        audit.record(
            db,
            action="auth.login_failed",
            actor_id=user.id if user else None,
            actor_name=body.username[:64],
            outcome="failure",
            correlation_id=request.state.correlation_id,
        )
        db.commit()
        raise failure
    user.failed_logins = 0
    user.locked_until = None
    sess = _start_session(db, response, user)
    audit.record(
        db,
        action="auth.login",
        actor_id=user.id,
        actor_name=user.username,
        correlation_id=request.state.correlation_id,
    )
    db.commit()
    return Me(user=UserOut.model_validate(user), csrf_token=sess.csrf_token)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(actor: CurrentActor, response: Response, db: Db) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == actor.session.token_hash))
    audit.record(
        db,
        action="auth.logout",
        actor_id=actor.id,
        actor_name=actor.name,
        correlation_id=actor.correlation_id,
    )
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")


@router.get("/auth/me", response_model=Me)
def me(actor: CurrentActor) -> Me:
    return Me(user=UserOut.model_validate(actor.user), csrf_token=actor.session.csrf_token)


@router.put("/auth/me/preferences", response_model=UserOut)
def set_preferences(body: PreferencesUpdate, actor: CurrentActor, db: Db) -> UserOut:
    """Save display preferences on the account, so they follow the user between browsers.

    Only the time zone the web UI shows times in, for now. Data stays in UTC."""
    user = db.get(User, actor.id)
    assert user is not None
    if user.time_zone != body.time_zone:
        prior = {"time_zone": user.time_zone}
        user.time_zone = body.time_zone
        audit.record(
            db,
            action="user.preferences_changed",
            actor_id=actor.id,
            actor_name=actor.name,
            object_type="user",
            object_id=user.id,
            prior=prior,
            new={"time_zone": user.time_zone},
            correlation_id=actor.correlation_id,
        )
        db.commit()
    return UserOut.model_validate(user)


@router.post("/auth/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChange, actor: CurrentActor, db: Db) -> None:
    user = db.get(User, actor.id)
    assert user is not None
    if not verify_password(user.password_hash, body.current_password):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Current password is incorrect.")
    if problem := password_problem(body.new_password, user.username):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)
    user.password_hash = hash_password(body.new_password)
    # Sign out every other session for this user.
    db.execute(
        delete(UserSession).where(
            UserSession.user_id == user.id, UserSession.token_hash != actor.session.token_hash
        )
    )
    audit.record(
        db,
        action="user.password_changed",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="user",
        object_id=user.id,
        correlation_id=actor.correlation_id,
    )
    db.commit()
