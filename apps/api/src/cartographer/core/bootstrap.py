"""First-run setup: issue a one-time token that authorizes creating the first administrator."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from cartographer.core.models import SetupToken, User
from cartographer.core.tokens import new_token, token_hash

SETUP_TOKEN_LIFETIME = timedelta(hours=24)


def issue_setup_token(session: Session) -> str | None:
    """Return a fresh token if no users exist yet; otherwise None. Old tokens are discarded."""
    if session.scalar(select(func.count()).select_from(User)):
        session.execute(delete(SetupToken))
        return None
    session.execute(delete(SetupToken))
    token = new_token()
    session.add(
        SetupToken(
            token_hash=token_hash(token), expires_at=datetime.now(UTC) + SETUP_TOKEN_LIFETIME
        )
    )
    return token
