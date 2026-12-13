"""Database engines and sessions.

The API and worker connect with the configured credentials and immediately switch to the
unprivileged `cartographer_app` role, which is subject to row-level security. Each transaction
then records the acting user in `cartographer.user_id`, and the RLS policies only return rows from
workspaces that user belongs to. Migrations and the bootstrap CLI use the owner connection.
"""

import uuid
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from cartographer.core.settings import get_settings

APP_ROLE = "cartographer_app"


def _url() -> str:
    return str(get_settings().database_url).replace("postgresql://", "postgresql+psycopg://", 1)


def _connect_args() -> dict[str, Any]:
    return {"connect_timeout": max(1, int(get_settings().dependency_timeout))}


@lru_cache
def get_owner_engine() -> Engine:
    return create_engine(_url(), pool_pre_ping=True, connect_args=_connect_args())


@lru_cache
def get_engine() -> Engine:
    engine = create_engine(_url(), pool_pre_ping=True, connect_args=_connect_args())

    @event.listens_for(engine, "connect")
    def _drop_privileges(dbapi_conn: Any, _record: Any) -> None:
        with dbapi_conn.cursor() as cur:
            cur.execute(f"SET ROLE {APP_ROLE}")
        dbapi_conn.commit()

    return engine


@lru_cache
def _session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


@event.listens_for(Session, "after_begin")
def _set_actor(session: Session, _transaction: Any, connection: Any) -> None:
    user_id = session.info.get("user_id")
    connection.execute(
        text("SELECT set_config('cartographer.user_id', :uid, true)"),
        {"uid": str(user_id) if user_id else ""},
    )


def new_session(user_id: uuid.UUID | None = None) -> Session:
    session = _session_factory()()
    if user_id is not None:
        session.info["user_id"] = user_id
    return session


def get_session() -> Iterator[Session]:
    with new_session() as session:
        yield session


def check_database() -> None:
    """Raise if the database cannot answer a trivial query."""
    with get_owner_engine().connect() as conn:
        conn.execute(text("SELECT 1"))
