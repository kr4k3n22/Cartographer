"""Alembic environment. The database URL comes from CARTOGRAPHER_DATABASE_URL."""

from alembic import context

from cartographer.core.db import get_owner_engine as get_engine
from cartographer.core.models import Base

target_metadata = Base.metadata


def run_migrations_online() -> None:
    with get_engine().connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline SQL generation is not supported; run against a database.")
run_migrations_online()
