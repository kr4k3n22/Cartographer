"""Alembic environment. The database URL comes from CARTOGRAPH_DATABASE_URL."""

from alembic import context

from cartograph.core.db import get_engine

target_metadata = None  # Models arrive in M1.


def run_migrations_online() -> None:
    with get_engine().connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline SQL generation is not supported; run against a database.")
run_migrations_online()
