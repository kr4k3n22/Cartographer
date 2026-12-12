"""Baseline: enable extensions the data model will rely on.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-12
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0001_baseline"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # gen_random_uuid() is built in from PostgreSQL 13; pgcrypto stays out until needed.
    op.execute("CREATE EXTENSION IF NOT EXISTS btree_gist")  # time-range exclusion constraints


def downgrade() -> None:
    op.execute("DROP EXTENSION IF EXISTS btree_gist")
