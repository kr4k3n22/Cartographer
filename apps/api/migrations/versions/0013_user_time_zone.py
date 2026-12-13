"""time zone preference on user accounts

Revision ID: 0013_user_time_zone
Revises: 0012_hunts
Create Date: 2026-12-13 04:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0013_user_time_zone"
down_revision: str | None = "0012_hunts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Empty means "use the browser's zone". Times are still stored in UTC everywhere; this only
    # says how the web UI shows them to this user.
    op.add_column(
        "users",
        sa.Column("time_zone", sa.String(length=64), server_default="", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("users", "time_zone")
