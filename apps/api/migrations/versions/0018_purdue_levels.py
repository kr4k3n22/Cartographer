"""Purdue model level on segments, for the OT map view.

Revision ID: 0018_purdue_levels
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018_purdue_levels"
down_revision: str | None = "0017_findings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("segments", sa.Column("purdue_level", sa.String(4), nullable=True))
    op.create_check_constraint(
        "ck_segments_purdue",
        "segments",
        "purdue_level IS NULL OR purdue_level IN ('0', '1', '2', '3', '3.5', '4', '5')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_segments_purdue", "segments", type_="check")
    op.drop_column("segments", "purdue_level")
