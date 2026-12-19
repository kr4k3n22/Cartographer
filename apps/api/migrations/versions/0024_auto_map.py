"""automatic map building after imports (ADR 0032)

Revision ID: 0024_auto_map
Revises: 0023_folder_sources
Create Date: 2026-12-19 23:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0024_auto_map"
down_revision: str | None = "0023_folder_sources"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # On by default: each finished import adds what it found to the workspace's built map.
    op.add_column(
        "workspaces",
        sa.Column("auto_map", sa.Boolean(), server_default=sa.text("true"), nullable=False),
    )
    # The map that automatic building adds to. The oldest such map in a workspace is used.
    op.add_column(
        "topology_maps",
        sa.Column("auto_built", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("topology_maps", "auto_built")
    op.drop_column("workspaces", "auto_map")
