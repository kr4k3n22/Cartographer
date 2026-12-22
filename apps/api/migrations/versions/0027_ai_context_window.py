"""AI provider context window and structured-output switch (ADR 0035).

Map proposals size their parts and answers from the model's context window, and send a JSON
schema only when the provider takes one.

Revision ID: 0027_ai_context_window
Revises: 0030_following_baselines
Create Date: 2026-12-20 06:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027_ai_context_window"
down_revision: str | None = "0030_following_baselines"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "ai_settings",
        sa.Column("context_window", sa.Integer(), server_default=sa.text("16384"), nullable=False),
    )
    op.add_column(
        "ai_settings",
        sa.Column(
            "structured_output", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
    )
    op.create_check_constraint(
        "ck_ai_settings_context_window", "ai_settings", "context_window BETWEEN 8192 AND 1048576"
    )


def downgrade() -> None:
    op.drop_constraint("ck_ai_settings_context_window", "ai_settings")
    op.drop_column("ai_settings", "structured_output")
    op.drop_column("ai_settings", "context_window")
