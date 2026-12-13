"""AI gateway: provider settings, workspace opt-in, AI call log

Revision ID: 0015_ai
Revises: 0014_discovery
Create Date: 2026-12-13 08:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015_ai"
down_revision: str | None = "0014_discovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"


def upgrade() -> None:
    op.add_column(
        "workspaces",
        sa.Column("ai_enabled", sa.Boolean(), server_default="false", nullable=False),
    )
    op.create_table(
        "ai_settings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("base_url", sa.String(length=500), server_default="", nullable=False),
        sa.Column("model", sa.String(length=200), server_default="", nullable=False),
        sa.Column("location", sa.String(length=8), server_default="local", nullable=False),
        sa.Column("remote_acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("remote_acknowledged_by", sa.UUID(), nullable=True),
        sa.Column("max_output_tokens", sa.Integer(), server_default=sa.text("700"), nullable=False),
        sa.Column("temperature", sa.Float(), server_default=sa.text("0.2"), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.CheckConstraint("id = 1", name="ck_ai_settings_single"),
        sa.CheckConstraint("location IN ('local', 'remote')", name="ck_ai_settings_location"),
        sa.ForeignKeyConstraint(["remote_acknowledged_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "ai_requests",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("feature", sa.String(length=32), nullable=False),
        sa.Column("subject_type", sa.String(length=32), nullable=False),
        sa.Column("subject_id", sa.UUID(), nullable=False),
        sa.Column("requested_by", sa.UUID(), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("base_url", sa.String(length=500), nullable=False),
        sa.Column("model", sa.String(length=200), nullable=False),
        sa.Column("location", sa.String(length=8), nullable=False),
        sa.Column("system_prompt", sa.Text(), nullable=False),
        sa.Column("input_text", sa.Text(), nullable=False),
        sa.Column("input_sha256", sa.String(length=64), nullable=False),
        sa.Column("output_text", sa.Text(), server_default="", nullable=False),
        sa.Column("response_model", sa.String(length=200), server_default="", nullable=False),
        sa.Column("finish_reason", sa.String(length=32), server_default="", nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=True),
        sa.Column("completion_tokens", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed')", name="ck_ai_request_status"
        ),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_request_ws", "ai_requests", ["workspace_id", "requested_at"])
    op.create_index("ix_ai_request_subject", "ai_requests", ["workspace_id", "subject_id"])
    # The settings row holds no secret and no workspace data; any session may read it, and the
    # API only lets system administrators change it.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON ai_settings TO {APP_ROLE}")
    # The call log is never deleted by the application (no DELETE grant); it goes only when its
    # workspace is deleted.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON ai_requests TO {APP_ROLE}")
    op.execute("ALTER TABLE ai_requests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_requests FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY ai_requests_member_access ON ai_requests
        USING (workspace_id IN (
            SELECT m.workspace_id FROM workspace_memberships m
            WHERE m.user_id = NULLIF(current_setting('cartographer.user_id', true), '')::uuid
        ))
        WITH CHECK (workspace_id IN (
            SELECT m.workspace_id FROM workspace_memberships m
            WHERE m.user_id = NULLIF(current_setting('cartographer.user_id', true), '')::uuid
        ))
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS ai_requests_member_access ON ai_requests")
    op.drop_index("ix_ai_request_subject", table_name="ai_requests")
    op.drop_index("ix_ai_request_ws", table_name="ai_requests")
    op.drop_table("ai_requests")
    op.drop_table("ai_settings")
    op.drop_column("workspaces", "ai_enabled")
