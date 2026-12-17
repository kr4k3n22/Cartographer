"""reports composed by analysts

Revision ID: 0022_reports
Revises: 0021_identity
Create Date: 2026-12-17 05:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0022_reports"
down_revision: str | None = "0021_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"


def upgrade() -> None:
    op.create_table(
        "reports",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("template", sa.String(16), nullable=False),
        sa.Column("summary", sa.Text(), server_default="", nullable=False),
        sa.Column("recommendations", sa.Text(), server_default="", nullable=False),
        sa.Column("finding_ids", postgresql.ARRAY(sa.UUID()), server_default="{}", nullable=False),
        sa.Column(
            "map_id",
            sa.UUID(),
            sa.ForeignKey("topology_maps.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("days", sa.Integer(), server_default=sa.text("30"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint("template IN ('executive', 'technical')", name="ck_report_template"),
        sa.CheckConstraint("days BETWEEN 1 AND 92", name="ck_report_days"),
    )
    op.create_index("ix_report_ws", "reports", ["workspace_id", "created_at"])
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON reports TO {APP_ROLE}")
    op.execute("ALTER TABLE reports ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE reports FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY reports_member_access ON reports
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
    op.execute("DROP POLICY IF EXISTS reports_member_access ON reports")
    op.drop_table("reports")
