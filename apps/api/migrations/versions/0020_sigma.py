"""sigma rules written by analysts

Revision ID: 0020_sigma
Revises: 0019_attack
Create Date: 2026-12-17 01:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020_sigma"
down_revision: str | None = "0019_attack"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"


def upgrade() -> None:
    # Suppressions name a rule in their facet; a Sigma rule's id is "sigma:<uuid>".
    op.alter_column("baseline_suppressions", "facet", type_=sa.String(64))
    op.create_table(
        "sigma_rules",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("rule_uid", sa.String(64), server_default="", nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("author", sa.String(300), server_default="", nullable=False),
        sa.Column("sigma_status", sa.String(32), server_default="", nullable=False),
        sa.Column("sigma_level", sa.String(16), nullable=False),
        sa.Column("level", sa.String(8), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column(
            "techniques", postgresql.ARRAY(sa.String(16)), server_default="{}", nullable=False
        ),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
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
        sa.CheckConstraint("level IN ('low', 'medium', 'high')", name="ck_sigma_level"),
        sa.UniqueConstraint("workspace_id", "sha256", name="uq_sigma_source"),
    )
    op.create_index("ix_sigma_ws", "sigma_rules", ["workspace_id", "enabled"])
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON sigma_rules TO {APP_ROLE}")
    op.execute("ALTER TABLE sigma_rules ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE sigma_rules FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY sigma_rules_member_access ON sigma_rules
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
    op.execute("DROP POLICY IF EXISTS sigma_rules_member_access ON sigma_rules")
    op.drop_table("sigma_rules")
    op.execute("DELETE FROM baseline_suppressions WHERE length(facet) > 32")
    op.alter_column("baseline_suppressions", "facet", type_=sa.String(32))
