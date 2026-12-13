"""baseline engine

Revision ID: 0009_baselines
Revises: 0008_asset_notes
Create Date: 2026-12-13 02:18:18.727307
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_baselines"
down_revision: str | None = "0008_asset_notes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("baselines", "baseline_entries", "baseline_suppressions")


def upgrade() -> None:
    op.create_table(
        "baseline_suppressions",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("facet", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=300), server_default="", nullable=False),
        sa.Column("value", sa.String(length=500), server_default="", nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(reason) > 0", name="ck_suppression_reason"),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_suppression_ws", "baseline_suppressions", ["workspace_id", "facet"], unique=False
    )
    op.create_table(
        "baselines",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("train_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("train_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            sa.Enum("queued", "running", "ready", "failed", name="baseline_status"),
            server_default="queued",
            nullable=False,
        ),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "stats", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("train_start < train_end", name="ck_baseline_window"),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_baseline_ws", "baselines", ["workspace_id", "created_at"], unique=False)
    op.create_table(
        "baseline_entries",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("baseline_id", sa.UUID(), nullable=False),
        sa.Column("facet", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=300), nullable=False),
        sa.Column("value", sa.String(length=500), nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["baseline_id"], ["baselines.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("baseline_id", "facet", "subject", "value", name="uq_baseline_entry"),
    )
    op.create_index(
        "ix_baseline_entry_subject", "baseline_entries", ["baseline_id", "subject", "facet"]
    )
    # A baseline's entries belong to its workspace.
    op.execute(
        """
        CREATE FUNCTION baseline_entry_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM baselines WHERE id = NEW.baseline_id
                           AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'baseline entry must be in its baseline''s workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER baseline_entries_same_workspace BEFORE INSERT OR UPDATE ON "
        "baseline_entries FOR EACH ROW EXECUTE FUNCTION baseline_entry_check()"
    )
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {APP_ROLE}")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY {table}_member_access ON {table}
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
    op.execute(f"GRANT USAGE ON SEQUENCE baseline_entries_id_seq TO {APP_ROLE}")
    # Entries are written once when a baseline is computed and never edited.
    op.execute(f"REVOKE UPDATE ON baseline_entries FROM {APP_ROLE}")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS baseline_entries_same_workspace ON baseline_entries")
    op.execute("DROP FUNCTION IF EXISTS baseline_entry_check()")
    op.drop_index("ix_baseline_entry_subject", table_name="baseline_entries")
    op.drop_table("baseline_entries")
    op.drop_index("ix_baseline_ws", table_name="baselines")
    op.drop_table("baselines")
    op.drop_index("ix_suppression_ws", table_name="baseline_suppressions")
    op.drop_table("baseline_suppressions")
    op.execute("DROP TYPE IF EXISTS baseline_status")
