"""m4 entity resolution

Revision ID: 0006_m4_resolution
Revises: 0005_m4_history
Create Date: 2026-12-13 03:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_m4_resolution"
down_revision: str | None = "0005_m4_history"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("resolution_actions", "resolution_decisions")


def upgrade() -> None:
    kind = postgresql.ENUM("merge", "split", name="resolution_kind", create_type=False)
    kind.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "resolution_actions",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("kind", kind, nullable=False),
        sa.Column("source_asset_id", sa.UUID(), nullable=False),
        sa.Column("target_asset_id", sa.UUID(), nullable=False),
        sa.Column("source_name", sa.String(length=300), nullable=False),
        sa.Column("target_name", sa.String(length=300), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("undone_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("undone_by", sa.UUID(), nullable=True),
        sa.CheckConstraint("source_asset_id <> target_asset_id", name="ck_resolution_distinct"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["undone_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_resolution_ws_time", "resolution_actions", ["workspace_id", "created_at"])
    op.create_index("ix_resolution_source", "resolution_actions", ["source_asset_id"])
    op.create_index("ix_resolution_target", "resolution_actions", ["target_asset_id"])
    op.create_table(
        "resolution_decisions",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("asset_a_id", sa.UUID(), nullable=False),
        sa.Column("asset_b_id", sa.UUID(), nullable=False),
        sa.Column("reason", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.CheckConstraint("asset_a_id < asset_b_id", name="ck_decision_order"),
        sa.ForeignKeyConstraint(["asset_a_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_b_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("asset_a_id", "asset_b_id", name="uq_decision_pair"),
    )
    op.create_index("ix_decision_b", "resolution_decisions", ["asset_b_id"])

    # Both assets of a decision must be in the decision's workspace. Runs with the caller's
    # row-level security, so an asset the caller cannot see counts as missing.
    op.execute(
        """
        CREATE FUNCTION resolution_decision_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (SELECT count(*) FROM assets WHERE workspace_id = NEW.workspace_id
                AND id IN (NEW.asset_a_id, NEW.asset_b_id)) <> 2 THEN
                RAISE EXCEPTION 'decision assets must be in the same workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER resolution_decisions_same_workspace BEFORE INSERT OR UPDATE "
        "ON resolution_decisions FOR EACH ROW EXECUTE FUNCTION resolution_decision_check()"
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
    # Merge history is kept; the application only ever marks an action undone.
    op.execute(f"REVOKE DELETE ON resolution_actions FROM {APP_ROLE}")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS resolution_decisions_same_workspace ON resolution_decisions")
    op.execute("DROP FUNCTION IF EXISTS resolution_decision_check()")
    op.drop_index("ix_decision_b", table_name="resolution_decisions")
    op.drop_table("resolution_decisions")
    op.drop_index("ix_resolution_target", table_name="resolution_actions")
    op.drop_index("ix_resolution_source", table_name="resolution_actions")
    op.drop_index("ix_resolution_ws_time", table_name="resolution_actions")
    op.drop_table("resolution_actions")
    op.execute("DROP TYPE IF EXISTS resolution_kind")
