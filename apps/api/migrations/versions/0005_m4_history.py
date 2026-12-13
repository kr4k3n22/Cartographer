"""m4 historical imports

Revision ID: 0005_m4_history
Revises: 0004_m3_packets
Create Date: 2026-12-13 00:56:28.329365
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_m4_history"
down_revision: str | None = "0004_m3_packets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE evidence_format ADD VALUE IF NOT EXISTS 'zeek_log'")
        op.execute("ALTER TYPE evidence_format ADD VALUE IF NOT EXISTS 'flow_csv'")
    op.create_table(
        "import_profiles",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("mapping", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "name", name="uq_import_profile_name"),
    )
    op.add_column(
        "conversations",
        sa.Column("record_count", sa.BigInteger(), server_default="1", nullable=False),
    )
    op.add_column("conversations", sa.Column("last_ts", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint("ck_conv_record_count", "conversations", "record_count >= 1")
    op.add_column("evidence_items", sa.Column("derived_from_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_evidence_derived_from",
        "evidence_items",
        "evidence_items",
        ["derived_from_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_check_constraint(
        "ck_evidence_not_own_parent", "evidence_items", "derived_from_id <> id"
    )
    op.add_column(
        "import_jobs",
        sa.Column(
            "options", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
    )

    # A parent must be evidence in the same workspace. Runs with the caller's row-level
    # security, so evidence in a workspace the caller cannot see is treated as missing.
    op.execute(
        """
        CREATE FUNCTION evidence_lineage_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.derived_from_id IS NOT NULL THEN
                IF NOT EXISTS (
                    SELECT 1 FROM evidence_items p
                    WHERE p.id = NEW.derived_from_id AND p.workspace_id = NEW.workspace_id
                ) THEN
                    RAISE EXCEPTION 'derived_from_id must be evidence in the same workspace'
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER evidence_items_lineage BEFORE INSERT OR UPDATE OF derived_from_id "
        "ON evidence_items FOR EACH ROW EXECUTE FUNCTION evidence_lineage_check()"
    )

    table = "import_profiles"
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


def downgrade() -> None:
    # The new evidence_format values stay: Postgres cannot drop enum values.
    op.execute("DROP POLICY IF EXISTS import_profiles_member_access ON import_profiles")
    op.execute("DROP TRIGGER IF EXISTS evidence_items_lineage ON evidence_items")
    op.execute("DROP FUNCTION IF EXISTS evidence_lineage_check()")
    op.drop_column("import_jobs", "options")
    op.drop_constraint("ck_evidence_not_own_parent", "evidence_items", type_="check")
    op.drop_constraint("fk_evidence_derived_from", "evidence_items", type_="foreignkey")
    op.drop_column("evidence_items", "derived_from_id")
    op.drop_constraint("ck_conv_record_count", "conversations", type_="check")
    op.drop_column("conversations", "last_ts")
    op.drop_column("conversations", "record_count")
    op.drop_table("import_profiles")
