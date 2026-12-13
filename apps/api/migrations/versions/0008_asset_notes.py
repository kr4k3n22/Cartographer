"""analyst notes on assets

Revision ID: 0008_asset_notes
Revises: 0007_live_ingest
Create Date: 2026-12-13 02:20:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_asset_notes"
down_revision: str | None = "0007_live_ingest"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("asset_notes", "asset_note_revisions")


def upgrade() -> None:
    op.create_table(
        "asset_notes",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("pinned", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint("length(body) BETWEEN 1 AND 20000", name="ck_note_body"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_note_asset", "asset_notes", ["asset_id", "created_at"])
    op.create_table(
        "asset_note_revisions",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("note_id", sa.UUID(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("written_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("written_by", sa.UUID(), nullable=False),
        sa.Column(
            "replaced_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("replaced_by", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["note_id"], ["asset_notes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["replaced_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["written_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("note_id", "version", name="uq_note_revision"),
    )

    # A note and its asset, and a revision and its note, must share a workspace. Runs with the
    # caller's row-level security, so a row the caller cannot see counts as missing.
    op.execute(
        """
        CREATE FUNCTION asset_note_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = 'asset_notes' THEN
                IF NOT EXISTS (SELECT 1 FROM assets WHERE id = NEW.asset_id
                               AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'note and asset must be in the same workspace'
                        USING ERRCODE = 'check_violation';
                END IF;
            ELSIF NOT EXISTS (SELECT 1 FROM asset_notes WHERE id = NEW.note_id
                              AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'revision and note must be in the same workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    for table in TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_same_workspace BEFORE INSERT OR UPDATE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION asset_note_check()"
        )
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
    # Earlier text is history: the application adds revisions but never changes them.
    op.execute(f"REVOKE UPDATE ON asset_note_revisions FROM {APP_ROLE}")


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_same_workspace ON {table}")
    op.execute("DROP FUNCTION IF EXISTS asset_note_check()")
    op.drop_table("asset_note_revisions")
    op.drop_index("ix_note_asset", table_name="asset_notes")
    op.drop_table("asset_notes")
