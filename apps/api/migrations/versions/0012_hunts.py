"""hunt notebooks

Revision ID: 0012_hunts
Revises: 0011_role_assessments
Create Date: 2026-12-13 04:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012_hunts"
down_revision: str | None = "0011_role_assessments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("hunts", "hunt_entries")


def upgrade() -> None:
    op.create_table(
        "hunts",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("hypothesis", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "techniques",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("status", sa.String(16), server_default="open", nullable=False),
        sa.Column("outcome", sa.String(32), nullable=True),
        sa.Column("conclusion", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.Column("concluded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("concluded_by", sa.UUID(), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.CheckConstraint("length(title) BETWEEN 1 AND 200", name="ck_hunt_title"),
        sa.CheckConstraint("length(hypothesis) <= 5000", name="ck_hunt_hypothesis"),
        sa.CheckConstraint("length(conclusion) <= 5000", name="ck_hunt_conclusion"),
        sa.CheckConstraint("status IN ('open', 'concluded')", name="ck_hunt_status"),
        sa.CheckConstraint(
            "(status = 'open' AND outcome IS NULL) OR "
            "(status = 'concluded' AND outcome IN ('nothing_found', 'explained', 'escalated'))",
            name="ck_hunt_outcome",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["concluded_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_hunt_ws", "hunts", ["workspace_id", "status", "created_at"])
    op.create_table(
        "hunt_entries",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("hunt_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("body", sa.Text(), server_default="", nullable=False),
        sa.Column("view", sa.String(16), nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "snapshot", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column(
            "evidence_ids",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("retracted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retracted_by", sa.UUID(), nullable=True),
        sa.Column("retract_reason", sa.Text(), server_default="", nullable=False),
        sa.CheckConstraint("kind IN ('note', 'view')", name="ck_hunt_entry_kind"),
        sa.CheckConstraint("length(body) <= 20000", name="ck_hunt_entry_body"),
        sa.CheckConstraint(
            "(kind = 'note' AND length(body) >= 1 AND view IS NULL) OR "
            "(kind = 'view' AND view IN ('admin', 'edge', 'rare', 'periodic', 'coverage') "
            "AND window_start < window_end)",
            name="ck_hunt_entry_shape",
        ),
        sa.ForeignKeyConstraint(["hunt_id"], ["hunts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["retracted_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_hunt_entry_hunt", "hunt_entries", ["hunt_id", "created_at"])

    # An entry and its hunt must share a workspace; an entry's content never changes once
    # written (only retraction fields may be set). Runs with the caller's row-level security.
    op.execute(
        """
        CREATE FUNCTION hunt_entry_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM hunts WHERE id = NEW.hunt_id
                           AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'entry and hunt must be in the same workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF TG_OP = 'UPDATE' AND (
                NEW.hunt_id <> OLD.hunt_id OR NEW.workspace_id <> OLD.workspace_id
                OR NEW.kind <> OLD.kind OR NEW.body <> OLD.body
                OR NEW.view IS DISTINCT FROM OLD.view
                OR NEW.window_start IS DISTINCT FROM OLD.window_start
                OR NEW.window_end IS DISTINCT FROM OLD.window_end
                OR NEW.snapshot <> OLD.snapshot OR NEW.evidence_ids <> OLD.evidence_ids
                OR NEW.created_at <> OLD.created_at OR NEW.created_by <> OLD.created_by
                OR OLD.retracted_at IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'hunt entries are append-only; only an unretracted entry can be retracted'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER hunt_entries_check BEFORE INSERT OR UPDATE ON hunt_entries "
        "FOR EACH ROW EXECUTE FUNCTION hunt_entry_check()"
    )
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON {table} TO {APP_ROLE}")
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
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS hunt_entries_check ON hunt_entries")
    op.execute("DROP FUNCTION IF EXISTS hunt_entry_check()")
    op.drop_index("ix_hunt_entry_hunt", table_name="hunt_entries")
    op.drop_table("hunt_entries")
    op.drop_index("ix_hunt_ws", table_name="hunts")
    op.drop_table("hunts")
