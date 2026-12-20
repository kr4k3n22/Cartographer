"""Lateral movement paths from a blast radius, with review (ADR 0035)

Revision ID: 0027_blast_assessments
Revises: 0027_ai_context_window
Create Date: 2026-12-20 05:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027_blast_assessments"
down_revision: str | None = "0027_ai_context_window"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
ASSESSMENTS = "blast_assessments"
REVIEWS = "blast_path_reviews"


def _uuid(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, sa.UUID(), nullable=nullable)


def _rls(table: str) -> None:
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


def upgrade() -> None:
    jsonb = postgresql.JSONB(astext_type=sa.Text())
    op.create_table(
        ASSESSMENTS,
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _uuid("workspace_id"),
        sa.Column("seeds", postgresql.ARRAY(sa.UUID()), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("days", sa.Integer(), nullable=False),
        sa.Column("kinds", postgresql.ARRAY(sa.String(length=16)), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("assets", jsonb, nullable=False),
        sa.Column("paths", jsonb, nullable=False),
        sa.Column("notes", jsonb, server_default="[]", nullable=False),
        sa.Column("facts", jsonb, server_default="[]", nullable=False),
        _uuid("request_id", nullable=True),
        sa.Column("ai_result", jsonb, server_default="{}", nullable=False),
        _uuid("created_by"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("depth BETWEEN 1 AND 3", name="ck_blast_assessment_depth"),
        sa.CheckConstraint("days BETWEEN 1 AND 92", name="ck_blast_assessment_days"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["request_id"], ["ai_requests.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_blast_assessment_ws", ASSESSMENTS, ["workspace_id", "created_at"])
    op.create_table(
        REVIEWS,
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _uuid("workspace_id"),
        _uuid("assessment_id"),
        sa.Column("path_key", sa.String(length=8), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        _uuid("adversary_path_id", nullable=True),
        sa.Column("note", sa.Text(), server_default="", nullable=False),
        _uuid("reviewed_by"),
        sa.Column(
            "reviewed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("state IN ('accepted', 'rejected')", name="ck_blast_review_state"),
        sa.CheckConstraint("length(note) <= 2000", name="ck_blast_review_note"),
        sa.UniqueConstraint("assessment_id", "path_key", name="uq_blast_review_path"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["assessment_id"], [f"{ASSESSMENTS}.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["adversary_path_id"], ["adversary_paths.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_blast_review_ws", REVIEWS, ["workspace_id"])
    # The AI request, the assessment and the saved adversary path must be in the row's workspace.
    op.execute(
        """
        CREATE FUNCTION blast_assessment_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.request_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM ai_requests WHERE id = NEW.request_id
                AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'Blast assessment must stay in its workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        f"CREATE TRIGGER blast_assessments_same_workspace BEFORE INSERT OR UPDATE ON "
        f"{ASSESSMENTS} FOR EACH ROW EXECUTE FUNCTION blast_assessment_check()"
    )
    op.execute(
        """
        CREATE FUNCTION blast_review_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM blast_assessments WHERE id = NEW.assessment_id
                           AND workspace_id = NEW.workspace_id)
               OR (NEW.adversary_path_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM adversary_paths WHERE id = NEW.adversary_path_id
                    AND workspace_id = NEW.workspace_id)) THEN
                RAISE EXCEPTION 'Blast path review must stay in its workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        f"CREATE TRIGGER blast_path_reviews_same_workspace BEFORE INSERT OR UPDATE ON {REVIEWS} "
        "FOR EACH ROW EXECUTE FUNCTION blast_review_check()"
    )
    _rls(ASSESSMENTS)
    _rls(REVIEWS)


def downgrade() -> None:
    op.drop_table(REVIEWS)
    op.drop_table(ASSESSMENTS)
    op.execute("DROP FUNCTION blast_review_check()")
    op.execute("DROP FUNCTION blast_assessment_check()")
