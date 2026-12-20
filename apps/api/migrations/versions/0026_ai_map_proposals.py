"""AI map proposals (ADR 0034)

Revision ID: 0026_ai_map_proposals
Revises: 0025_device_identifications
Create Date: 2026-12-20 01:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0026_ai_map_proposals"
down_revision: str | None = "0025_device_identifications"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
RUNS = "ai_map_runs"
SUGGESTIONS = "ai_map_suggestions"


def _uuid(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, sa.UUID(), nullable=nullable)


def _created() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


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
        RUNS,
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _uuid("workspace_id"),
        _uuid("map_id", nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("handles", jsonb, nullable=False),
        sa.Column("facts", jsonb, nullable=False),
        sa.Column("chunks", jsonb, nullable=False),
        _uuid("requested_by"),
        _created(),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["map_id"], ["topology_maps.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_map_run_ws", RUNS, ["workspace_id", "created_at"])
    op.create_table(
        SUGGESTIONS,
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        _uuid("workspace_id"),
        _uuid("run_id"),
        _uuid("request_id"),
        sa.Column("kind", sa.String(length=16), nullable=False),
        _uuid("segment_id", nullable=True),
        _uuid("asset_id", nullable=True),
        _uuid("source_asset_id", nullable=True),
        _uuid("target_asset_id", nullable=True),
        sa.Column("member_ids", postgresql.ARRAY(sa.UUID()), server_default="{}", nullable=False),
        sa.Column("payload", jsonb, nullable=False),
        sa.Column("confidence", sa.String(length=16), server_default="", nullable=False),
        sa.Column(
            "fact_ids", postgresql.ARRAY(sa.String(length=8)), server_default="{}", nullable=False
        ),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("problem", sa.Text(), server_default="", nullable=False),
        sa.Column("applied", jsonb, server_default="{}", nullable=False),
        sa.Column("review_note", sa.Text(), server_default="", nullable=False),
        _created(),
        _uuid("reviewed_by", nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('segment', 'asset', 'group', 'relationship')", name="ck_ai_map_kind"
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'accepted', 'rejected', 'discarded', 'superseded')",
            name="ck_ai_map_state",
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["run_id"], [f"{RUNS}.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["request_id"], ["ai_requests.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["segment_id"], ["segments.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_map_suggestion_run", SUGGESTIONS, ["run_id"])
    op.create_index("ix_ai_map_suggestion_ws", SUGGESTIONS, ["workspace_id", "state"])
    # A suggestion's run, request and every record it points at must be in its own workspace.
    op.execute(
        """
        CREATE FUNCTION ai_map_suggestion_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM ai_map_runs WHERE id = NEW.run_id
                           AND workspace_id = NEW.workspace_id)
               OR NOT EXISTS (SELECT 1 FROM ai_requests WHERE id = NEW.request_id
                              AND workspace_id = NEW.workspace_id)
               OR (NEW.segment_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM segments WHERE id = NEW.segment_id
                    AND workspace_id = NEW.workspace_id))
               OR EXISTS (SELECT 1 FROM assets a
                          WHERE a.id IN (NEW.asset_id, NEW.source_asset_id, NEW.target_asset_id)
                             OR a.id = ANY(NEW.member_ids)
                          HAVING bool_or(a.workspace_id <> NEW.workspace_id))
            THEN
                RAISE EXCEPTION 'AI map suggestion must stay in its workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        f"CREATE TRIGGER ai_map_suggestions_same_workspace BEFORE INSERT OR UPDATE ON "
        f"{SUGGESTIONS} FOR EACH ROW EXECUTE FUNCTION ai_map_suggestion_check()"
    )
    op.execute(
        """
        CREATE FUNCTION ai_map_run_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.map_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM topology_maps WHERE id = NEW.map_id
                AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'AI map run must be in its map''s workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        f"CREATE TRIGGER ai_map_runs_same_workspace BEFORE INSERT OR UPDATE ON {RUNS} "
        "FOR EACH ROW EXECUTE FUNCTION ai_map_run_check()"
    )
    _rls(RUNS)
    _rls(SUGGESTIONS)


def downgrade() -> None:
    op.drop_table(SUGGESTIONS)
    op.drop_table(RUNS)
    op.execute("DROP FUNCTION ai_map_suggestion_check()")
    op.execute("DROP FUNCTION ai_map_run_check()")
