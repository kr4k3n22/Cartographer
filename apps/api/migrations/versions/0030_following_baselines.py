"""Baselines that keep learning from new imports (ADR 0038)

Revision ID: 0030_following_baselines
Revises: 0026_ai_map_proposals (re-chain onto the newest migration on main when merging)
Create Date: 2026-12-20 04:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0030_following_baselines"
down_revision: str | None = "0026_ai_map_proposals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
UPDATES = "baseline_updates"


def upgrade() -> None:
    op.add_column(
        "baselines",
        sa.Column("follows_new_data", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.create_table(
        UPDATES,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("baseline_id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("initial", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("added", sa.Integer(), server_default="0", nullable=False),
        sa.Column("changed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("removed", sa.Integer(), server_default="0", nullable=False),
        sa.Column("unpaired", sa.Integer(), server_default="0", nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["baseline_id"], ["baselines.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["job_id"], ["import_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("baseline_id", "job_id", name="uq_baseline_update_job"),
    )
    op.create_index("ix_baseline_update_ws", UPDATES, ["workspace_id", "baseline_id", "created_at"])
    # Reading one import's records into a baseline filters by job.
    op.create_index("ix_conv_job", "conversations", ["job_id"])
    op.create_index("ix_pev_job", "protocol_events", ["job_id"])
    op.create_index("ix_endpoint_job", "endpoint_events", ["job_id"])

    op.execute(f"GRANT SELECT, INSERT, DELETE ON {UPDATES} TO {APP_ROLE}")
    op.execute(f"GRANT USAGE ON SEQUENCE {UPDATES}_id_seq TO {APP_ROLE}")
    op.execute(f"ALTER TABLE {UPDATES} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {UPDATES} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"""
        CREATE POLICY {UPDATES}_member_access ON {UPDATES}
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
    op.execute(
        """
        CREATE FUNCTION baseline_update_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM baselines WHERE id = NEW.baseline_id
                           AND workspace_id = NEW.workspace_id)
               OR NOT EXISTS (SELECT 1 FROM import_jobs WHERE id = NEW.job_id
                              AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION 'baseline update must be in its baseline''s workspace'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        f"CREATE TRIGGER {UPDATES}_same_workspace BEFORE INSERT ON {UPDATES} "
        "FOR EACH ROW EXECUTE FUNCTION baseline_update_check()"
    )

    # Entries of a fixed baseline stay as computed. Only a following baseline's entries may be
    # changed in place, when a new batch is read into it.
    op.execute(f"GRANT UPDATE ON baseline_entries TO {APP_ROLE}")
    op.execute(
        """
        CREATE FUNCTION baseline_entry_update_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.baseline_id <> OLD.baseline_id OR NEW.facet <> OLD.facet
               OR NEW.subject <> OLD.subject OR NEW.value <> OLD.value
               OR NEW.workspace_id <> OLD.workspace_id THEN
                RAISE EXCEPTION 'a baseline entry''s key cannot be changed'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM baselines WHERE id = NEW.baseline_id
                           AND follows_new_data) THEN
                RAISE EXCEPTION 'entries of a fixed baseline cannot be changed'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER baseline_entries_follow_only BEFORE UPDATE ON baseline_entries "
        "FOR EACH ROW EXECUTE FUNCTION baseline_entry_update_check()"
    )

    # The periodic update starts with no user. This answers one question: which baselines
    # follow new data, and as whom each one is updated. The update itself then runs as that
    # account under the normal policies.
    op.execute(
        """
        CREATE FUNCTION following_baselines()
        RETURNS TABLE (baseline_id uuid, workspace_id uuid, created_by uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT b.id, b.workspace_id, b.created_by FROM baselines b
            WHERE b.follows_new_data AND b.status = 'ready'
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION following_baselines() FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION following_baselines() TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS following_baselines()")
    op.execute("DROP TRIGGER IF EXISTS baseline_entries_follow_only ON baseline_entries")
    op.execute("DROP FUNCTION IF EXISTS baseline_entry_update_check()")
    op.execute(f"REVOKE UPDATE ON baseline_entries FROM {APP_ROLE}")
    op.execute(f"DROP POLICY IF EXISTS {UPDATES}_member_access ON {UPDATES}")
    op.execute(f"DROP TRIGGER IF EXISTS {UPDATES}_same_workspace ON {UPDATES}")
    op.execute("DROP FUNCTION IF EXISTS baseline_update_check()")
    op.drop_index("ix_endpoint_job", table_name="endpoint_events")
    op.drop_index("ix_pev_job", table_name="protocol_events")
    op.drop_index("ix_conv_job", table_name="conversations")
    op.drop_index("ix_baseline_update_ws", table_name=UPDATES)
    op.drop_table(UPDATES)
    op.drop_column("baselines", "follows_new_data")
