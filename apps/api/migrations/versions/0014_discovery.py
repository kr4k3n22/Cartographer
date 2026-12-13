"""active discovery: scopes, scan jobs, scan permission

Revision ID: 0014_discovery
Revises: 0013_user_time_zone
Create Date: 2026-12-13 05:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014_discovery"
down_revision: str | None = "0013_user_time_zone"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("discovery_scopes", "scan_jobs")


def upgrade() -> None:
    op.add_column(
        "workspace_memberships",
        sa.Column("can_scan", sa.Boolean(), server_default="false", nullable=False),
    )
    op.create_table(
        "discovery_scopes",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("cidr", sa.String(length=50), nullable=False),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("label", sa.String(length=200), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.CheckConstraint("kind IN ('allow', 'exclude')", name="ck_discovery_scope_kind"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "cidr", "kind", name="uq_discovery_scope"),
    )
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("profile", sa.String(length=32), nullable=False),
        sa.Column("targets", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "exclusions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default="[]",
            nullable=False,
        ),
        sa.Column("ports", sa.String(length=600), server_default="", nullable=False),
        sa.Column("max_rate", sa.Integer(), nullable=False),
        sa.Column("host_timeout", sa.Integer(), nullable=False),
        sa.Column("address_count", sa.Integer(), nullable=False),
        sa.Column("authorization", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("cancel_requested", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("requested_by", sa.UUID(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_by", sa.UUID(), nullable=True),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column("scanner_version", sa.String(length=64), server_default="", nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=True),
        sa.Column("import_job_id", sa.UUID(), nullable=True),
        sa.Column("result_token_hash", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="ck_scan_job_status",
        ),
        sa.ForeignKeyConstraint(["cancelled_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["import_job_id"], ["import_jobs.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_job_ws", "scan_jobs", ["workspace_id", "requested_at"])
    # The evidence a job produced must be in the job's workspace.
    op.execute(
        """
        CREATE FUNCTION scan_job_same_workspace_check() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.evidence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM evidence_items e
                WHERE e.id = NEW.evidence_id AND e.workspace_id = NEW.workspace_id
            ) THEN
                RAISE EXCEPTION 'scan job evidence is in another workspace';
            END IF;
            RETURN NEW;
        END $$
        """
    )
    op.execute(
        "CREATE TRIGGER scan_jobs_same_workspace BEFORE INSERT OR UPDATE ON scan_jobs "
        "FOR EACH ROW EXECUTE FUNCTION scan_job_same_workspace_check()"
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
    # The worker hands a finished scan to the API with a one-time token. Like the live ingest
    # lookup, this answers one question without a user: which running job holds this token.
    op.execute(
        """
        CREATE FUNCTION scan_job_for_token(p_job uuid, p_hash text)
        RETURNS TABLE (workspace_id uuid, requested_by uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT j.workspace_id, j.requested_by FROM scan_jobs j
            WHERE j.id = p_job AND j.result_token_hash = p_hash AND j.status = 'running'
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION scan_job_for_token(uuid, text) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION scan_job_for_token(uuid, text) TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS scan_job_for_token(uuid, text)")
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS scan_jobs_same_workspace ON scan_jobs")
    op.execute("DROP FUNCTION IF EXISTS scan_job_same_workspace_check()")
    op.drop_index("ix_scan_job_ws", table_name="scan_jobs")
    op.drop_table("scan_jobs")
    op.drop_table("discovery_scopes")
    op.drop_column("workspace_memberships", "can_scan")
