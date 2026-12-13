"""live ingest sources and Sysmon

Revision ID: 0007_live_ingest
Revises: 0006_m4_resolution
Create Date: 2026-12-13 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007_live_ingest"
down_revision: str | None = "0006_m4_resolution"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("ingest_sources", "endpoint_events")


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE evidence_format ADD VALUE IF NOT EXISTS 'sysmon'")
    kind = postgresql.ENUM("zeek", "sysmon", name="ingest_kind", create_type=False)
    kind.create(op.get_bind(), checkfirst=True)
    op.add_column(
        "users", sa.Column("is_service", sa.Boolean(), server_default="false", nullable=False)
    )
    op.create_table(
        "ingest_sources",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("kind", kind, nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("service_user_id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("batches", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("bytes_received", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["service_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_ingest_token"),
        sa.UniqueConstraint("workspace_id", "name", name="uq_ingest_source_name"),
    )
    op.add_column("evidence_items", sa.Column("ingest_source_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_evidence_ingest_source",
        "evidence_items",
        "ingest_sources",
        ["ingest_source_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_evidence_ingest_source", "evidence_items", ["ingest_source_id", "uploaded_at"]
    )

    op.create_table(
        "endpoint_events",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("computer", sa.String(length=253), server_default="", nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("process_guid", sa.String(length=64), server_default="", nullable=False),
        sa.Column("parent_process_guid", sa.String(length=64), server_default="", nullable=False),
        sa.Column("image", sa.String(length=500), server_default="", nullable=False),
        sa.Column("command_line", sa.Text(), server_default="", nullable=False),
        sa.Column("parent_image", sa.String(length=500), server_default="", nullable=False),
        sa.Column("parent_command_line", sa.Text(), server_default="", nullable=False),
        sa.Column("user_name", sa.String(length=200), server_default="", nullable=False),
        sa.Column("target", sa.String(length=1000), server_default="", nullable=False),
        sa.Column("granted_access", sa.String(length=32), server_default="", nullable=False),
        sa.Column("hashes", sa.String(length=500), server_default="", nullable=False),
        sa.Column("orig_h", sa.String(length=45), server_default="", nullable=False),
        sa.Column("orig_p", sa.Integer(), nullable=True),
        sa.Column("resp_h", sa.String(length=45), server_default="", nullable=False),
        sa.Column("resp_p", sa.Integer(), nullable=True),
        sa.Column("proto", sa.String(length=8), server_default="", nullable=False),
        sa.Column(
            "extra", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["job_id"], ["import_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_endpoint_ws_ts", "endpoint_events", ["workspace_id", "ts"])
    op.create_index("ix_endpoint_ws_kind_ts", "endpoint_events", ["workspace_id", "kind", "ts"])
    op.create_index("ix_endpoint_ws_guid", "endpoint_events", ["workspace_id", "process_guid"])
    op.create_index("ix_endpoint_ev", "endpoint_events", ["evidence_id"])
    # Same check as the other evidence-derived tables: the evidence is in the row's workspace.
    op.execute(
        "CREATE TRIGGER endpoint_events_same_workspace BEFORE INSERT OR UPDATE ON endpoint_events "
        "FOR EACH ROW EXECUTE FUNCTION evidence_same_workspace_check()"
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
    # A forwarder has no session, so the API cannot yet name a user for row-level security.
    # This function, owned by the migration role, answers one question only: which active
    # source (if any) holds this token hash. Everything after that runs as the source's
    # service account under the normal policies.
    op.execute(
        """
        CREATE FUNCTION ingest_source_for_token(p_hash text)
        RETURNS TABLE (source_id uuid, workspace_id uuid, service_user_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT s.id, s.workspace_id, s.service_user_id FROM ingest_sources s
            WHERE s.token_hash = p_hash AND s.revoked_at IS NULL
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION ingest_source_for_token(text) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION ingest_source_for_token(text) TO {APP_ROLE}")


def downgrade() -> None:
    # The new evidence_format value stays: Postgres cannot drop enum values.
    op.execute("DROP FUNCTION IF EXISTS ingest_source_for_token(text)")
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS endpoint_events_same_workspace ON endpoint_events")
    for name in (
        "ix_endpoint_ev",
        "ix_endpoint_ws_guid",
        "ix_endpoint_ws_kind_ts",
        "ix_endpoint_ws_ts",
    ):
        op.drop_index(name, table_name="endpoint_events")
    op.drop_table("endpoint_events")
    op.drop_index("ix_evidence_ingest_source", table_name="evidence_items")
    op.drop_constraint("fk_evidence_ingest_source", "evidence_items", type_="foreignkey")
    op.drop_column("evidence_items", "ingest_source_id")
    op.drop_table("ingest_sources")
    op.drop_column("users", "is_service")
    op.execute("DROP TYPE IF EXISTS ingest_kind")
