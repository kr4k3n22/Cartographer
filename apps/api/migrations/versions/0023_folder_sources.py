"""folder sources: logs read in place from a folder on the host, and flow matching

Revision ID: 0023_folder_sources
Revises: 0022_reports
Create Date: 2026-12-19 21:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023_folder_sources"
down_revision: str | None = "0022_reports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"


def upgrade() -> None:
    # A source either has a token (forwarders push to it) or a folder (the worker reads it).
    op.alter_column("ingest_sources", "token_hash", nullable=True)
    op.alter_column("ingest_sources", "token_prefix", nullable=True)
    op.add_column("ingest_sources", sa.Column("folder_path", sa.String(1000), nullable=True))
    op.add_column(
        "ingest_sources", sa.Column("last_scan_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "ingest_sources",
        sa.Column("last_scan_error", sa.Text(), server_default="", nullable=False),
    )
    op.create_check_constraint(
        "ck_ingest_source_mode",
        "ingest_sources",
        "(token_hash IS NULL) = (folder_path IS NOT NULL)",
    )

    # Evidence read in place: the bytes stay in the folder, at this path under the mounted log
    # folder, and are checked against the recorded SHA-256 before every read.
    op.add_column("evidence_items", sa.Column("external_path", sa.String(1000), nullable=True))
    op.execute(
        """
        CREATE OR REPLACE FUNCTION evidence_items_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.sha256 <> OLD.sha256 OR NEW.size_bytes <> OLD.size_bytes
               OR NEW.filename <> OLD.filename OR NEW.workspace_id <> OLD.workspace_id
               OR NEW.uploaded_at <> OLD.uploaded_at OR NEW.uploaded_by <> OLD.uploaded_by
               OR NEW.detected_format <> OLD.detected_format
               OR NEW.external_path IS DISTINCT FROM OLD.external_path THEN
                RAISE EXCEPTION 'evidence content fields cannot be changed';
            END IF;
            RETURN NEW;
        END $$;
        """
    )

    # One row per file a folder source has looked at, so a scan does not hash it again.
    op.create_table(
        "folder_source_files",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "source_id",
            sa.UUID(),
            sa.ForeignKey("ingest_sources.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("rel_path", sa.String(1000), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("mtime_ns", sa.BigInteger(), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("note", sa.String(500), server_default="", nullable=False),
        sa.Column(
            "evidence_id",
            sa.UUID(),
            sa.ForeignKey("evidence_items.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.UniqueConstraint(
            "source_id", "rel_path", "size_bytes", "mtime_ns", name="uq_folder_file_version"
        ),
        sa.CheckConstraint(
            "outcome IN ('read', 'duplicate', 'skipped', 'failed')", name="ck_folder_file_outcome"
        ),
    )
    op.create_index("ix_folder_files_source", "folder_source_files", ["source_id", "seen_at"])

    # Zeek and Sysmon records of the same connection (ADR 0031). Set on the Sysmon row; points at
    # the Zeek (or other network sensor) row it was matched to.
    op.add_column("conversations", sa.Column("matched_conversation_id", sa.UUID(), nullable=True))
    op.add_column("conversations", sa.Column("match_delta_ms", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_conv_matched",
        "conversations",
        "conversations",
        ["matched_conversation_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_conv_matched",
        "conversations",
        ["matched_conversation_id"],
        postgresql_where=sa.text("matched_conversation_id IS NOT NULL"),
    )
    op.create_index(
        "ix_conv_ws_tuple",
        "conversations",
        ["workspace_id", "orig_h", "orig_p", "resp_h", "resp_p", "ts"],
    )

    table = "folder_source_files"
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
    # The periodic scan starts with no user. This function answers one question: which folder
    # sources are active, with the service account each one runs as. The scan itself then runs
    # as that account under the normal policies.
    op.execute(
        """
        CREATE FUNCTION active_folder_sources()
        RETURNS TABLE (source_id uuid, workspace_id uuid, service_user_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT s.id, s.workspace_id, s.service_user_id FROM ingest_sources s
            WHERE s.folder_path IS NOT NULL AND s.revoked_at IS NULL
        $$
        """
    )
    op.execute("REVOKE ALL ON FUNCTION active_folder_sources() FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION active_folder_sources() TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS active_folder_sources()")
    op.execute("DROP POLICY IF EXISTS folder_source_files_member_access ON folder_source_files")
    op.drop_index("ix_conv_ws_tuple", table_name="conversations")
    op.drop_index("ix_conv_matched", table_name="conversations")
    op.drop_constraint("fk_conv_matched", "conversations", type_="foreignkey")
    op.drop_column("conversations", "match_delta_ms")
    op.drop_column("conversations", "matched_conversation_id")
    op.drop_index("ix_folder_files_source", table_name="folder_source_files")
    op.drop_table("folder_source_files")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION evidence_items_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.sha256 <> OLD.sha256 OR NEW.size_bytes <> OLD.size_bytes
               OR NEW.filename <> OLD.filename OR NEW.workspace_id <> OLD.workspace_id
               OR NEW.uploaded_at <> OLD.uploaded_at OR NEW.uploaded_by <> OLD.uploaded_by
               OR NEW.detected_format <> OLD.detected_format THEN
                RAISE EXCEPTION 'evidence content fields cannot be changed';
            END IF;
            RETURN NEW;
        END $$;
        """
    )
    op.drop_column("evidence_items", "external_path")
    op.drop_constraint("ck_ingest_source_mode", "ingest_sources", type_="check")
    op.drop_column("ingest_sources", "last_scan_error")
    op.drop_column("ingest_sources", "last_scan_at")
    op.drop_column("ingest_sources", "folder_path")
    op.execute("DELETE FROM ingest_sources WHERE token_hash IS NULL")
    op.alter_column("ingest_sources", "token_prefix", nullable=False)
    op.alter_column("ingest_sources", "token_hash", nullable=False)
