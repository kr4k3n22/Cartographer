"""m2 evidence and observations

Revision ID: 0003_m2_evidence
Revises: 0002_m1_core
Create Date: 2026-12-13 00:02:53.076428
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_m2_evidence"
down_revision: str | None = "0002_m1_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


APP_ROLE = "cartographer_app"
NEW_ENUMS = {
    "evidence_format": ("nmap_xml", "inventory_csv", "unknown"),
    "job_status": ("queued", "running", "succeeded", "failed"),
    "review_state": ("pending", "accepted", "rejected"),
}
NEW_TABLES = (
    "evidence_items",
    "upload_sessions",
    "import_jobs",
    "host_observations",
    "service_observations",
)


def upgrade() -> None:
    bind = op.get_bind()
    for name, values in NEW_ENUMS.items():
        postgresql.ENUM(*values, name=name).create(bind, checkfirst=True)
    op.create_table(
        "evidence_items",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("investigation_id", sa.UUID(), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "detected_format",
            postgresql.ENUM(
                "nmap_xml", "inventory_csv", "unknown", name="evidence_format", create_type=False
            ),
            nullable=False,
        ),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("source_description", sa.Text(), server_default="", nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "uploaded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("uploaded_by", sa.UUID(), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_sha256"),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["uploaded_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_evidence_ws", "evidence_items", ["workspace_id", "uploaded_at"], unique=False
    )
    op.create_index(
        "ix_evidence_ws_sha", "evidence_items", ["workspace_id", "sha256"], unique=False
    )
    op.create_table(
        "upload_sessions",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("declared_size", sa.BigInteger(), nullable=False),
        sa.Column("received", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "meta", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.CheckConstraint(
            "received >= 0 AND received <= declared_size", name="ck_upload_received"
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_uploads_ws", "upload_sessions", ["workspace_id", "created_at"])
    op.create_table(
        "import_jobs",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column(
            "parser",
            postgresql.ENUM(
                "nmap_xml", "inventory_csv", "unknown", name="evidence_format", create_type=False
            ),
            nullable=False,
        ),
        sa.Column("parser_version", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            postgresql.ENUM(
                "queued", "running", "succeeded", "failed", name="job_status", create_type=False
            ),
            server_default="queued",
            nullable=False,
        ),
        sa.Column(
            "stats", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
        sa.Column("warnings", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_jobs_ws", "import_jobs", ["workspace_id", "created_at"], unique=False)
    op.create_table(
        "host_observations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column(
            "source_kind",
            postgresql.ENUM(
                "analyst_assertion",
                "inventory_import",
                "observation",
                "inference",
                name="source_kind",
                create_type=False,
            ),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("label", sa.String(length=300), nullable=False),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("suggested_asset_id", sa.UUID(), nullable=True),
        sa.Column("suggestion_reason", sa.String(length=300), server_default="", nullable=False),
        sa.Column(
            "review_state",
            postgresql.ENUM(
                "pending", "accepted", "rejected", name="review_state", create_type=False
            ),
            server_default="pending",
            nullable=False,
        ),
        sa.Column("asset_id", sa.UUID(), nullable=True),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["job_id"], ["import_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["suggested_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_hostobs_asset", "host_observations", ["asset_id"], unique=False)
    op.create_index("ix_hostobs_evidence", "host_observations", ["evidence_id"], unique=False)
    op.create_index(
        "ix_hostobs_ws_state", "host_observations", ["workspace_id", "review_state"], unique=False
    )
    op.create_table(
        "service_observations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("host_observation_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("asset_id", sa.UUID(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("service_name", sa.String(length=100), server_default="", nullable=False),
        sa.Column("product", sa.String(length=200), server_default="", nullable=False),
        sa.Column("version", sa.String(length=100), server_default="", nullable=False),
        sa.Column("extra_info", sa.String(length=300), server_default="", nullable=False),
        sa.Column("method", sa.String(length=32), server_default="", nullable=False),
        sa.CheckConstraint("port BETWEEN 0 AND 65535", name="ck_svcobs_port"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["host_observation_id"], ["host_observations.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_svcobs_asset", "service_observations", ["asset_id"], unique=False)
    op.create_index("ix_svcobs_host", "service_observations", ["host_observation_id"], unique=False)

    _security_upgrade()


def downgrade() -> None:
    for table in NEW_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.execute("DROP TRIGGER IF EXISTS evidence_items_immutable ON evidence_items")
    for table in ("import_jobs", "host_observations", "service_observations"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_same_workspace ON {table}")
    op.execute("DROP FUNCTION IF EXISTS evidence_items_immutable()")
    op.execute("DROP FUNCTION IF EXISTS evidence_same_workspace_check()")
    op.drop_index("ix_svcobs_host", table_name="service_observations")
    op.drop_index("ix_svcobs_asset", table_name="service_observations")
    op.drop_table("service_observations")
    op.drop_index("ix_hostobs_ws_state", table_name="host_observations")
    op.drop_index("ix_hostobs_evidence", table_name="host_observations")
    op.drop_index("ix_hostobs_asset", table_name="host_observations")
    op.drop_table("host_observations")
    op.drop_index("ix_jobs_ws", table_name="import_jobs")
    op.drop_table("import_jobs")
    op.drop_index("ix_evidence_ws_sha", table_name="evidence_items")
    op.drop_index("ix_evidence_ws", table_name="evidence_items")
    op.drop_index("ix_uploads_ws", table_name="upload_sessions")
    op.drop_table("upload_sessions")
    op.drop_table("evidence_items")

    bind = op.get_bind()
    for name in NEW_ENUMS:
        postgresql.ENUM(name=name).drop(bind, checkfirst=True)


def _security_upgrade() -> None:
    for table in NEW_TABLES:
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
    # Evidence content fields never change once stored.
    op.execute(
        """
        CREATE FUNCTION evidence_items_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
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
    op.execute(
        "CREATE TRIGGER evidence_items_immutable BEFORE UPDATE ON evidence_items "
        "FOR EACH ROW EXECUTE FUNCTION evidence_items_immutable()"
    )
    # Jobs and observations may only point at evidence and assets in their own workspace.
    op.execute(
        """
        CREATE FUNCTION evidence_same_workspace_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            -- Separate IFs: PL/pgSQL may evaluate every operand of AND, and each table has
            -- different columns.
            IF NOT EXISTS (SELECT 1 FROM evidence_items WHERE id = NEW.evidence_id
                           AND workspace_id = NEW.workspace_id) THEN
                RAISE EXCEPTION '% references evidence in another workspace', TG_TABLE_NAME;
            END IF;
            IF TG_TABLE_NAME = 'host_observations' THEN
                IF NEW.asset_id IS NOT NULL AND NOT EXISTS (
                       SELECT 1 FROM assets WHERE id = NEW.asset_id
                       AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'observation asset is in another workspace';
                END IF;
                IF NEW.suggested_asset_id IS NOT NULL AND NOT EXISTS (
                       SELECT 1 FROM assets WHERE id = NEW.suggested_asset_id
                       AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'suggested asset is in another workspace';
                END IF;
            ELSIF TG_TABLE_NAME = 'service_observations' THEN
                IF NEW.asset_id IS NOT NULL AND NOT EXISTS (
                       SELECT 1 FROM assets WHERE id = NEW.asset_id
                       AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'service asset is in another workspace';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM host_observations WHERE id = NEW.host_observation_id
                               AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'service host observation is in another workspace';
                END IF;
            END IF;
            RETURN NEW;
        END $$;
        """
    )
    for table in ("import_jobs", "host_observations", "service_observations"):
        op.execute(
            f"CREATE TRIGGER {table}_same_workspace BEFORE INSERT OR UPDATE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION evidence_same_workspace_check()"
        )
