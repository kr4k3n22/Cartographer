"""identity objects and potential access from BloodHound collector files

Revision ID: 0021_identity
Revises: 0020_sigma
Create Date: 2026-12-17 03:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021_identity"
down_revision: str | None = "0020_sigma"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("identity_objects", "identity_edges")


def _refs() -> list[sa.Column]:  # type: ignore[type-arg]
    return [
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "evidence_id",
            sa.UUID(),
            sa.ForeignKey("evidence_items.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "job_id", sa.UUID(), sa.ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
        ),
    ]


def upgrade() -> None:
    op.execute("ALTER TYPE evidence_format ADD VALUE IF NOT EXISTS 'bloodhound' BEFORE 'unknown'")
    op.create_table(
        "identity_objects",
        *_refs(),
        sa.Column("sid", sa.String(200), nullable=False),
        sa.Column("object_type", sa.String(16), nullable=False),
        sa.Column("name", sa.String(300), nullable=False),
        sa.Column("domain", sa.String(253), server_default="", nullable=False),
        sa.Column("sam", sa.String(256), server_default="", nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=True),
        sa.Column("admin_count", sa.Boolean(), nullable=True),
        sa.CheckConstraint(
            "object_type IN ('user', 'group', 'computer', 'domain')", name="ck_identity_type"
        ),
    )
    op.create_index("ix_identity_ws_sid", "identity_objects", ["workspace_id", "sid"])
    op.create_index("ix_identity_ev", "identity_objects", ["evidence_id"])
    op.create_table(
        "identity_edges",
        *_refs(),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("source_sid", sa.String(200), nullable=False),
        sa.Column("target_sid", sa.String(200), nullable=False),
        sa.CheckConstraint(
            "kind IN ('MemberOf', 'AdminTo', 'CanRDP', 'CanPSRemote', 'ExecuteDCOM', 'HasSession')",
            name="ck_identity_edge_kind",
        ),
    )
    op.create_index("ix_identity_edge_ws_src", "identity_edges", ["workspace_id", "source_sid"])
    op.create_index("ix_identity_edge_ws_tgt", "identity_edges", ["workspace_id", "target_sid"])
    op.create_index("ix_identity_edge_ev", "identity_edges", ["evidence_id"])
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


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    op.drop_table("identity_edges")
    op.drop_table("identity_objects")
    # The 'bloodhound' value stays in evidence_format: PostgreSQL cannot drop an enum value.
