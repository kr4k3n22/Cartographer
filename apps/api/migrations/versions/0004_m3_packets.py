"""m3 packet captures

Revision ID: 0004_m3_packets
Revises: 0003_m2_evidence
Create Date: 2026-12-13 00:32:50.862990
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_m3_packets"
down_revision: str | None = "0003_m2_evidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


APP_ROLE = "cartographer_app"
NEW_TABLES = ("conversations", "protocol_events")


def upgrade() -> None:
    # Adding an enum value cannot run inside the migration transaction on every server version.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE evidence_format ADD VALUE IF NOT EXISTS 'pcap'")
    op.create_table(
        "conversations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("uid", sa.String(length=32), nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration", sa.Float(), nullable=True),
        sa.Column("proto", sa.String(length=8), nullable=False),
        sa.Column("service", sa.String(length=64), server_default="", nullable=False),
        sa.Column("orig_h", sa.String(length=45), nullable=False),
        sa.Column("orig_p", sa.Integer(), nullable=False),
        sa.Column("resp_h", sa.String(length=45), nullable=False),
        sa.Column("resp_p", sa.Integer(), nullable=False),
        sa.Column("orig_bytes", sa.BigInteger(), nullable=True),
        sa.Column("resp_bytes", sa.BigInteger(), nullable=True),
        sa.Column("orig_pkts", sa.BigInteger(), nullable=True),
        sa.Column("resp_pkts", sa.BigInteger(), nullable=True),
        sa.Column("orig_ip_bytes", sa.BigInteger(), nullable=True),
        sa.Column("resp_ip_bytes", sa.BigInteger(), nullable=True),
        sa.Column("conn_state", sa.String(length=8), server_default="", nullable=False),
        sa.Column("history", sa.String(length=64), server_default="", nullable=False),
        sa.Column("orig_l2", sa.String(length=17), server_default="", nullable=False),
        sa.Column("resp_l2", sa.String(length=17), server_default="", nullable=False),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["job_id"], ["import_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_conv_ev_uid", "conversations", ["evidence_id", "uid"], unique=False)
    op.create_index(
        "ix_conv_ws_ev_ts", "conversations", ["workspace_id", "evidence_id", "ts"], unique=False
    )
    op.create_index("ix_conv_ws_orig", "conversations", ["workspace_id", "orig_h"], unique=False)
    op.create_index("ix_conv_ws_resp", "conversations", ["workspace_id", "resp_h"], unique=False)
    op.create_table(
        "protocol_events",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("uid", sa.String(length=32), server_default="", nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("orig_h", sa.String(length=45), server_default="", nullable=False),
        sa.Column("resp_h", sa.String(length=45), server_default="", nullable=False),
        sa.Column("resp_p", sa.Integer(), nullable=True),
        sa.Column("summary", sa.String(length=500), nullable=False),
        sa.Column(
            "detail", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False
        ),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_items.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["job_id"], ["import_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_pev_ev_uid", "protocol_events", ["evidence_id", "uid"], unique=False)
    op.create_index(
        "ix_pev_ws_ev_proto",
        "protocol_events",
        ["workspace_id", "evidence_id", "protocol", "ts"],
        unique=False,
    )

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
        # Reuses the M2 check: rows may only point at evidence in their own workspace.
        op.execute(
            f"CREATE TRIGGER {table}_same_workspace BEFORE INSERT OR UPDATE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION evidence_same_workspace_check()"
        )


def downgrade() -> None:
    # The 'pcap' value stays in the evidence_format type: Postgres cannot drop enum values.
    for table in NEW_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_same_workspace ON {table}")
    op.drop_index("ix_pev_ws_ev_proto", table_name="protocol_events")
    op.drop_index("ix_pev_ev_uid", table_name="protocol_events")
    op.drop_table("protocol_events")
    op.drop_index("ix_conv_ws_resp", table_name="conversations")
    op.drop_index("ix_conv_ws_orig", table_name="conversations")
    op.drop_index("ix_conv_ws_ev_ts", table_name="conversations")
    op.drop_index("ix_conv_ev_uid", table_name="conversations")
    op.drop_table("conversations")
