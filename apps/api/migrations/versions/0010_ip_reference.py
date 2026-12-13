"""ip reference data (operator-loaded ASN and country databases)

Revision ID: 0010_ip_reference
Revises: 0009_baselines
Create Date: 2026-12-13 02:48:47.440827
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010_ip_reference"
down_revision: str | None = "0009_baselines"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("ip_reference_sets", "ip_reference_networks")
SIGNED_IN = "NULLIF(current_setting('cartographer.user_id', true), '') IS NOT NULL"
SYSTEM_ADMIN = (
    "EXISTS (SELECT 1 FROM users u WHERE u.is_system_admin AND u.is_active AND "
    "u.id = NULLIF(current_setting('cartographer.user_id', true), '')::uuid)"
)


def upgrade() -> None:
    op.create_table(
        "ip_reference_sets",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("file_format", sa.String(length=32), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("attribution", sa.Text(), server_default="", nullable=False),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column("provides_asn", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "provides_country", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("networks", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "loaded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("loaded_by", sa.UUID(), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'loading', 'ready', 'failed')", name="ck_ip_reference_status"
        ),
        sa.ForeignKeyConstraint(["loaded_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "ip_reference_networks",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("set_id", sa.UUID(), nullable=False),
        sa.Column("network", postgresql.CIDR(), nullable=False),
        sa.Column("asn", sa.BigInteger(), nullable=True),
        sa.Column("as_org", sa.String(length=300), server_default="", nullable=False),
        sa.Column("country", sa.String(length=2), server_default="", nullable=False),
        sa.ForeignKeyConstraint(["set_id"], ["ip_reference_sets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_ip_reference_network",
        "ip_reference_networks",
        ["network"],
        unique=False,
        postgresql_using="gist",
        postgresql_ops={"network": "inet_ops"},
    )
    op.create_index("ix_ip_reference_set", "ip_reference_networks", ["set_id"], unique=False)
    # Addresses are stored as text; lookups cast them with this so a malformed value gives NULL
    # instead of failing the whole query.
    op.execute(
        """
        CREATE FUNCTION try_inet(value text) RETURNS inet
        LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
        BEGIN
            RETURN value::inet;
        EXCEPTION WHEN others THEN
            RETURN NULL;
        END $$
        """
    )
    # Reference data is instance-wide: every signed-in user reads it (lookups run as the analyst),
    # and only system administrators change it.
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {APP_ROLE}")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({SIGNED_IN})")
        op.execute(
            f"CREATE POLICY {table}_admin_write ON {table} FOR ALL "
            f"USING ({SYSTEM_ADMIN}) WITH CHECK ({SYSTEM_ADMIN})"
        )
    op.execute(f"GRANT USAGE ON SEQUENCE ip_reference_networks_id_seq TO {APP_ROLE}")
    op.execute(f"REVOKE UPDATE ON ip_reference_networks FROM {APP_ROLE}")


def downgrade() -> None:
    op.drop_index("ix_ip_reference_set", table_name="ip_reference_networks")
    op.drop_index("ix_ip_reference_network", table_name="ip_reference_networks")
    op.drop_table("ip_reference_networks")
    op.drop_table("ip_reference_sets")
    op.execute("DROP FUNCTION try_inet(text)")
