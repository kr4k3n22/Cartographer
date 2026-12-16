"""Operator-loaded MITRE ATT&CK bundles.

Revision ID: 0019_attack
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0019_attack"
down_revision: str | None = "0018_purdue_levels"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
SIGNED_IN = "NULLIF(current_setting('cartographer.user_id', true), '') IS NOT NULL"
SYSTEM_ADMIN = (
    "EXISTS (SELECT 1 FROM users u WHERE u.is_system_admin AND u.is_active AND "
    "u.id = NULLIF(current_setting('cartographer.user_id', true), '')::uuid)"
)


def upgrade() -> None:
    op.create_table(
        "attack_sets",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("domain", sa.String(16), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("version", sa.String(20), server_default="", nullable=False),
        sa.Column("modified", sa.String(40), server_default="", nullable=False),
        sa.Column("tactic_count", sa.Integer(), nullable=False),
        sa.Column("technique_count", sa.Integer(), nullable=False),
        sa.Column("matrix", postgresql.JSONB(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "loaded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("loaded_by", sa.UUID(), nullable=False),
        sa.CheckConstraint("domain IN ('enterprise', 'ics', 'mobile')", name="ck_attack_domain"),
        sa.ForeignKeyConstraint(["loaded_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ux_attack_active_domain",
        "attack_sets",
        ["domain"],
        unique=True,
        postgresql_where=sa.text("active"),
    )
    # Reference data: every signed-in user reads it, only system administrators change it.
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON attack_sets TO {APP_ROLE}")
    op.execute("ALTER TABLE attack_sets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE attack_sets FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY attack_sets_read ON attack_sets FOR SELECT USING ({SIGNED_IN})")
    op.execute(
        "CREATE POLICY attack_sets_admin_write ON attack_sets FOR ALL "
        f"USING ({SYSTEM_ADMIN}) WITH CHECK ({SYSTEM_ADMIN})"
    )


def downgrade() -> None:
    op.drop_index("ux_attack_active_domain", table_name="attack_sets")
    op.drop_table("attack_sets")
