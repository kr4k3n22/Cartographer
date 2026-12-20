"""Operator-loaded vulnerability data: NVD CVE feeds and the CISA KEV catalog (ADR 0037).

Revision ID: 0029_vulnerabilities
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029_vulnerabilities"
# Until PRs 28 and 29 merge, this follows 0026. Re-chain onto 0028_blast_assessments then.
down_revision: str | None = "0026_ai_map_proposals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
SIGNED_IN = "NULLIF(current_setting('cartographer.user_id', true), '') IS NOT NULL"
SYSTEM_ADMIN = (
    "EXISTS (SELECT 1 FROM users u WHERE u.is_system_admin AND u.is_active AND "
    "u.id = NULLIF(current_setting('cartographer.user_id', true), '')::uuid)"
)


def _s(name: str, length: int) -> sa.Column[str]:
    return sa.Column(name, sa.String(length), server_default="", nullable=False)


def _child(name: str, *columns: sa.Column[object]) -> None:
    op.create_table(
        name,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("set_id", sa.UUID(), nullable=False),
        *columns,
        sa.ForeignKeyConstraint(["set_id"], ["vuln_sets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(f"ix_{name}_set", name, ["set_id"])


def upgrade() -> None:
    op.create_table(
        "vuln_sets",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(16), server_default="queued", nullable=False),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column("records", sa.Integer(), server_default=sa.text("0"), nullable=False),
        _s("data_version", 64),
        sa.Column(
            "loaded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("loaded_by", sa.UUID(), nullable=False),
        sa.CheckConstraint("kind IN ('nvd', 'kev')", name="ck_vuln_set_kind"),
        sa.CheckConstraint(
            "status IN ('queued', 'loading', 'ready', 'failed')", name="ck_vuln_set_status"
        ),
        sa.ForeignKeyConstraint(["loaded_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    _child(
        "vuln_cves",
        sa.Column("cve_id", sa.String(32), nullable=False),
        _s("published", 32),
        _s("last_modified", 32),
        sa.Column("summary", sa.Text(), server_default="", nullable=False),
        _s("cvss_version", 8),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        _s("severity", 16),
    )
    op.create_index("ix_vuln_cves_cve", "vuln_cves", ["cve_id"])
    _child(
        "vuln_cpe_ranges",
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("part", sa.String(1), nullable=False),
        sa.Column("vendor", sa.String(100), nullable=False),
        sa.Column("product", sa.String(100), nullable=False),
        _s("version", 64),
        _s("version_update", 64),
        _s("start_including", 64),
        _s("start_excluding", 64),
        _s("end_including", 64),
        _s("end_excluding", 64),
        sa.Column("conditional", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_index("ix_vuln_cpe_product", "vuln_cpe_ranges", ["vendor", "product"])
    _child(
        "vuln_kev",
        sa.Column("cve_id", sa.String(32), nullable=False),
        _s("vendor_project", 200),
        _s("product", 200),
        _s("name", 300),
        _s("date_added", 10),
        _s("due_date", 10),
        sa.Column("required_action", sa.Text(), server_default="", nullable=False),
        _s("ransomware", 16),
    )
    op.create_index("ix_vuln_kev_cve", "vuln_kev", ["cve_id"])
    # Reference data: every signed-in user reads it, only system administrators change it.
    for table in ("vuln_sets", "vuln_cves", "vuln_cpe_ranges", "vuln_kev"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {APP_ROLE}")
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({SIGNED_IN})")
        op.execute(
            f"CREATE POLICY {table}_admin_write ON {table} FOR ALL "
            f"USING ({SYSTEM_ADMIN}) WITH CHECK ({SYSTEM_ADMIN})"
        )
    for table in ("vuln_cves", "vuln_cpe_ranges", "vuln_kev"):
        op.execute(f"GRANT USAGE ON SEQUENCE {table}_id_seq TO {APP_ROLE}")


def downgrade() -> None:
    for table in ("vuln_kev", "vuln_cpe_ranges", "vuln_cves", "vuln_sets"):
        op.drop_table(table)
