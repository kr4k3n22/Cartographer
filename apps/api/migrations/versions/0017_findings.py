"""investigation core: findings, hypotheses, indicators and links

Revision ID: 0017_findings
Revises: 0016_map_overlays
Create Date: 2026-12-16 21:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017_findings"
down_revision: str | None = "0016_map_overlays"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("findings", "hypotheses", "indicators", "investigation_links")

SEVERITIES = ("informational", "low", "medium", "high", "critical")
VERIFICATION = ("observed", "inferred", "suspected", "confirmed", "disproven", "unresolved")
REVIEW = ("draft", "in_review", "approved", "changes_requested")
HYPOTHESIS = ("open", "supported", "refuted", "inconclusive", "converted")
INDICATOR_TYPES = (
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "md5",
    "sha1",
    "sha256",
    "filename",
    "file_path",
    "registry_key",
    "mutex",
    "certificate_sha1",
    "account",
    "yara_rule",
    "sigma_rule",
)
DISPOSITIONS = ("unknown", "benign", "suspicious", "malicious")
LINK_SOURCES = ("finding", "hypothesis")
LINK_TARGETS = ("asset", "evidence", "indicator", "path", "hypothesis", "finding", "relationship")
LINK_ROLES = ("affected", "supporting", "contradicting", "related")


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _id() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True)


def _ws() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "workspace_id",
        sa.UUID(),
        sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
    )


def _confidence() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "confidence",
        postgresql.ENUM(name="confidence", create_type=False),
        server_default="unknown",
        nullable=False,
    )


def _jsonb_list(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name, postgresql.JSONB(), server_default=sa.text("'[]'::jsonb"), nullable=False
    )


def _text(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, sa.Text(), server_default="", nullable=False)


def _stamps() -> list[sa.Column]:  # type: ignore[type-arg]
    return [
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "findings",
        _id(),
        _ws(),
        sa.Column("title", sa.String(300), nullable=False),
        _text("summary"),
        _text("description"),
        sa.Column("severity", sa.String(16), server_default="medium", nullable=False),
        _confidence(),
        sa.Column("verification", sa.String(16), server_default="suspected", nullable=False),
        sa.Column("review_status", sa.String(20), server_default="draft", nullable=False),
        _jsonb_list("techniques"),
        _text("impact"),
        _text("remediation"),
        _text("evidence_exception"),
        sa.Column("assigned_to", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("reviewed_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        _text("review_note"),
        *_stamps(),
        sa.CheckConstraint(_in("severity", SEVERITIES), name="ck_finding_severity"),
        sa.CheckConstraint(_in("verification", VERIFICATION), name="ck_finding_verification"),
        sa.CheckConstraint(_in("review_status", REVIEW), name="ck_finding_review"),
        sa.CheckConstraint(
            "verification <> 'confirmed' OR review_status = 'approved'",
            name="ck_finding_confirmed_reviewed",
        ),
    )
    op.create_index("ix_finding_ws", "findings", ["workspace_id", "created_at"])

    op.create_table(
        "hypotheses",
        _id(),
        _ws(),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), server_default="open", nullable=False),
        _confidence(),
        _jsonb_list("techniques"),
        _text("needed_collection"),
        _text("conclusion"),
        sa.Column(
            "converted_finding_id",
            sa.UUID(),
            sa.ForeignKey("findings.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_stamps(),
        sa.CheckConstraint(_in("status", HYPOTHESIS), name="ck_hypothesis_status"),
        sa.CheckConstraint("length(statement) BETWEEN 1 AND 5000", name="ck_hypothesis_statement"),
    )
    op.create_index("ix_hypothesis_ws", "hypotheses", ["workspace_id", "created_at"])

    op.create_table(
        "indicators",
        _id(),
        _ws(),
        sa.Column("type", sa.String(20), nullable=False),
        sa.Column("value", sa.String(2000), nullable=False),
        _text("description"),
        sa.Column("disposition", sa.String(16), server_default="unknown", nullable=False),
        _confidence(),
        sa.Column("severity", sa.String(16), server_default="medium", nullable=False),
        sa.Column("source", sa.String(300), server_default="", nullable=False),
        _jsonb_list("tags"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        *_stamps(),
        sa.CheckConstraint(_in("type", INDICATOR_TYPES), name="ck_indicator_type"),
        sa.CheckConstraint(_in("disposition", DISPOSITIONS), name="ck_indicator_disposition"),
        sa.CheckConstraint(_in("severity", SEVERITIES), name="ck_indicator_severity"),
        sa.UniqueConstraint("workspace_id", "type", "value", name="uq_indicator_value"),
    )
    op.create_index("ix_indicator_ws", "indicators", ["workspace_id", "type"])

    op.create_table(
        "investigation_links",
        _id(),
        _ws(),
        sa.Column("source_type", sa.String(16), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("target_type", sa.String(16), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        _text("note"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.CheckConstraint(_in("source_type", LINK_SOURCES), name="ck_link_source"),
        sa.CheckConstraint(_in("target_type", LINK_TARGETS), name="ck_link_target"),
        sa.CheckConstraint(_in("role", LINK_ROLES), name="ck_link_role"),
        sa.UniqueConstraint(
            "source_type", "source_id", "target_type", "target_id", "role", name="uq_link"
        ),
    )
    op.create_index("ix_link_source", "investigation_links", ["source_type", "source_id"])
    op.create_index("ix_link_target", "investigation_links", ["target_type", "target_id"])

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
    for table in reversed(TABLES):
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
        op.drop_table(table)
