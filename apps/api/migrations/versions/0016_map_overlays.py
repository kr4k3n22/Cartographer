"""map overlays: analyst drawings and adversary paths

Revision ID: 0016_map_overlays
Revises: 0015_ai
Create Date: 2026-12-16 20:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_map_overlays"
down_revision: str | None = "0015_ai"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP_ROLE = "cartographer_app"
TABLES = ("map_annotations", "adversary_paths", "adversary_path_hops")


def _audit_columns() -> list[sa.Column]:  # type: ignore[type-arg]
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
    bind = op.get_bind()
    postgresql.ENUM("hypothesis", "supported", "confirmed", "disproven", name="path_status").create(
        bind, checkfirst=True
    )
    op.create_table(
        "map_annotations",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "map_id",
            sa.UUID(),
            sa.ForeignKey("topology_maps.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("layer", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("geometry", postgresql.JSONB(), nullable=False),
        sa.Column("color", sa.String(16), nullable=False),
        sa.Column("body", sa.Text(), server_default="", nullable=False),
        *_audit_columns(),
        sa.CheckConstraint(
            "kind IN ('rect', 'ellipse', 'text', 'note', 'arrow', 'freehand')",
            name="ck_annotation_kind",
        ),
        sa.CheckConstraint("length(body) <= 2000", name="ck_annotation_body"),
    )
    op.create_index("ix_annotation_map", "map_annotations", ["map_id", "created_at"])

    op.create_table(
        "adversary_paths",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "status",
            postgresql.ENUM(name="path_status", create_type=False),
            server_default="hypothesis",
            nullable=False,
        ),
        sa.Column(
            "confidence",
            postgresql.ENUM(name="confidence", create_type=False),
            server_default="unknown",
            nullable=False,
        ),
        sa.Column("color", sa.String(16), server_default="danger", nullable=False),
        *_audit_columns(),
    )
    op.create_index("ix_path_ws", "adversary_paths", ["workspace_id", "created_at"])

    op.create_table(
        "adversary_path_hops",
        sa.Column("id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "workspace_id",
            sa.UUID(),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "path_id",
            sa.UUID(),
            sa.ForeignKey("adversary_paths.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column(
            "source_asset_id",
            sa.UUID(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_asset_id",
            sa.UUID(),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("technique", sa.String(16), server_default="", nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "verification",
            postgresql.ENUM(name="verification", create_type=False),
            server_default="asserted",
            nullable=False,
        ),
        sa.Column("note", sa.Text(), server_default="", nullable=False),
        sa.Column(
            "evidence_ids",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        *_audit_columns(),
        sa.CheckConstraint(
            "technique = '' OR technique ~ '^T[0-9]{4}(\\.[0-9]{3})?$'", name="ck_hop_technique"
        ),
        sa.CheckConstraint("length(note) <= 5000", name="ck_hop_note"),
    )
    op.create_index("ix_hop_path", "adversary_path_hops", ["path_id", "seq"])
    op.create_index("ix_hop_source", "adversary_path_hops", ["source_asset_id"])
    op.create_index("ix_hop_target", "adversary_path_hops", ["target_asset_id"])

    # A hop, its path and its assets must share a workspace, and so must an annotation and its
    # map. Runs with the caller's row-level security.
    op.execute(
        """
        CREATE FUNCTION overlay_workspace_check() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = 'map_annotations' THEN
                IF NOT EXISTS (SELECT 1 FROM topology_maps WHERE id = NEW.map_id
                               AND workspace_id = NEW.workspace_id) THEN
                    RAISE EXCEPTION 'annotation and map must be in the same workspace'
                        USING ERRCODE = 'check_violation';
                END IF;
            ELSE
                IF NOT EXISTS (SELECT 1 FROM adversary_paths WHERE id = NEW.path_id
                               AND workspace_id = NEW.workspace_id)
                   OR (SELECT count(*) FROM assets
                       WHERE id IN (NEW.source_asset_id, NEW.target_asset_id)
                       AND workspace_id = NEW.workspace_id)
                      <> (CASE WHEN NEW.source_asset_id = NEW.target_asset_id THEN 1 ELSE 2 END)
                THEN
                    RAISE EXCEPTION 'hop, path and assets must be in the same workspace'
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;
            RETURN NEW;
        END $$
        """
    )
    for table in ("map_annotations", "adversary_path_hops"):
        op.execute(
            f"CREATE TRIGGER {table}_ws_check BEFORE INSERT OR UPDATE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION overlay_workspace_check()"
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


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_member_access ON {table}")
    for table in ("map_annotations", "adversary_path_hops"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_ws_check ON {table}")
    op.execute("DROP FUNCTION IF EXISTS overlay_workspace_check()")
    op.drop_table("adversary_path_hops")
    op.drop_table("adversary_paths")
    op.drop_table("map_annotations")
    op.execute("DROP TYPE IF EXISTS path_status")
