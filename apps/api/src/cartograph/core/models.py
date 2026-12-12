"""Authoritative data model for M1: identity, workspaces, assets, relationships, maps, audit.

Entity records and map layout are kept apart: a map stores only positions that point at assets
or segments, so many maps can show the same asset. Every analyst-entered fact carries its
source so later importers can add observations beside it instead of overwriting it.
"""

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _enum(cls: type[enum.Enum], name: str) -> Enum:
    return Enum(cls, name=name, values_callable=lambda e: [m.value for m in e])


class WorkspaceRole(enum.StrEnum):
    WORKSPACE_ADMIN = "workspace_admin"
    LEAD_ANALYST = "lead_analyst"
    ANALYST = "analyst"
    REVIEWER = "reviewer"


class AssessmentState(enum.StrEnum):
    UNKNOWN = "unknown"
    UNASSESSED = "unassessed"
    ASSESSED = "assessed"
    SUSPECTED_COMPROMISE = "suspected_compromise"
    CONFIRMED_COMPROMISE = "confirmed_compromise"
    REMEDIATED = "remediated"


class LifecycleState(enum.StrEnum):
    UNKNOWN = "unknown"
    ACTIVE = "active"
    ISOLATED = "isolated"
    OFFLINE = "offline"
    RETIRED = "retired"


class Criticality(enum.StrEnum):
    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IdentifierKind(enum.StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    MAC = "mac"
    HOSTNAME = "hostname"
    FQDN = "fqdn"
    NETBIOS = "netbios"
    SERIAL = "serial"
    CLOUD_ID = "cloud_id"
    OTHER = "other"


class SourceKind(enum.StrEnum):
    """Where a fact came from. M1 only writes analyst assertions and inventory imports."""

    ANALYST_ASSERTION = "analyst_assertion"
    INVENTORY_IMPORT = "inventory_import"
    OBSERVATION = "observation"
    INFERENCE = "inference"


class SegmentKind(enum.StrEnum):
    SUBNET = "subnet"
    VLAN = "vlan"
    SEGMENT = "segment"
    DMZ = "dmz"
    EXTERNAL = "external"


class Direction(enum.StrEnum):
    DIRECTED = "directed"
    BIDIRECTIONAL = "bidirectional"
    UNDIRECTED = "undirected"


class Confidence(enum.StrEnum):
    UNKNOWN = "unknown"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class Verification(enum.StrEnum):
    ASSERTED = "asserted"
    OBSERVED = "observed"
    INFERRED = "inferred"
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    DISPROVEN = "disproven"
    UNRESOLVED = "unresolved"


class InvestigationStatus(enum.StrEnum):
    OPEN = "open"
    ACTIVE = "active"
    CLOSED = "closed"


# --- identity -------------------------------------------------------------------------------


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk()
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    is_system_admin: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    is_active: Mapped[bool] = mapped_column(server_default=text("true"), nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, server_default=text("0"), nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    __table_args__ = (Index("uq_users_username_lower", func.lower(username), unique=True),)


class UserSession(Base):
    __tablename__ = "user_sessions"
    # SHA-256 of the cookie value; the raw token is never stored.
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = _created()
    __table_args__ = (Index("ix_user_sessions_user", "user_id"),)


class SetupToken(Base):
    """One-time token that authorizes creating the first administrator."""

    __tablename__ = "setup_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = _created()


# --- workspaces -----------------------------------------------------------------------------


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    organization: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    environment: Mapped[str] = mapped_column(String(100), server_default="", nullable=False)
    # Descriptive handling marking only; not a certification of anything.
    handling_marking: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), server_default="active", nullable=False)
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)


class WorkspaceMembership(Base):
    __tablename__ = "workspace_memberships"
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[WorkspaceRole] = mapped_column(
        _enum(WorkspaceRole, "workspace_role"), nullable=False
    )
    created_at: Mapped[datetime] = _created()
    __table_args__ = (Index("ix_memberships_user", "user_id"),)


class Investigation(Base):
    __tablename__ = "investigations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    scope: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    status: Mapped[InvestigationStatus] = mapped_column(
        _enum(InvestigationStatus, "investigation_status"), server_default="open", nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (Index("ix_investigations_ws", "workspace_id"),)


# --- network inventory ----------------------------------------------------------------------


class Segment(Base):
    __tablename__ = "segments"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[SegmentKind] = mapped_column(_enum(SegmentKind, "segment_kind"), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    cidr: Mapped[str | None] = mapped_column(CIDR)
    vlan_id: Mapped[int | None] = mapped_column(Integer)
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("segments.id", ondelete="SET NULL")
    )
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    source_kind: Mapped[SourceKind] = mapped_column(
        _enum(SourceKind, "source_kind"), server_default="analyst_assertion", nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("vlan_id IS NULL OR (vlan_id BETWEEN 1 AND 4094)", name="ck_segments_vlan"),
        Index("ix_segments_ws", "workspace_id"),
    )


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    assessment_state: Mapped[AssessmentState] = mapped_column(
        _enum(AssessmentState, "assessment_state"), server_default="unassessed", nullable=False
    )
    lifecycle_state: Mapped[LifecycleState] = mapped_column(
        _enum(LifecycleState, "lifecycle_state"), server_default="unknown", nullable=False
    )
    criticality: Mapped[Criticality] = mapped_column(
        _enum(Criticality, "criticality"), server_default="unknown", nullable=False
    )
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default="{}", nullable=False)
    custom_fields: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default="{}", nullable=False
    )
    source_kind: Mapped[SourceKind] = mapped_column(
        _enum(SourceKind, "source_kind"), server_default="analyst_assertion", nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        Index("ix_assets_ws", "workspace_id"),
        Index("ix_assets_ws_name", "workspace_id", func.lower(name)),
    )


class AssetIdentifier(Base):
    """A time-scoped identifier. An asset can hold many, and a value can move between assets."""

    __tablename__ = "asset_identifiers"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[IdentifierKind] = mapped_column(
        _enum(IdentifierKind, "identifier_kind"), nullable=False
    )
    value: Mapped[str] = mapped_column(String(300), nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    source_kind: Mapped[SourceKind] = mapped_column(
        _enum(SourceKind, "source_kind"), server_default="analyst_assertion", nullable=False
    )
    source_ref: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from",
            name="ck_ident_range",
        ),
        Index("ix_ident_ws_kind_value", "workspace_id", "kind", "value"),
        Index("ix_ident_asset", "asset_id"),
    )


class AssetSegment(Base):
    __tablename__ = "asset_segments"
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    segment_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("segments.id", ondelete="CASCADE"), primary_key=True
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    __table_args__ = (Index("ix_asset_segments_segment", "segment_id"),)


class Relationship(Base):
    """Aggregate relationship between two assets. Individual observations arrive in M2."""

    __tablename__ = "relationships"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    target_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    rel_type: Mapped[str] = mapped_column(String(64), nullable=False)
    direction: Mapped[Direction] = mapped_column(
        _enum(Direction, "direction"), server_default="directed", nullable=False
    )
    label: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    protocol: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    port: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "confidence"), server_default="unknown", nullable=False
    )
    verification: Mapped[Verification] = mapped_column(
        _enum(Verification, "verification"), server_default="asserted", nullable=False
    )
    source_kind: Mapped[SourceKind] = mapped_column(
        _enum(SourceKind, "source_kind"), server_default="analyst_assertion", nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("port IS NULL OR (port BETWEEN 0 AND 65535)", name="ck_rel_port"),
        Index("ix_rel_ws", "workspace_id"),
        Index("ix_rel_source", "source_asset_id"),
        Index("ix_rel_target", "target_asset_id"),
    )


# --- maps (presentation only) ---------------------------------------------------------------


class TopologyMap(Base):
    __tablename__ = "topology_maps"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (Index("ix_maps_ws", "workspace_id"),)


class MapNode(Base):
    """Position of an asset or a segment group on one map. Not an entity record."""

    __tablename__ = "map_nodes"
    id: Mapped[uuid.UUID] = _uuid_pk()
    map_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("topology_maps.id", ondelete="CASCADE"), nullable=False
    )
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    segment_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("segments.id", ondelete="CASCADE")
    )
    x: Mapped[float] = mapped_column(Float, nullable=False)
    y: Mapped[float] = mapped_column(Float, nullable=False)
    width: Mapped[float | None] = mapped_column(Float)
    height: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (
        CheckConstraint("(asset_id IS NULL) <> (segment_id IS NULL)", name="ck_map_node_target"),
        UniqueConstraint("map_id", "asset_id", name="uq_map_node_asset"),
        UniqueConstraint("map_id", "segment_id", name="uq_map_node_segment"),
    )


# --- audit ----------------------------------------------------------------------------------


class AuditEvent(Base):
    """Append-only. A trigger rejects UPDATE and DELETE."""

    __tablename__ = "audit_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    occurred_at: Mapped[datetime] = _created()
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    username: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    object_type: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    object_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    prior: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    new: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    outcome: Mapped[str] = mapped_column(String(16), server_default="success", nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    __table_args__ = (
        Index("ix_audit_ws_time", "workspace_id", "occurred_at"),
        Index("ix_audit_object", "object_type", "object_id"),
    )


WORKSPACE_SCOPED_TABLES = (
    "investigations",
    "segments",
    "assets",
    "asset_identifiers",
    "asset_segments",
    "relationships",
    "topology_maps",
    "map_nodes",
)
