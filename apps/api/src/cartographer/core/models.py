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
    BigInteger,
    Boolean,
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
    # A service account behind a live ingest source. It cannot sign in; it exists so batches
    # are stored, parsed and audited under their own identity with row-level security.
    is_service: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    # IANA zone the web UI shows times in, such as "America/New_York". Empty means the browser's
    # own zone. Stored values are always UTC; this is display only.
    time_zone: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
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
    # A workspace administrator's choice to let this workspace's data go to the AI provider.
    ai_enabled: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    # Build the map automatically after each import (ADR 0032). On by default.
    auto_map: Mapped[bool] = mapped_column(server_default=text("true"), nullable=False)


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
    # Active discovery is granted to named people, on top of their role (ADR 0014).
    can_scan: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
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
    # Purdue reference model level, set by an analyst for OT networks: 0 to 5, or 3.5 for the
    # industrial DMZ. Assets take the level of the segments they belong to.
    purdue_level: Mapped[str | None] = mapped_column(String(4))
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
        CheckConstraint(
            "purdue_level IS NULL OR purdue_level IN ('0', '1', '2', '3', '3.5', '4', '5')",
            name="ck_segments_purdue",
        ),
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
    # The map that automatic building adds to (ADR 0032).
    auto_built: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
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


# --- evidence and imports (M2) -------------------------------------------------------------


class EvidenceFormat(enum.StrEnum):
    NMAP_XML = "nmap_xml"
    INVENTORY_CSV = "inventory_csv"
    PCAP = "pcap"
    ZEEK_LOG = "zeek_log"
    FLOW_CSV = "flow_csv"
    SYSMON = "sysmon"
    BLOODHOUND = "bloodhound"
    UNKNOWN = "unknown"


class JobStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ReviewState(enum.StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class EvidenceItem(Base):
    """An uploaded file, stored once by content hash and never modified.

    The bytes live on the evidence volume under their SHA-256. A trigger rejects changes to the
    content fields, so the hash recorded here always describes the stored file.
    """

    __tablename__ = "evidence_items"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL")
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    detected_format: Mapped[EvidenceFormat] = mapped_column(
        _enum(EvidenceFormat, "evidence_format"), nullable=False
    )
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    source_description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    uploaded_at: Mapped[datetime] = _created()
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # Lineage: set when this file was produced from another evidence item (Zeek logs run over a
    # capture already uploaded, a Splunk export of logs already imported). Traffic counts leave
    # out records from a derived item once its parent has been imported, so nothing is counted
    # twice. Descriptive metadata, so it can be corrected after upload.
    derived_from_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="SET NULL")
    )
    # Set when the item is a batch received from a live ingest source rather than an upload.
    ingest_source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ingest_sources.id", ondelete="SET NULL")
    )
    # Set when the bytes were read in place from the mounted log folder (ADR 0030) instead of
    # being copied into the evidence store: the path under that folder. Checked against sha256
    # before every read.
    external_path: Mapped[str | None] = mapped_column(String(1000))
    __table_args__ = (
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_sha256"),
        Index("ix_evidence_ingest_source", "ingest_source_id", "uploaded_at"),
        CheckConstraint("derived_from_id <> id", name="ck_evidence_not_own_parent"),
        Index("ix_evidence_ws", "workspace_id", "uploaded_at"),
        Index("ix_evidence_ws_sha", "workspace_id", "sha256"),
    )


class UploadSession(Base):
    """A chunked upload in progress. Chunks are appended in order to a file under .incoming;
    completing the session hashes the file and stores it as evidence."""

    __tablename__ = "upload_sessions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    declared_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    received: Mapped[int] = mapped_column(BigInteger, server_default=text("0"), nullable=False)
    meta: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("received >= 0 AND received <= declared_size", name="ck_upload_received"),
        Index("ix_uploads_ws", "workspace_id", "created_at"),
    )


class ImportJob(Base):
    """One run of a parser over one evidence item. Re-running creates a new job."""

    __tablename__ = "import_jobs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    parser: Mapped[EvidenceFormat] = mapped_column(
        _enum(EvidenceFormat, "evidence_format"), nullable=False
    )
    parser_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[JobStatus] = mapped_column(
        _enum(JobStatus, "job_status"), server_default="queued", nullable=False
    )
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    warnings: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default="{}", nullable=False)
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # Choices made when the job was queued, such as the column mapping for a flow CSV.
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    __table_args__ = (Index("ix_jobs_ws", "workspace_id", "created_at"),)


class HostObservation(Base):
    """A host as one piece of evidence described it. Kept apart from the accepted asset record.

    `data` holds the parsed, normalized values (addresses, hostnames, OS guesses, status). An
    analyst reviews it: accepting links it to an asset and copies identifiers with this evidence
    as their source; rejecting keeps it for the record but out of the model.
    """

    __tablename__ = "host_observations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    source_kind: Mapped[SourceKind] = mapped_column(
        _enum(SourceKind, "source_kind"), nullable=False
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    suggested_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    suggestion_reason: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    review_state: Mapped[ReviewState] = mapped_column(
        _enum(ReviewState, "review_state"), server_default="pending", nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        Index("ix_hostobs_ws_state", "workspace_id", "review_state"),
        Index("ix_hostobs_evidence", "evidence_id"),
        Index("ix_hostobs_asset", "asset_id"),
    )


class ServiceObservation(Base):
    """A port or service seen on a host in one piece of evidence."""

    __tablename__ = "service_observations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    host_observation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("host_observations.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    service_name: Mapped[str] = mapped_column(String(100), server_default="", nullable=False)
    product: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    version: Mapped[str] = mapped_column(String(100), server_default="", nullable=False)
    extra_info: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    method: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    __table_args__ = (
        CheckConstraint("port BETWEEN 0 AND 65535", name="ck_svcobs_port"),
        Index("ix_svcobs_host", "host_observation_id"),
        Index("ix_svcobs_asset", "asset_id"),
    )


# --- packet captures (M3) ------------------------------------------------------------------


class Conversation(Base):
    """One connection as Zeek reconstructed it from a capture, with directional counts.

    orig is the side that started the connection, resp the side that answered. Byte counts are
    payload bytes as Zeek measured them and may be null when Zeek could not tell.
    """

    __tablename__ = "conversations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    uid: Mapped[str] = mapped_column(String(32), nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    duration: Mapped[float | None] = mapped_column(Float)
    proto: Mapped[str] = mapped_column(String(8), nullable=False)
    service: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    orig_h: Mapped[str] = mapped_column(String(45), nullable=False)
    orig_p: Mapped[int] = mapped_column(Integer, nullable=False)
    resp_h: Mapped[str] = mapped_column(String(45), nullable=False)
    resp_p: Mapped[int] = mapped_column(Integer, nullable=False)
    orig_bytes: Mapped[int | None] = mapped_column(BigInteger)
    resp_bytes: Mapped[int | None] = mapped_column(BigInteger)
    orig_pkts: Mapped[int | None] = mapped_column(BigInteger)
    resp_pkts: Mapped[int | None] = mapped_column(BigInteger)
    orig_ip_bytes: Mapped[int | None] = mapped_column(BigInteger)
    resp_ip_bytes: Mapped[int | None] = mapped_column(BigInteger)
    conn_state: Mapped[str] = mapped_column(String(8), server_default="", nullable=False)
    history: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    orig_l2: Mapped[str] = mapped_column(String(17), server_default="", nullable=False)
    resp_l2: Mapped[str] = mapped_column(String(17), server_default="", nullable=False)
    # How many source records this row stands for. 1 for a Zeek connection; more for a row of an
    # aggregated export (a Splunk stats or tstats count), which then also has last_ts.
    record_count: Mapped[int] = mapped_column(BigInteger, server_default="1", nullable=False)
    last_ts: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set on an endpoint (Sysmon) connection matched to the network sensor's record of the same
    # connection (ADR 0031): same addresses, ports and protocol, close in time, one candidate
    # each way. An inference; the difference in start time is kept with it.
    matched_conversation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("conversations.id", ondelete="SET NULL")
    )
    match_delta_ms: Mapped[int | None] = mapped_column(Integer)
    __table_args__ = (
        CheckConstraint("record_count >= 1", name="ck_conv_record_count"),
        Index("ix_conv_ws_tuple", "workspace_id", "orig_h", "orig_p", "resp_h", "resp_p", "ts"),
        Index(
            "ix_conv_matched",
            "matched_conversation_id",
            postgresql_where=text("matched_conversation_id IS NOT NULL"),
        ),
        Index("ix_conv_ws_ev_ts", "workspace_id", "evidence_id", "ts"),
        Index("ix_conv_ws_orig", "workspace_id", "orig_h"),
        Index("ix_conv_ws_resp", "workspace_id", "resp_h"),
        Index("ix_conv_ev_uid", "evidence_id", "uid"),
        Index("ix_conv_job", "job_id"),
    )


class ProtocolEvent(Base):
    """An application-layer transaction (DNS, HTTP, TLS, DHCP, SMB) seen in a capture."""

    __tablename__ = "protocol_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    uid: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    orig_h: Mapped[str] = mapped_column(String(45), server_default="", nullable=False)
    resp_h: Mapped[str] = mapped_column(String(45), server_default="", nullable=False)
    resp_p: Mapped[int | None] = mapped_column(Integer)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    __table_args__ = (
        Index("ix_pev_ws_ev_proto", "workspace_id", "evidence_id", "protocol", "ts"),
        Index("ix_pev_ev_uid", "evidence_id", "uid"),
        Index("ix_pev_job", "job_id"),
    )


class EndpointEvent(Base):
    """One event from an endpoint sensor (Sysmon): a process start, a network connection with
    the process that made it, a process opening another, a credential file or registry write.

    ``process_guid`` and ``parent_process_guid`` are Sysmon's own ids, so a connection can be
    joined to the process creation that started it and to that process's parent.
    """

    __tablename__ = "endpoint_events"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    computer: Mapped[str] = mapped_column(String(253), server_default="", nullable=False)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    process_guid: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    parent_process_guid: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    image: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    command_line: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    parent_image: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    parent_command_line: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    user_name: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    # Process access: the process opened. File and registry events: the path or key written.
    target: Mapped[str] = mapped_column(String(1000), server_default="", nullable=False)
    granted_access: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    hashes: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    orig_h: Mapped[str] = mapped_column(String(45), server_default="", nullable=False)
    orig_p: Mapped[int | None] = mapped_column(Integer)
    resp_h: Mapped[str] = mapped_column(String(45), server_default="", nullable=False)
    resp_p: Mapped[int | None] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(8), server_default="", nullable=False)
    extra: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    __table_args__ = (
        Index("ix_endpoint_ws_ts", "workspace_id", "ts"),
        Index("ix_endpoint_ws_kind_ts", "workspace_id", "kind", "ts"),
        Index("ix_endpoint_ws_guid", "workspace_id", "process_guid"),
        Index("ix_endpoint_ev", "evidence_id"),
        Index("ix_endpoint_job", "job_id"),
    )


class ImportProfile(Base):
    """A saved column mapping for flow CSV exports, reusable across files in a workspace."""

    __tablename__ = "import_profiles"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    # Cartographer field name -> CSV column name.
    mapping: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (UniqueConstraint("workspace_id", "name", name="uq_import_profile_name"),)


# --- live ingest -----------------------------------------------------------------------------


class IngestKind(enum.StrEnum):
    ZEEK = "zeek"
    SYSMON = "sysmon"


class IngestSource(Base):
    """A forwarder allowed to push records into one workspace with its own token.

    Each batch it sends is stored as an evidence item and parsed by the worker as the source's
    service account. Only a hash of the token is kept.
    """

    __tablename__ = "ingest_sources"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[IngestKind] = mapped_column(_enum(IngestKind, "ingest_kind"), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    # A push source has a token; a folder source has a folder instead (never both).
    token_hash: Mapped[str | None] = mapped_column(String(64))
    token_prefix: Mapped[str | None] = mapped_column(String(16))
    # Folder sources (ADR 0030): a path under the mounted log folder that the worker reads.
    folder_path: Mapped[str | None] = mapped_column(String(1000))
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_scan_error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    service_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    batches: Mapped[int] = mapped_column(BigInteger, server_default=text("0"), nullable=False)
    bytes_received: Mapped[int] = mapped_column(
        BigInteger, server_default=text("0"), nullable=False
    )
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_ingest_token"),
        UniqueConstraint("workspace_id", "name", name="uq_ingest_source_name"),
        CheckConstraint(
            "(token_hash IS NULL) = (folder_path IS NOT NULL)", name="ck_ingest_source_mode"
        ),
    )


class FolderSourceFile(Base):
    """A file a folder source looked at, by path, size and modification time, and what came of
    it. Lets a scan skip files it has already hashed."""

    __tablename__ = "folder_source_files"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ingest_sources.id", ondelete="CASCADE"), nullable=False
    )
    rel_path: Mapped[str] = mapped_column(String(1000), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    mtime_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # read, duplicate (same bytes already stored), skipped (too large, unknown format), failed
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="SET NULL")
    )
    seen_at: Mapped[datetime] = _created()
    __table_args__ = (
        UniqueConstraint(
            "source_id", "rel_path", "size_bytes", "mtime_ns", name="uq_folder_file_version"
        ),
        CheckConstraint(
            "outcome IN ('read', 'duplicate', 'skipped', 'failed')", name="ck_folder_file_outcome"
        ),
        Index("ix_folder_files_source", "source_id", "seen_at"),
    )


# --- entity resolution (M4) ----------------------------------------------------------------


class ResolutionKind(enum.StrEnum):
    MERGE = "merge"
    SPLIT = "split"


class ResolutionAction(Base):
    """A manual merge or split, with what it moved so that it can be undone.

    For a merge, source is the asset folded in (its row is removed) and target the one kept.
    For a split, source is the original asset and target the asset created from it. Asset ids
    are plain columns rather than foreign keys because a merged source no longer exists.
    """

    __tablename__ = "resolution_actions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[ResolutionKind] = mapped_column(
        _enum(ResolutionKind, "resolution_kind"), nullable=False
    )
    source_asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    target_asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source_name: Mapped[str] = mapped_column(String(300), nullable=False)
    target_name: Mapped[str] = mapped_column(String(300), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    undone_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    undone_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    __table_args__ = (
        CheckConstraint("source_asset_id <> target_asset_id", name="ck_resolution_distinct"),
        Index("ix_resolution_ws_time", "workspace_id", "created_at"),
        Index("ix_resolution_source", "source_asset_id"),
        Index("ix_resolution_target", "target_asset_id"),
    )


class ResolutionDecision(Base):
    """An analyst's call that two assets are not the same, so the pair stops being proposed."""

    __tablename__ = "resolution_decisions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    # Stored in a fixed order (a < b) so a pair has one row.
    asset_a_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    asset_b_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("asset_a_id < asset_b_id", name="ck_decision_order"),
        UniqueConstraint("asset_a_id", "asset_b_id", name="uq_decision_pair"),
        Index("ix_decision_b", "asset_b_id"),
    )


class AssetNote(Base):
    """An analyst's note on an asset. Notes are analyst assertions: plain text, attributed to
    their author, never treated as observed or inferred values."""

    __tablename__ = "asset_notes"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    pinned: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    version: Mapped[int] = mapped_column(server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint("length(body) BETWEEN 1 AND 20000", name="ck_note_body"),
        Index("ix_note_asset", "asset_id", "created_at"),
    )


class AssetNoteRevision(Base):
    """The text a note had before an edit, with who wrote that text and when."""

    __tablename__ = "asset_note_revisions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    note_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("asset_notes.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    written_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    written_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    replaced_at: Mapped[datetime] = _created()
    replaced_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (UniqueConstraint("note_id", "version", name="uq_note_revision"),)


class BaselineStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    READY = "ready"
    FAILED = "failed"


class Baseline(Base):
    """A snapshot of what normal looked like in a training window. Computed once by the worker
    from stored traffic and endpoint records, then never changed."""

    __tablename__ = "baselines"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    train_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    train_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[BaselineStatus] = mapped_column(
        _enum(BaselineStatus, "baseline_status"),
        server_default=BaselineStatus.QUEUED.value,
        nullable=False,
    )
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    computed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A following baseline keeps learning: records from imports that finish after it was
    # computed are added to its entries batch by batch (ADR 0038). train_end then moves forward
    # with the newest record it has read. A fixed baseline (the default) never changes.
    follows_new_data: Mapped[bool] = mapped_column(
        Boolean, server_default=text("false"), nullable=False
    )
    __table_args__ = (
        CheckConstraint("train_start < train_end", name="ck_baseline_window"),
        Index("ix_baseline_ws", "workspace_id", "created_at"),
    )


class BaselineEntry(Base):
    """One thing seen in the training window: for a subject (an address, a peer group, an
    account or a computer), a facet (such as outbound port) and a value, with how often and
    when it was seen."""

    __tablename__ = "baseline_entries"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    baseline_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("baselines.id", ondelete="CASCADE"), nullable=False
    )
    facet: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str] = mapped_column(String(300), nullable=False)
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("baseline_id", "facet", "subject", "value", name="uq_baseline_entry"),
        Index("ix_baseline_entry_subject", "baseline_id", "subject", "facet"),
    )


class BaselineUpdate(Base):
    """One import job whose records a following baseline has read (ADR 0038). The rows
    written when the baseline is computed have ``initial`` set; later rows record what each
    batch changed. A job is read at most once per baseline."""

    __tablename__ = "baseline_updates"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    baseline_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("baselines.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    initial: Mapped[bool] = mapped_column(Boolean, server_default=text("false"), nullable=False)
    created_at: Mapped[datetime] = _created()
    added: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    changed: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    # Entries whose count fell to zero when endpoint records already read turned out to be
    # the same connections as this job's sensor records (ADR 0031) and were taken back out.
    removed: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    unpaired: Mapped[int] = mapped_column(Integer, server_default="0", nullable=False)
    __table_args__ = (
        UniqueConstraint("baseline_id", "job_id", name="uq_baseline_update_job"),
        Index("ix_baseline_update_ws", "workspace_id", "baseline_id", "created_at"),
    )


class BaselineSuppression(Base):
    """An analyst's decision that a difference from baseline is expected, with a reason.
    An empty subject or value matches any."""

    __tablename__ = "baseline_suppressions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    facet: Mapped[str] = mapped_column(String(64), nullable=False)
    subject: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    value: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint("length(reason) > 0", name="ck_suppression_reason"),
        Index("ix_suppression_ws", "workspace_id", "facet"),
    )


# --- server role inference ------------------------------------------------------------------


class RoleAssessment(Base):
    """A rules-based estimate of whether an asset acts as a server and in which role, computed
    from stored records in a window. It is an inference: it never changes the asset by itself.
    An analyst accepts it (the asset type is then set, as their assertion) or rejects it."""

    __tablename__ = "role_assessments"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    server_score: Mapped[float] = mapped_column(Float, nullable=False)
    roles: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    basis: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    current_type: Mapped[str] = mapped_column(String(64), nullable=False)
    suggested_type: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    review_note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'accepted', 'rejected', 'superseded', 'informational')",
            name="ck_role_assessment_state",
        ),
        CheckConstraint("server_score >= 0 AND server_score <= 1", name="ck_role_server_score"),
        Index("ix_role_assessment_ws", "workspace_id", "state"),
        Index("ix_role_assessment_asset", "asset_id", "created_at"),
    )


class DeviceIdentification(Base):
    """What kind of device an asset appears to be (operating system, device class, vendor,
    model), inferred by fixed rules from stored records (ADR 0033). Each attribute keeps its
    candidates, scores and the observed values behind them. It never changes the asset by
    itself: an analyst accepts the suggested asset type, or rejects it."""

    __tablename__ = "device_identifications"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    label: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    device_class: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    os: Mapped[str] = mapped_column(String(100), server_default="", nullable=False)
    os_version: Mapped[str] = mapped_column(String(100), server_default="", nullable=False)
    vendor: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    model: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    basis: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    current_type: Mapped[str] = mapped_column(String(64), nullable=False)
    suggested_type: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    review_note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'accepted', 'rejected', 'superseded', 'informational')",
            name="ck_device_identification_state",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_device_confidence"),
        Index("ix_device_identification_ws", "workspace_id", "state"),
        Index("ix_device_identification_asset", "asset_id", "created_at"),
    )


# --- IP reference data ----------------------------------------------------------------------


class IpReferenceSet(Base):
    """An ASN or country database the operator placed in the reference folder and loaded.
    Instance-wide reference data, not evidence: it describes address space, not observed
    activity. Cartographer never downloads one."""

    __tablename__ = "ip_reference_sets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_format: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    attribution: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    status: Mapped[str] = mapped_column(String(16), server_default="queued", nullable=False)
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    provides_asn: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    provides_country: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    networks: Mapped[int] = mapped_column(Integer, server_default=text("0"), nullable=False)
    active: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    loaded_at: Mapped[datetime] = _created()
    loaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'loading', 'ready', 'failed')", name="ck_ip_reference_status"
        ),
    )


class IpReferenceNetwork(Base):
    __tablename__ = "ip_reference_networks"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    set_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ip_reference_sets.id", ondelete="CASCADE"), nullable=False
    )
    network: Mapped[str] = mapped_column(CIDR, nullable=False)
    asn: Mapped[int | None] = mapped_column(BigInteger)
    as_org: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    country: Mapped[str] = mapped_column(String(2), server_default="", nullable=False)
    __table_args__ = (
        Index("ix_ip_reference_set", "set_id"),
        Index(
            "ix_ip_reference_network",
            "network",
            postgresql_using="gist",
            postgresql_ops={"network": "inet_ops"},
        ),
    )


class AttackSet(Base):
    """An ATT&CK STIX bundle the operator placed in the reference folder and loaded. Only IDs,
    names, tactic membership, parents and platforms are kept, in ``matrix``. Instance-wide; one
    set per domain is active."""

    __tablename__ = "attack_sets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    domain: Mapped[str] = mapped_column(String(16), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(20), server_default="", nullable=False)
    modified: Mapped[str] = mapped_column(String(40), server_default="", nullable=False)
    tactic_count: Mapped[int] = mapped_column(Integer, nullable=False)
    technique_count: Mapped[int] = mapped_column(Integer, nullable=False)
    matrix: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    active: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    loaded_at: Mapped[datetime] = _created()
    loaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("domain IN ('enterprise', 'ics', 'mobile')", name="ck_attack_domain"),
        Index("ux_attack_active_domain", "domain", unique=True, postgresql_where=text("active")),
    )


class VulnSet(Base):
    """A vulnerability data file the operator placed in the reference folder and loaded: an NVD
    CVE JSON 2.0 feed or the CISA Known Exploited Vulnerabilities catalog (ADR 0037).
    Instance-wide reference data. Cartographer never downloads one."""

    __tablename__ = "vuln_sets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(16), server_default="queued", nullable=False)
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    records: Mapped[int] = mapped_column(Integer, server_default=text("0"), nullable=False)
    data_version: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    loaded_at: Mapped[datetime] = _created()
    loaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("kind IN ('nvd', 'kev')", name="ck_vuln_set_kind"),
        CheckConstraint(
            "status IN ('queued', 'loading', 'ready', 'failed')", name="ck_vuln_set_status"
        ),
    )


class VulnCve(Base):
    __tablename__ = "vuln_cves"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    set_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vuln_sets.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    published: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    last_modified: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    summary: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    cvss_version: Mapped[str] = mapped_column(String(8), server_default="", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(16), server_default="", nullable=False)
    __table_args__ = (Index("ix_vuln_cves_cve", "cve_id"), Index("ix_vuln_cves_set", "set_id"))


class VulnCpeRange(Base):
    """One vulnerable CPE match criterion of a CVE: a product and the versions affected."""

    __tablename__ = "vuln_cpe_ranges"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    set_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vuln_sets.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    part: Mapped[str] = mapped_column(String(1), nullable=False)
    vendor: Mapped[str] = mapped_column(String(100), nullable=False)
    product: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    version_update: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    start_including: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    start_excluding: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    end_including: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    end_excluding: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    # The CVE's configuration also needs another condition (an AND with a platform or a
    # second product), which Cartographer does not check.
    conditional: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    __table_args__ = (
        Index("ix_vuln_cpe_product", "vendor", "product"),
        Index("ix_vuln_cpe_ranges_set", "set_id"),
    )


class VulnKev(Base):
    """An entry of the CISA Known Exploited Vulnerabilities catalog (CC0-1.0)."""

    __tablename__ = "vuln_kev"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    set_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vuln_sets.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    vendor_project: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    product: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    name: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    date_added: Mapped[str] = mapped_column(String(10), server_default="", nullable=False)
    due_date: Mapped[str] = mapped_column(String(10), server_default="", nullable=False)
    required_action: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    ransomware: Mapped[str] = mapped_column(String(16), server_default="", nullable=False)
    __table_args__ = (Index("ix_vuln_kev_cve", "cve_id"), Index("ix_vuln_kev_set", "set_id"))


# --- audit ----------------------------------------------------------------------------------


class Hunt(Base):
    """A hunt notebook: a hypothesis, the views and notes an analyst gathered while testing it,
    and their conclusion. Everything in it is an analyst assertion."""

    __tablename__ = "hunts"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    techniques: Mapped[list[str]] = mapped_column(JSONB, server_default="[]", nullable=False)
    status: Mapped[str] = mapped_column(String(16), server_default="open", nullable=False)
    outcome: Mapped[str | None] = mapped_column(String(32))
    conclusion: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    concluded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    concluded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(server_default=text("1"), nullable=False)
    __table_args__ = (Index("ix_hunt_ws", "workspace_id", "status", "created_at"),)


class HuntEntry(Base):
    """A note, or a hunting view saved with the rows it showed when it was saved. Entries are
    never edited; a wrong one is retracted with a reason and stays visible."""

    __tablename__ = "hunt_entries"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    body: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    view: Mapped[str | None] = mapped_column(String(16))
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(JSONB, server_default="[]", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    retracted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retracted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    retract_reason: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    __table_args__ = (Index("ix_hunt_entry_hunt", "hunt_id", "created_at"),)


class DiscoveryScope(Base):
    """A range a workspace administrator has authorized for active discovery ("allow"), or one
    that must never be scanned ("exclude"). Scan targets must fall inside an allow range;
    exclusions are added to every job."""

    __tablename__ = "discovery_scopes"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    cidr: Mapped[str] = mapped_column(String(50), nullable=False)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    label: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint("kind IN ('allow', 'exclude')", name="ck_discovery_scope_kind"),
        UniqueConstraint("workspace_id", "cidr", "kind", name="uq_discovery_scope"),
    )


class ScanJob(Base):
    """One authorized Nmap run. Its XML output becomes an evidence item and is parsed like an
    uploaded scan, so what it finds goes to Review as observations."""

    __tablename__ = "scan_jobs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    profile: Mapped[str] = mapped_column(String(32), nullable=False)
    targets: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    exclusions: Mapped[list[str]] = mapped_column(JSONB, server_default="[]", nullable=False)
    ports: Mapped[str] = mapped_column(String(600), server_default="", nullable=False)
    max_rate: Mapped[int] = mapped_column(Integer, nullable=False)
    host_timeout: Mapped[int] = mapped_column(Integer, nullable=False)
    address_count: Mapped[int] = mapped_column(Integer, nullable=False)
    authorization: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), server_default="queued", nullable=False)
    cancel_requested: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    requested_at: Mapped[datetime] = _created()
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="SET NULL")
    )
    import_job_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="SET NULL")
    )
    # SHA-256 of the one-time token the worker uses to hand the result to the API.
    result_token_hash: Mapped[str | None] = mapped_column(String(64))
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
            name="ck_scan_job_status",
        ),
        Index("ix_scan_job_ws", "workspace_id", "requested_at"),
    )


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
    "evidence_items",
    "upload_sessions",
    "import_jobs",
    "host_observations",
    "service_observations",
    "conversations",
    "protocol_events",
    "import_profiles",
    "resolution_actions",
    "resolution_decisions",
    "ingest_sources",
    "folder_source_files",
    "endpoint_events",
    "asset_notes",
    "asset_note_revisions",
    "baselines",
    "baseline_entries",
    "baseline_suppressions",
)


class AiSettings(Base):
    """The one AI provider an administrator set up (ADR 0015). A single row (id 1).

    The API key is not here: the operator gives it to the AI relay container, so it never sits
    in the database or its backups.
    """

    __tablename__ = "ai_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(server_default=text("false"), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), server_default="", nullable=False)
    model: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    # "local": inside the network (Ollama, vLLM...). "remote": a provider outside it.
    location: Mapped[str] = mapped_column(String(8), server_default="local", nullable=False)
    remote_acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    remote_acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    max_output_tokens: Mapped[int] = mapped_column(
        Integer, server_default=text("700"), nullable=False
    )
    temperature: Mapped[float] = mapped_column(Float, server_default=text("0.2"), nullable=False)
    # The model's context window in tokens, as the model server is set up to use it. Map
    # proposals size their parts and answers from it (ADR 0034).
    context_window: Mapped[int] = mapped_column(
        Integer, server_default=text("16384"), nullable=False
    )
    # Send a JSON schema (response_format) with structured requests. Off for servers that
    # reject it; the schema is then described in the request instead.
    structured_output: Mapped[bool] = mapped_column(server_default=text("true"), nullable=False)
    updated_at: Mapped[datetime] = _created()
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_ai_settings_single"),
        CheckConstraint(
            "context_window BETWEEN 8192 AND 1048576", name="ck_ai_settings_context_window"
        ),
        CheckConstraint("location IN ('local', 'remote')", name="ck_ai_settings_location"),
    )


class AiRequest(Base):
    """One call to the language model: what was sent, what came back, who asked and where it
    went. Kept as the AI call log; rows are never deleted by the application."""

    __tablename__ = "ai_requests"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    feature: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    requested_at: Mapped[datetime] = _created()
    status: Mapped[str] = mapped_column(String(16), server_default="queued", nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    location: Mapped[str] = mapped_column(String(8), nullable=False)
    # Exactly what was sent to the model, so the log shows what left Cartographer.
    system_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    input_text: Mapped[str] = mapped_column(Text, nullable=False)
    input_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    output_text: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    response_model: Mapped[str] = mapped_column(String(200), server_default="", nullable=False)
    finish_reason: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer)
    completion_tokens: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed')", name="ck_ai_request_status"
        ),
        Index("ix_ai_request_ws", "workspace_id", "requested_at"),
        Index("ix_ai_request_subject", "workspace_id", "subject_id"),
    )


class AiMapRun(Base):
    """One request for AI proposals about a map's structure (ADR 0034). The records sent are
    split into chunks, each one AI request. `handles` maps the short names the model sees (S1,
    A3) to records; `facts` holds every numbered fact with the handles it mentions, so the
    answer's citations can be checked."""

    __tablename__ = "ai_map_runs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    map_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("topology_maps.id", ondelete="SET NULL")
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    handles: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    facts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    # [{"request_id", "facts": [...], "entities": [...], "assets": [...], "segments": [...]}]
    chunks: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (Index("ix_ai_map_run_ws", "workspace_id", "created_at"),)


class AiMapSuggestion(Base):
    """One AI-suggested change to the map: a segment's name and role, an asset's role, a group
    of assets, or a relationship. Never applied by itself. An analyst accepts it (the change is
    then made as their decision, citing this row) or rejects it. Suggestions that failed the
    checks are kept as "discarded" with the reason, so the analyst can see what was dropped."""

    __tablename__ = "ai_map_suggestions"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ai_map_runs.id", ondelete="CASCADE"), nullable=False
    )
    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ai_requests.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    segment_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("segments.id", ondelete="CASCADE")
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    source_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE")
    )
    target_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE")
    )
    member_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), server_default="{}", nullable=False
    )
    # name, role, asset_type, rel_type, protocol, port, reason: plain text from the model,
    # cleaned and cut to length.
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), server_default="", nullable=False)
    fact_ids: Mapped[list[str]] = mapped_column(
        ARRAY(String(8)), server_default="{}", nullable=False
    )
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    problem: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    applied: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    review_note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        CheckConstraint(
            "kind IN ('segment', 'asset', 'group', 'relationship')", name="ck_ai_map_kind"
        ),
        CheckConstraint(
            "state IN ('pending', 'accepted', 'rejected', 'discarded', 'superseded')",
            name="ck_ai_map_state",
        ),
        Index("ix_ai_map_suggestion_run", "run_id"),
        Index("ix_ai_map_suggestion_ws", "workspace_id", "state"),
    )


class BlastAssessment(Base):
    """Lateral movement paths worked out from a blast radius at one moment (ADR 0036): the
    starting assets, the window, the paths with their techniques, evidence and rule confidence,
    and, when asked, the facts sent to the model and its checked answer. A snapshot, so what an
    analyst reviewed stays readable after new records arrive."""

    __tablename__ = "blast_assessments"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    seeds: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), nullable=False)
    depth: Mapped[int] = mapped_column(Integer, nullable=False)
    days: Mapped[int] = mapped_column(Integer, nullable=False)
    kinds: Mapped[list[str]] = mapped_column(ARRAY(String(16)), nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Reached assets with name, type, criticality, assessment state and hop, by id.
    assets: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    paths: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    notes: Mapped[list[str]] = mapped_column(JSONB, server_default="[]", nullable=False)
    facts: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, server_default="[]", nullable=False)
    request_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ai_requests.id", ondelete="SET NULL")
    )
    # {"paths": {key: {...}}, "summary": {...} | null, "discarded": [...], "problem": ""}
    ai_result: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default="{}", nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    __table_args__ = (
        CheckConstraint("depth BETWEEN 1 AND 3", name="ck_blast_assessment_depth"),
        CheckConstraint("days BETWEEN 1 AND 92", name="ck_blast_assessment_days"),
        Index("ix_blast_assessment_ws", "workspace_id", "created_at"),
    )


class BlastPathReview(Base):
    """An analyst's decision on one path of an assessment. Accepting saves the path as an
    adversary path with status "hypothesis"; rejecting keeps the note."""

    __tablename__ = "blast_path_reviews"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    assessment_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("blast_assessments.id", ondelete="CASCADE"), nullable=False
    )
    path_key: Mapped[str] = mapped_column(String(8), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    adversary_path_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("adversary_paths.id", ondelete="SET NULL")
    )
    note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    reviewed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    __table_args__ = (
        CheckConstraint("state IN ('accepted', 'rejected')", name="ck_blast_review_state"),
        CheckConstraint("length(note) <= 2000", name="ck_blast_review_note"),
        UniqueConstraint("assessment_id", "path_key", name="uq_blast_review_path"),
        Index("ix_blast_review_ws", "workspace_id"),
    )


# --- map overlays: analyst drawings and adversary paths ------------------------------------


class MapAnnotation(Base):
    """A shape, label or note an analyst drew on one map. An analyst assertion, never an
    observation; it is drawn in map coordinates and is not tied to any entity record."""

    __tablename__ = "map_annotations"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    map_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("topology_maps.id", ondelete="CASCADE"), nullable=False
    )
    layer: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    # {"x", "y", "w", "h"} in map coordinates, plus "points" (relative to x, y) for arrows and
    # freehand strokes. Validated by the API.
    geometry: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    color: Mapped[str] = mapped_column(String(16), nullable=False)
    body: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "kind IN ('rect', 'ellipse', 'text', 'note', 'arrow', 'freehand')",
            name="ck_annotation_kind",
        ),
        CheckConstraint("length(body) <= 2000", name="ck_annotation_body"),
        Index("ix_annotation_map", "map_id", "created_at"),
    )


class PathStatus(enum.StrEnum):
    HYPOTHESIS = "hypothesis"
    SUPPORTED = "supported"
    CONFIRMED = "confirmed"
    DISPROVEN = "disproven"


class AdversaryPath(Base):
    """An analyst's account of how an adversary moved, hop by hop. An analyst assertion kept in
    its own layer: a path is not proof of movement, and its status says how far it is backed."""

    __tablename__ = "adversary_paths"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    status: Mapped[PathStatus] = mapped_column(
        _enum(PathStatus, "path_status"), server_default="hypothesis", nullable=False
    )
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "confidence"), server_default="unknown", nullable=False
    )
    color: Mapped[str] = mapped_column(String(16), server_default="danger", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (Index("ix_path_ws", "workspace_id", "created_at"),)


class AdversaryPathHop(Base):
    """One step of an adversary path: from one asset to another, optionally with a time, an
    ATT&CK technique and the evidence the analyst relied on."""

    __tablename__ = "adversary_path_hops"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    path_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("adversary_paths.id", ondelete="CASCADE"), nullable=False
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    source_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    target_asset_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    technique: Mapped[str] = mapped_column(String(16), server_default="", nullable=False)
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification: Mapped[Verification] = mapped_column(
        _enum(Verification, "verification"), server_default="asserted", nullable=False
    )
    note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    evidence_ids: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), nullable=False
    )
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "technique = '' OR technique ~ '^T[0-9]{4}(\\.[0-9]{3})?$'", name="ck_hop_technique"
        ),
        CheckConstraint("length(note) <= 5000", name="ck_hop_note"),
        Index("ix_hop_path", "path_id", "seq"),
        Index("ix_hop_source", "source_asset_id"),
        Index("ix_hop_target", "target_asset_id"),
    )


# --- investigation core: findings, hypotheses, indicators (M7) -----------------------------

FINDING_SEVERITIES = ("informational", "low", "medium", "high", "critical")
FINDING_VERIFICATION = ("observed", "inferred", "suspected", "confirmed", "disproven", "unresolved")
REVIEW_STATES = ("draft", "in_review", "approved", "changes_requested")
HYPOTHESIS_STATES = ("open", "supported", "refuted", "inconclusive", "converted")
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
LINK_TARGETS = (
    "asset",
    "evidence",
    "indicator",
    "path",
    "hypothesis",
    "finding",
    "relationship",
)
LINK_ROLES = ("affected", "supporting", "contradicting", "related")


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


class Finding(Base):
    """An analytical conclusion. Severity, confidence and verification are kept apart, and a
    finding is confirmed only with linked evidence (or a written exception) after review."""

    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), server_default="medium", nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "confidence"), server_default="unknown", nullable=False
    )
    verification: Mapped[str] = mapped_column(
        String(16), server_default="suspected", nullable=False
    )
    review_status: Mapped[str] = mapped_column(String(20), server_default="draft", nullable=False)
    techniques: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), nullable=False
    )
    impact: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    evidence_exception: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(_in("severity", FINDING_SEVERITIES), name="ck_finding_severity"),
        CheckConstraint(_in("verification", FINDING_VERIFICATION), name="ck_finding_verification"),
        CheckConstraint(_in("review_status", REVIEW_STATES), name="ck_finding_review"),
        CheckConstraint(
            "verification <> 'confirmed' OR review_status = 'approved'",
            name="ck_finding_confirmed_reviewed",
        ),
        Index("ix_finding_ws", "workspace_id", "created_at"),
    )


class Hypothesis(Base):
    """A statement under test, with what would support or refute it. Not a finding."""

    __tablename__ = "hypotheses"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), server_default="open", nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "confidence"), server_default="unknown", nullable=False
    )
    techniques: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), nullable=False
    )
    needed_collection: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    conclusion: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    converted_finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(_in("status", HYPOTHESIS_STATES), name="ck_hypothesis_status"),
        CheckConstraint("length(statement) BETWEEN 1 AND 5000", name="ck_hypothesis_statement"),
        Index("ix_hypothesis_ws", "workspace_id", "created_at"),
    )


class Indicator(Base):
    """An indicator value with its disposition. A match against stored records is a lead, not
    a confirmed compromise."""

    __tablename__ = "indicators"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(String(2000), nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    disposition: Mapped[str] = mapped_column(String(16), server_default="unknown", nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        _enum(Confidence, "confidence"), server_default="unknown", nullable=False
    )
    severity: Mapped[str] = mapped_column(String(16), server_default="medium", nullable=False)
    source: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    tags: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(_in("type", INDICATOR_TYPES), name="ck_indicator_type"),
        CheckConstraint(_in("disposition", DISPOSITIONS), name="ck_indicator_disposition"),
        CheckConstraint(_in("severity", FINDING_SEVERITIES), name="ck_indicator_severity"),
        UniqueConstraint("workspace_id", "type", "value", name="uq_indicator_value"),
        Index("ix_indicator_ws", "workspace_id", "type"),
    )


class InvestigationLink(Base):
    """A typed link from a finding or hypothesis to something it is about or rests on."""

    __tablename__ = "investigation_links"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_type: Mapped[str] = mapped_column(String(16), nullable=False)
    source_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    __table_args__ = (
        CheckConstraint(_in("source_type", LINK_SOURCES), name="ck_link_source"),
        CheckConstraint(_in("target_type", LINK_TARGETS), name="ck_link_target"),
        CheckConstraint(_in("role", LINK_ROLES), name="ck_link_role"),
        UniqueConstraint(
            "source_type", "source_id", "target_type", "target_id", "role", name="uq_link"
        ),
        Index("ix_link_source", "source_type", "source_id"),
        Index("ix_link_target", "target_type", "target_id"),
    )


class SigmaRule(Base):
    """A detection rule an analyst added in Sigma format (ADR 0025). The YAML is kept as written
    and compiled again each time it runs; the columns beside it are read from the YAML when it
    is saved, for listing and coverage."""

    __tablename__ = "sigma_rules"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    rule_uid: Mapped[str] = mapped_column(String(64), server_default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    author: Mapped[str] = mapped_column(String(300), server_default="", nullable=False)
    sigma_status: Mapped[str] = mapped_column(String(32), server_default="", nullable=False)
    sigma_level: Mapped[str] = mapped_column(String(16), nullable=False)
    level: Mapped[str] = mapped_column(String(8), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    techniques: Mapped[list[str]] = mapped_column(
        ARRAY(String(16)), server_default="{}", nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"), nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint("level IN ('low', 'medium', 'high')", name="ck_sigma_level"),
        UniqueConstraint("workspace_id", "sha256", name="uq_sigma_source"),
        Index("ix_sigma_ws", "workspace_id", "enabled"),
    )


class IdentityObject(Base):
    """A user, group, computer or domain read from directory collector output (BloodHound).
    It records what the directory said at collection time, with the evidence it came from."""

    __tablename__ = "identity_objects"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    sid: Mapped[str] = mapped_column(String(200), nullable=False)
    object_type: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    domain: Mapped[str] = mapped_column(String(253), server_default="", nullable=False)
    sam: Mapped[str] = mapped_column(String(256), server_default="", nullable=False)
    enabled: Mapped[bool | None] = mapped_column(Boolean)
    admin_count: Mapped[bool | None] = mapped_column(Boolean)
    __table_args__ = (
        CheckConstraint(
            "object_type IN ('user', 'group', 'computer', 'domain')", name="ck_identity_type"
        ),
        Index("ix_identity_ws_sid", "workspace_id", "sid"),
        Index("ix_identity_ev", "evidence_id"),
    )


class IdentityEdge(Base):
    """Potential access from directory collector output: group membership, local admin,
    remote desktop, PowerShell remoting and DCOM rights, and collector-seen sessions."""

    __tablename__ = "identity_edges"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("import_jobs.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    source_sid: Mapped[str] = mapped_column(String(200), nullable=False)
    target_sid: Mapped[str] = mapped_column(String(200), nullable=False)
    __table_args__ = (
        CheckConstraint(
            "kind IN ('MemberOf', 'AdminTo', 'CanRDP', 'CanPSRemote', 'ExecuteDCOM', 'HasSession')",
            name="ck_identity_edge_kind",
        ),
        Index("ix_identity_edge_ws_src", "workspace_id", "source_sid"),
        Index("ix_identity_edge_ws_tgt", "workspace_id", "target_sid"),
        Index("ix_identity_edge_ev", "evidence_id"),
    )


REPORT_TEMPLATES = ("executive", "technical")


class Report(Base):
    """A report an analyst composes from the workspace (ADR 0027). Only the analyst's own text
    and the scope are stored; findings, indicators and the rest are read fresh when the report
    is opened or exported, so the report never holds a stale copy."""

    __tablename__ = "reports"
    id: Mapped[uuid.UUID] = _uuid_pk()
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    template: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    recommendations: Mapped[str] = mapped_column(Text, server_default="", nullable=False)
    # Empty means every finding that is not disproven.
    finding_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), server_default="{}", nullable=False
    )
    map_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("topology_maps.id", ondelete="SET NULL")
    )
    days: Mapped[int] = mapped_column(Integer, server_default=text("30"), nullable=False)
    created_at: Mapped[datetime] = _created()
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    version: Mapped[int] = mapped_column(Integer, server_default=text("1"), nullable=False)
    __table_args__ = (
        CheckConstraint(_in("template", REPORT_TEMPLATES), name="ck_report_template"),
        CheckConstraint("days BETWEEN 1 AND 92", name="ck_report_days"),
        Index("ix_report_ws", "workspace_id", "created_at"),
    )
