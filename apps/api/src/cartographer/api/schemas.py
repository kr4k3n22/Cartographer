"""Request and response models for the v1 API."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from cartographer.core.models import (
    AssessmentState,
    BaselineStatus,
    Confidence,
    Criticality,
    Direction,
    EvidenceFormat,
    IdentifierKind,
    IngestKind,
    InvestigationStatus,
    JobStatus,
    LifecycleState,
    PathStatus,
    ResolutionKind,
    ReviewState,
    SegmentKind,
    SourceKind,
    Verification,
    WorkspaceRole,
)

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
LongName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
Text = Annotated[str, StringConstraints(max_length=20000)]
Slug = Annotated[
    str,
    StringConstraints(strip_whitespace=True, to_lower=True, pattern=r"^[a-z0-9][a-z0-9_\-]{0,63}$"),
]
Username = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, pattern=r"^[a-z0-9][a-z0-9._\-]{1,63}$"
    ),
]
Tag = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class Model(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")


# --- auth and users -------------------------------------------------------------------------


class SetupStatus(Model):
    setup_required: bool


class SetupRequest(Model):
    token: str = Field(min_length=10, max_length=200)
    username: Username
    display_name: Name
    password: str = Field(min_length=1, max_length=1024)


class LoginRequest(Model):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class PasswordChange(Model):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class UserOut(Model):
    id: uuid.UUID
    username: str
    display_name: str
    is_system_admin: bool
    is_active: bool
    is_service: bool = False
    time_zone: str = ""
    created_at: datetime


# An IANA zone name such as "UTC", "America/New_York" or "America/Argentina/Buenos_Aires".
# Only the shape is checked here: browsers and the server's tz database disagree on some older
# alias names, and the zone is used only by the web UI, which falls back to the browser's zone
# when it does not know a name.
TimeZoneName = Annotated[
    str, Field(max_length=64, pattern=r"^(|UTC|[A-Z][A-Za-z_]+(/[A-Za-z0-9_+\-]+){1,2})$")
]


class PreferencesUpdate(Model):
    time_zone: TimeZoneName


class Me(Model):
    user: UserOut
    csrf_token: str


class UserCreate(Model):
    username: Username
    display_name: Name
    password: str = Field(min_length=1, max_length=1024)
    is_system_admin: bool = False


class UserUpdate(Model):
    display_name: Name | None = None
    is_system_admin: bool | None = None
    is_active: bool | None = None


class PasswordReset(Model):
    new_password: str = Field(min_length=1, max_length=1024)


class UserDirectoryEntry(Model):
    id: uuid.UUID
    username: str
    display_name: str


# --- workspaces -----------------------------------------------------------------------------


class WorkspaceCreate(Model):
    name: Name
    description: Text = ""
    organization: Annotated[str, StringConstraints(max_length=200)] = ""
    environment: Annotated[str, StringConstraints(max_length=100)] = ""
    handling_marking: Annotated[str, StringConstraints(max_length=200)] = ""


class WorkspaceUpdate(Model):
    version: int
    name: Name | None = None
    description: Text | None = None
    organization: Annotated[str, StringConstraints(max_length=200)] | None = None
    environment: Annotated[str, StringConstraints(max_length=100)] | None = None
    handling_marking: Annotated[str, StringConstraints(max_length=200)] | None = None
    status: Annotated[str, StringConstraints(pattern=r"^(active|archived)$")] | None = None
    auto_map: bool | None = None


class WorkspaceOut(Model):
    id: uuid.UUID
    name: str
    description: str
    organization: str
    environment: str
    handling_marking: str
    status: str
    version: int
    created_at: datetime
    updated_at: datetime
    ai_enabled: bool = False
    auto_map: bool = True
    role: WorkspaceRole | None = None


class MemberOut(Model):
    user_id: uuid.UUID
    username: str
    display_name: str
    role: WorkspaceRole
    is_service: bool = False
    can_scan: bool = False


class MemberSet(Model):
    role: WorkspaceRole


class MemberScanning(Model):
    allowed: bool


class InvestigationCreate(Model):
    title: LongName
    description: Text = ""
    scope: Text = ""


class InvestigationUpdate(Model):
    version: int
    title: LongName | None = None
    description: Text | None = None
    scope: Text | None = None
    status: InvestigationStatus | None = None


class InvestigationOut(Model):
    id: uuid.UUID
    workspace_id: uuid.UUID
    title: str
    description: str
    scope: str
    status: InvestigationStatus
    version: int
    created_at: datetime
    updated_at: datetime


# --- segments -------------------------------------------------------------------------------


PurdueLevel = Literal["0", "1", "2", "3", "3.5", "4", "5"]


class SegmentCreate(Model):
    kind: SegmentKind
    name: Name
    cidr: str | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    purdue_level: PurdueLevel | None = None
    parent_id: uuid.UUID | None = None
    description: Text = ""


class SegmentUpdate(Model):
    version: int
    kind: SegmentKind | None = None
    name: Name | None = None
    cidr: str | None = None
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    purdue_level: PurdueLevel | None = None
    parent_id: uuid.UUID | None = None
    description: Text | None = None


class SegmentOut(Model):
    id: uuid.UUID
    kind: SegmentKind
    name: str
    cidr: str | None
    vlan_id: int | None
    purdue_level: str | None = None
    parent_id: uuid.UUID | None
    description: str
    source_kind: SourceKind
    version: int

    @field_validator("cidr", mode="before")
    @classmethod
    def _cidr_str(cls, v: Any) -> str | None:
        return None if v is None else str(v)


# --- assets ---------------------------------------------------------------------------------


class IdentifierIn(Model):
    kind: IdentifierKind
    value: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    valid_from: datetime | None = None
    valid_to: datetime | None = None


class IdentifierOut(Model):
    id: uuid.UUID
    kind: IdentifierKind
    value: str
    valid_from: datetime | None
    valid_to: datetime | None
    source_kind: SourceKind
    source_ref: str
    created_at: datetime


class AssetCreate(Model):
    name: LongName
    asset_type: Slug
    description: Text = ""
    assessment_state: AssessmentState = AssessmentState.UNASSESSED
    lifecycle_state: LifecycleState = LifecycleState.UNKNOWN
    criticality: Criticality = Criticality.UNKNOWN
    tags: list[Tag] = Field(default_factory=list, max_length=50)
    custom_fields: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    identifiers: list[IdentifierIn] = Field(default_factory=list, max_length=200)
    segment_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)


class AssetUpdate(Model):
    version: int
    name: LongName | None = None
    asset_type: Slug | None = None
    description: Text | None = None
    assessment_state: AssessmentState | None = None
    lifecycle_state: LifecycleState | None = None
    criticality: Criticality | None = None
    tags: list[Tag] | None = Field(default=None, max_length=50)
    custom_fields: dict[str, str | int | float | bool | None] | None = None
    segment_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)


class DeviceBrief(Model):
    """The newest device identification of an asset, for lists and the map. Inferred by
    rules from stored records (ADR 0033), never an analyst's statement."""

    label: str
    device_class: str
    os: str
    os_version: str
    vendor: str
    model: str
    confidence: float
    level: str
    state: str
    identified_at: datetime
    inferred: bool = True


class AssetSummary(Model):
    id: uuid.UUID
    name: str
    asset_type: str
    assessment_state: AssessmentState
    lifecycle_state: LifecycleState
    criticality: Criticality
    tags: list[str]
    source_kind: SourceKind
    version: int
    updated_at: datetime
    primary_ip: str | None = None
    segment_ids: list[uuid.UUID] = Field(default_factory=list)
    device: DeviceBrief | None = None


class AssetOut(AssetSummary):
    description: str
    custom_fields: dict[str, Any]
    identifiers: list[IdentifierOut]
    created_at: datetime
    created_by: uuid.UUID
    updated_by: uuid.UUID


class DuplicateWarning(Model):
    asset_id: uuid.UUID
    asset_name: str
    reason: str


class AssetCreated(Model):
    asset: AssetOut
    duplicate_warnings: list[DuplicateWarning]


class Page[T](Model):
    items: list[T]
    total: int
    offset: int
    limit: int


# --- relationships --------------------------------------------------------------------------


class RelationshipCreate(Model):
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    rel_type: Slug
    direction: Direction = Direction.DIRECTED
    label: Annotated[str, StringConstraints(max_length=200)] = ""
    protocol: Annotated[str, StringConstraints(max_length=32)] = ""
    port: int | None = Field(default=None, ge=0, le=65535)
    description: Text = ""
    confidence: Confidence = Confidence.UNKNOWN
    verification: Verification = Verification.ASSERTED


class RelationshipUpdate(Model):
    version: int
    rel_type: Slug | None = None
    direction: Direction | None = None
    label: Annotated[str, StringConstraints(max_length=200)] | None = None
    protocol: Annotated[str, StringConstraints(max_length=32)] | None = None
    port: int | None = Field(default=None, ge=0, le=65535)
    description: Text | None = None
    confidence: Confidence | None = None
    verification: Verification | None = None


class RelationshipOut(Model):
    id: uuid.UUID
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    rel_type: str
    direction: Direction
    label: str
    protocol: str
    port: int | None
    description: str
    confidence: Confidence
    verification: Verification
    source_kind: SourceKind
    version: int
    created_at: datetime
    updated_at: datetime
    created_by: uuid.UUID


# --- maps -----------------------------------------------------------------------------------


class MapCreate(Model):
    name: Name
    description: Text = ""


class MapUpdate(Model):
    version: int
    name: Name | None = None
    description: Text | None = None


class MapOut(Model):
    id: uuid.UUID
    name: str
    description: str
    auto_built: bool = False
    version: int
    updated_at: datetime


class MapNodeIn(Model):
    asset_id: uuid.UUID | None = None
    segment_id: uuid.UUID | None = None
    x: float = Field(ge=-1e6, le=1e6)
    y: float = Field(ge=-1e6, le=1e6)
    width: float | None = Field(default=None, gt=0, le=1e5)
    height: float | None = Field(default=None, gt=0, le=1e5)


class MapNodeOut(Model):
    id: uuid.UUID
    asset_id: uuid.UUID | None
    segment_id: uuid.UUID | None
    x: float
    y: float
    width: float | None
    height: float | None


class LayoutUpdate(Model):
    upsert: list[MapNodeIn] = Field(default_factory=list, max_length=5000)
    remove_asset_ids: list[uuid.UUID] = Field(default_factory=list, max_length=5000)
    remove_segment_ids: list[uuid.UUID] = Field(default_factory=list, max_length=5000)


class MapDetail(Model):
    map: MapOut
    nodes: list[MapNodeOut]
    assets: list[AssetSummary]
    segments: list[SegmentOut]
    relationships: list[RelationshipOut]


# --- search, import, audit ------------------------------------------------------------------


class SearchHit(Model):
    kind: str
    id: uuid.UUID
    label: str
    detail: str


class CsvImportRequest(Model):
    csv_text: str = Field(max_length=5_000_000)
    dry_run: bool = True


class CsvRowResult(Model):
    row: int
    status: str  # "ok", "warning", "error"
    name: str
    messages: list[str]
    asset_id: uuid.UUID | None = None


class CsvImportResult(Model):
    dry_run: bool
    rows: list[CsvRowResult]
    created: int
    errors: int
    warnings: int


class AuditOut(Model):
    id: uuid.UUID
    occurred_at: datetime
    user_id: uuid.UUID | None
    username: str
    action: str
    object_type: str
    object_id: uuid.UUID | None
    prior: dict[str, Any] | None
    new: dict[str, Any] | None
    outcome: str


# --- evidence and imports (M2) --------------------------------------------------------------


class ImportJobOut(Model):
    id: uuid.UUID
    evidence_id: uuid.UUID
    parser: EvidenceFormat
    parser_version: str
    options: dict[str, Any] = {}
    status: JobStatus
    stats: dict[str, Any]
    warnings: list[str]
    error: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class EvidenceOut(Model):
    id: uuid.UUID
    filename: str
    size_bytes: int
    sha256: str
    detected_format: EvidenceFormat
    description: str
    source_description: str
    collected_at: datetime | None
    investigation_id: uuid.UUID | None
    derived_from_id: uuid.UUID | None = None
    ingest_source_id: uuid.UUID | None = None
    uploaded_at: datetime
    uploaded_by: uuid.UUID
    uploaded_by_name: str = ""
    latest_job: ImportJobOut | None = None
    pending_observations: int = 0


class EvidenceUploaded(Model):
    evidence: EvidenceOut
    duplicate: bool
    queued: bool


class EvidenceUpdate(Model):
    description: Text | None = None
    source_description: Text | None = None
    collected_at: datetime | None = None
    investigation_id: uuid.UUID | None = None
    derived_from_id: uuid.UUID | None = None


class ParseRequest(Model):
    """Optional choices when queuing an import. `profile` is a built-in profile id or the id
    of a saved workspace profile, and applies to flow CSV imports."""

    format: EvidenceFormat | None = None
    profile: Annotated[str, StringConstraints(max_length=64)] | None = None


class ServiceObservationOut(Model):
    id: uuid.UUID
    host_observation_id: uuid.UUID
    evidence_id: uuid.UUID
    asset_id: uuid.UUID | None
    observed_at: datetime | None
    protocol: str
    port: int
    state: str
    service_name: str
    product: str
    version: str
    extra_info: str
    method: str


class HostObservationOut(Model):
    id: uuid.UUID
    evidence_id: uuid.UUID
    evidence_filename: str = ""
    job_id: uuid.UUID
    source_kind: SourceKind
    observed_at: datetime | None
    label: str
    data: dict[str, Any]
    suggested_asset_id: uuid.UUID | None
    suggested_asset_name: str = ""
    suggestion_reason: str
    review_state: ReviewState
    asset_id: uuid.UUID | None
    reviewed_at: datetime | None
    services: list[ServiceObservationOut] = Field(default_factory=list)


class ObservationReview(Model):
    """accept_new creates an asset; link attaches to an existing one; reject keeps it out."""

    action: Annotated[str, StringConstraints(pattern="^(accept_new|link|reject)$")]
    asset_id: uuid.UUID | None = None
    name: LongName | None = None
    asset_type: Slug | None = None


class BulkReview(Model):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=1000)
    action: Annotated[str, StringConstraints(pattern="^(accept_new|accept_suggested|reject)$")]


class BulkReviewResult(Model):
    accepted: int
    linked: int
    rejected: int
    skipped: int


class UploadStart(Model):
    filename: Annotated[str, StringConstraints(min_length=1, max_length=1000)]
    size: int = Field(gt=0)
    description: Text = ""
    source_description: Text = ""
    collected_at: datetime | None = None
    investigation_id: uuid.UUID | None = None


class UploadSessionOut(Model):
    id: uuid.UUID
    filename: str
    declared_size: int
    received: int
    chunk_size: int


# --- packet captures ------------------------------------------------------------------------


class ConversationOut(Model):
    id: uuid.UUID
    evidence_id: uuid.UUID
    uid: str
    ts: datetime
    duration: float | None
    proto: str
    service: str
    orig_h: str
    orig_p: int
    resp_h: str
    resp_p: int
    orig_bytes: int | None
    resp_bytes: int | None
    orig_pkts: int | None
    resp_pkts: int | None
    conn_state: str
    history: str
    orig_l2: str
    resp_l2: str
    record_count: int = 1
    last_ts: datetime | None = None
    # Set on an endpoint (Sysmon) record matched to the network sensor's record (ADR 0031).
    matched_conversation_id: uuid.UUID | None = None
    match_delta_ms: int | None = None


class ProtocolEventOut(Model):
    id: uuid.UUID
    evidence_id: uuid.UUID
    uid: str
    ts: datetime
    protocol: str
    orig_h: str
    resp_h: str
    resp_p: int | None
    summary: str
    detail: dict[str, Any]


class EndpointEventOut(Model):
    id: uuid.UUID
    evidence_id: uuid.UUID
    ts: datetime
    computer: str
    event_id: int
    kind: str
    process_guid: str
    parent_process_guid: str
    image: str
    command_line: str
    parent_image: str
    parent_command_line: str
    user_name: str
    target: str
    granted_access: str
    hashes: str
    orig_h: str
    orig_p: int | None
    resp_h: str
    resp_p: int | None
    proto: str
    extra: dict[str, Any]


class PacketReference(Model):
    """Where the packets behind a conversation are in the original capture file."""

    evidence_id: uuid.UUID
    filename: str
    sha256: str
    is_capture: bool = True
    bpf_filter: str
    display_filter: str
    start: datetime
    end: datetime


class MatchedEndpoint(Model):
    """The endpoint's record of the same connection, linked by ADR 0031's rule. Inferred: the
    two records agree on protocol, addresses and ports and start within a few seconds, and no
    other record fits either of them."""

    basis: Literal["inferred"] = "inferred"
    rule: str
    conversation_id: uuid.UUID
    evidence_id: uuid.UUID
    delta_ms: int | None
    computer: str = ""
    image: str = ""
    user_name: str = ""
    process_guid: str = ""
    command_line: str = ""


class ConversationDetail(Model):
    conversation: ConversationOut
    events: list[ProtocolEventOut]
    packets: PacketReference
    # On a sensor record: the endpoint records matched to it, with the process behind them.
    # On an endpoint record: the sensor record it was matched to is in
    # conversation.matched_conversation_id, and its own process is listed here.
    endpoints: list[MatchedEndpoint] = []


class Communication(Model):
    """Conversations between two addresses on one responder port, aggregated."""

    orig_h: str
    resp_h: str
    proto: str
    resp_p: int
    service: str
    conversations: int
    orig_bytes: int
    resp_bytes: int
    first_seen: datetime
    last_seen: datetime
    answered: int


class TrafficHost(Model):
    ip: str
    started: int
    answered: int
    bytes_sent: int
    bytes_received: int
    peers: int
    first_seen: datetime
    last_seen: datetime
    asset_id: uuid.UUID | None = None
    asset_name: str = ""


class TrafficSource(Model):
    """One evidence item that contributed records to a traffic view."""

    # None for a live source, whose batches are listed together.
    evidence_id: uuid.UUID | None
    filename: str
    format: EvidenceFormat
    records: int
    rows: int
    first_seen: datetime | None
    last_seen: datetime | None
    derived_from_id: uuid.UUID | None = None
    ingest_source_id: uuid.UUID | None = None
    batches: int = 1


class LivePair(Model):
    """Connections from one address to another in the live window, as the sources recorded
    them. ``known`` compares the pair with a chosen baseline: true when the baseline had the
    originator talk to the responder before the window, false when it did not, null when no
    baseline was chosen."""

    orig_h: str
    resp_h: str
    orig_asset_id: uuid.UUID | None
    orig_asset_name: str
    resp_asset_id: uuid.UUID | None
    resp_asset_name: str
    connections: int
    answered: int
    bytes: int
    services: list[str]
    first_seen: datetime
    last_seen: datetime
    # Connections per slice of the window, oldest first.
    activity: list[int]
    known: bool | None = None


class LiveBatch(Model):
    """One finished import in scope that brought connection records."""

    job_id: uuid.UUID
    evidence_id: uuid.UUID
    filename: str
    live_source: str
    folder: bool
    finished_at: datetime
    records: int


class LiveTraffic(Model):
    """The newest stretch of connection records. The window ends at the newest record in
    scope, which can be well before now when nothing new has arrived; ``newest_record`` and
    ``newest_batch`` say how fresh the data is."""

    now: datetime
    newest_record: datetime | None
    newest_batch: datetime | None
    window_start: datetime | None
    window_end: datetime | None
    slice_seconds: float
    pairs: list[LivePair]
    pairs_total: int
    connections: list[ConversationOut]
    connections_total: int
    batches: list[LiveBatch]
    matched_records: int
    baseline_id: uuid.UUID | None = None
    baseline_name: str = ""
    baseline_follows: bool = False


class TrafficSummary(Model):
    """Counts over the selected sources and time range. `conversations` counts source records
    (an aggregated export row counts as many records as it stands for); `rows` counts stored
    rows. Records from evidence derived from other imported evidence are left out unless that
    evidence is selected, and `excluded_records` says how many were left out."""

    conversations: int
    rows: int
    hosts: int
    bytes: int
    first_seen: datetime | None
    last_seen: datetime | None
    by_proto: dict[str, int]
    events_by_protocol: dict[str, int]
    excluded_records: int = 0
    # Endpoint (Sysmon) records left out because they were matched to the network sensor's
    # record of the same connection (ADR 0031), so the connection is counted once.
    matched_records: int = 0
    sources: list[TrafficSource] = []


class WindowSummary(Model):
    start: datetime
    end: datetime
    records: int
    pairs: int
    bytes: int
    sources: list[TrafficSource]


class PairChange(Model):
    orig_h: str
    resp_h: str
    proto: str
    resp_p: int
    service: str
    a_records: int
    b_records: int
    a_bytes: int
    b_bytes: int
    a_first: datetime | None
    a_last: datetime | None
    b_first: datetime | None
    b_last: datetime | None


class PairList(Model):
    total: int
    items: list[PairChange]


class TrafficComparison(Model):
    """Pairs (originator, responder, protocol, responder port) in two time windows. A pair not
    seen in one window was not observed by the sources covering it; that is not proof the
    communication stopped or had not started. Compare the sources of each window first."""

    a: WindowSummary
    b: WindowSummary
    new_in_b: PairList
    not_seen_in_b: PairList
    changed: PairList
    unchanged: int
    truncated: bool


# --- historical imports ---------------------------------------------------------------------

ColumnName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class ImportProfileOut(Model):
    """A column mapping for flow CSV exports. Built-in profiles have a text id and list several
    candidate column names per field; saved profiles have a UUID and one column per field."""

    id: str
    name: str
    description: str
    builtin: bool
    mapping: dict[str, list[str]]


class ImportProfileCreate(Model):
    name: Name
    description: Text = ""
    mapping: dict[Annotated[str, StringConstraints(max_length=32)], ColumnName] = Field(
        max_length=32
    )


class ImportTemplate(Model):
    id: str
    title: str
    source: str
    purpose: str
    query: str
    profile: str
    notes: str


class CsvColumns(Model):
    columns: list[str]
    detected_profile: str | None
    fields: dict[str, str]
    required: list[str]


# --- entity resolution (M4) -----------------------------------------------------------------

Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class AssetBrief(Model):
    id: uuid.UUID
    name: str
    asset_type: str
    source_kind: SourceKind
    identifier_count: int = 0
    observation_count: int = 0


class CandidateEvidence(Model):
    kind: str
    detail: str
    a_values: list[str]
    b_values: list[str]
    sources: list[str]


class DecisionOut(Model):
    id: uuid.UUID
    asset_a_id: uuid.UUID
    asset_b_id: uuid.UUID
    reason: str
    created_at: datetime
    created_by: uuid.UUID


class MergeCandidate(Model):
    asset_a: AssetBrief
    asset_b: AssetBrief
    confidence: Confidence
    ip_only: bool
    supporting: list[CandidateEvidence]
    conflicting: list[CandidateEvidence]
    rationale: str
    decision: DecisionOut | None = None


class DecisionCreate(Model):
    asset_a_id: uuid.UUID
    asset_b_id: uuid.UUID
    reason: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] = ""


class MergeRequest(Model):
    """Source is folded into target; target keeps its own attributes."""

    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    reason: Reason


class SplitRequest(Model):
    name: LongName
    asset_type: Slug | None = None
    identifier_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    host_observation_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    reason: Reason


class ResolutionActionOut(Model):
    id: uuid.UUID
    kind: ResolutionKind
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    source_name: str
    target_name: str
    reason: str
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str = ""
    undone_at: datetime | None
    undone_by: uuid.UUID | None
    # Counts of what moved, for display. The full record stays server-side.
    moved: dict[str, int] = Field(default_factory=dict)
    source_exists: bool = False
    target_exists: bool = False


class UndoResult(Model):
    action: ResolutionActionOut
    # Rows that later work had already changed, so they were left where they are.
    not_restored: dict[str, list[str]]


# --- live ingest -----------------------------------------------------------------------------


class IngestSourceCreate(Model):
    name: Name
    kind: IngestKind
    description: Text = ""


class FolderSourceCreate(Model):
    name: Name
    kind: IngestKind
    description: Text = ""
    # Relative to the mounted log folder; "" is the log folder itself.
    folder_path: Annotated[str, StringConstraints(strip_whitespace=True, max_length=900)] = ""


class FolderSourceFileOut(Model):
    rel_path: str
    size_bytes: int
    outcome: str
    note: str
    evidence_id: uuid.UUID | None
    seen_at: datetime


class LogFolders(Model):
    mounted: bool
    folders: list[str]


class IngestSourceOut(Model):
    id: uuid.UUID
    name: str
    kind: IngestKind
    description: str
    token_prefix: str | None
    folder_path: str | None = None
    last_scan_at: datetime | None = None
    last_scan_error: str = ""
    service_user_id: uuid.UUID
    created_at: datetime
    created_by: uuid.UUID
    revoked_at: datetime | None
    last_seen_at: datetime | None
    batches: int
    bytes_received: int
    pending_jobs: int = 0
    failed_jobs: int = 0
    last_error: str = ""


class IngestSourceToken(Model):
    """Returned once, when a source is created or its token replaced. Only a hash is kept."""

    source: IngestSourceOut
    token: str


class IngestBatchResult(Model):
    evidence_id: uuid.UUID
    duplicate: bool
    queued: bool


# --- analyst notes on assets ------------------------------------------------------------------

NoteBody = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=20000)]


class NoteCreate(Model):
    body: NoteBody
    pinned: bool = False


class NoteUpdate(Model):
    body: NoteBody | None = None
    pinned: bool | None = None
    version: int


class NoteOut(Model):
    """An analyst assertion: free text written by a person, shown with its author."""

    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str = ""
    body: str
    pinned: bool
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    updated_at: datetime | None
    updated_by: uuid.UUID | None
    updated_by_name: str = ""
    version: int
    revisions: int = 0
    can_edit: bool = False


class NoteRevisionOut(Model):
    version: int
    body: str
    written_at: datetime
    written_by: uuid.UUID
    written_by_name: str
    replaced_at: datetime
    replaced_by: uuid.UUID
    replaced_by_name: str


# --- baselines --------------------------------------------------------------------------------


class BaselineCreate(Model):
    name: Name
    description: Text = ""
    train_start: datetime
    # Required for a fixed baseline. A following baseline starts at train_start and reads
    # everything from there on, so its end is now (ADR 0038).
    train_end: datetime | None = None
    follows_new_data: bool = False


class BaselineChange(Model):
    """Stop or start following new data. Starting recomputes the baseline from its start."""

    follows_new_data: bool


class BaselineUpdateOut(Model):
    """One import a following baseline read, and what it changed."""

    job_id: uuid.UUID
    evidence_id: uuid.UUID
    filename: str
    live_source: str
    created_at: datetime
    added: int
    changed: int
    removed: int
    unpaired: int


class BaselineOut(Model):
    id: uuid.UUID
    name: str
    description: str
    train_start: datetime
    train_end: datetime
    status: BaselineStatus
    error: str
    stats: dict[str, Any]
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str = ""
    computed_at: datetime | None
    follows_new_data: bool = False


class BaselineEntryOut(Model):
    facet: str
    subject: str
    value: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None


class DeviationOut(Model):
    """Something in the window that the baseline did not contain. That it is new is a fact
    about the stored records; ``level`` and the peer-group note are heuristics."""

    facet: str
    subject: str
    value: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_ids: list[uuid.UUID]
    level: str
    reason: str
    peer_group: str
    group_hosts: int
    suppressed_by: uuid.UUID | None
    asset_id: uuid.UUID | None = None
    asset_name: str = ""


class DeviationPage(Model):
    baseline_id: uuid.UUID
    start: datetime
    end: datetime
    items: list[DeviationOut]
    total: int
    offset: int
    limit: int
    suppressed: int
    by_facet: dict[str, int]
    truncated_facets: list[str]
    # Facets this baseline does not have (no reference data loaded then, or an older baseline).
    skipped_facets: list[str] = []
    # The ASN or country database changed since the baseline was computed.
    reference_changed: bool = False


class BaselineComparison(Model):
    a: BaselineOut
    b: BaselineOut
    added: list[BaselineEntryOut]
    added_by_facet: dict[str, int]
    dropped: list[BaselineEntryOut]
    dropped_by_facet: dict[str, int]


class SuppressionCreate(Model):
    facet: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    subject: Annotated[str, StringConstraints(max_length=300)] = ""
    value: Annotated[str, StringConstraints(max_length=500)] = ""
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    expires_at: datetime | None = None


class SuppressionOut(Model):
    id: uuid.UUID
    facet: str
    subject: str
    value: str
    reason: str
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str = ""
    expires_at: datetime | None


class ReferenceFileOut(Model):
    name: str
    size: int
    file_format: str | None
    format_label: str


class IpReferenceSetOut(Model):
    id: uuid.UUID
    filename: str
    file_format: str
    sha256: str
    size: int
    attribution: str
    status: str
    error: str
    provides_asn: bool
    provides_country: bool
    networks: int
    active: bool
    loaded_at: datetime
    loaded_by: uuid.UUID


class IpReferenceOverview(Model):
    folder: str
    files: list[ReferenceFileOut]
    sets: list[IpReferenceSetOut]


class IpReferenceLoad(Model):
    filename: str = Field(min_length=1, max_length=255)
    attribution: str = Field(default="", max_length=2000)


class IpReferenceUpdate(Model):
    active: bool


class ProfileEntry(Model):
    subject: str
    value: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None


class ProfileFacet(Model):
    total: int
    items: list[ProfileEntry]


class AccountSeenOut(Model):
    """An account found in records tied to this device. Not a logon session."""

    account: str
    source: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    system: bool
    evidence_ids: list[uuid.UUID]
    detail: str


class BaselineRef(Model):
    id: uuid.UUID
    name: str
    train_start: datetime
    train_end: datetime


class DeviceProfile(Model):
    asset_id: uuid.UUID
    addresses: list[str]
    names: list[str]
    baseline: BaselineRef | None
    facets: dict[str, ProfileFacet]
    accounts: list[AccountSeenOut]


class SummaryValue(Model):
    value: str
    subjects: int
    count: int


class SummaryFacet(Model):
    entries: int
    subjects: int
    top: list[SummaryValue]


# --- detections -------------------------------------------------------------------------------


class DetectionRuleOut(Model):
    id: str
    title: str
    techniques: list[str]
    level: str
    needs: str
    description: str
    data_present: bool
    source: str = "builtin"
    enabled: bool = True


class DetectionHitOut(Model):
    """Records that match a rule. The match is a fact about the records; that the behaviour
    is malicious is not claimed."""

    rule: str
    title: str
    techniques: list[str]
    rule_source: str = "builtin"
    ts: datetime
    last_ts: datetime | None
    subject: str
    summary: str
    level: str
    evidence_id: uuid.UUID | None
    record_kind: str
    record_id: uuid.UUID | None
    computer: str
    address: str
    image: str
    command_line: str
    parent_image: str
    parent_command_line: str
    user_name: str
    process_guid: str
    count: int
    related: list[uuid.UUID]
    suppressed_by: uuid.UUID | None


class DetectionPage(Model):
    start: datetime
    end: datetime
    items: list[DetectionHitOut]
    total: int
    offset: int
    limit: int
    suppressed: int
    by_rule: dict[str, int]
    truncated_rules: list[str]
    failed_rules: dict[str, str] = Field(default_factory=dict)


class ProcessTree(Model):
    process: EndpointEventOut | None
    ancestors: list[EndpointEventOut]
    missing_parent: bool
    children: list[EndpointEventOut]
    activity: list[EndpointEventOut]


class RoleAssessRequest(Model):
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=5000)
    start: datetime | None = None
    end: datetime | None = None


class RoleAssessResult(Model):
    window_start: datetime
    window_end: datetime
    assessed: int
    pending: int


class RoleAssessmentOut(Model):
    """An inference, never applied without review. Scores are heuristic, not probabilities."""

    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str = ""
    window_start: datetime
    window_end: datetime
    method: str
    server_score: float
    roles: list[dict[str, Any]]
    basis: dict[str, Any]
    current_type: str
    suggested_type: str
    state: str
    review_note: str
    created_at: datetime
    created_by: uuid.UUID
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None


class DeviceIdentifyRequest(Model):
    asset_ids: list[uuid.UUID] | None = Field(default=None, max_length=5000)
    start: datetime | None = None
    end: datetime | None = None


class DeviceIdentifyResult(Model):
    window_start: datetime
    window_end: datetime
    identified: int
    pending: int


class DeviceIdentificationOut(Model):
    """An inference, never applied without review. Scores are heuristic, not probabilities."""

    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str = ""
    window_start: datetime
    window_end: datetime
    method: str
    label: str
    device_class: str
    os: str
    os_version: str
    vendor: str
    model: str
    confidence: float
    attributes: dict[str, Any]
    basis: dict[str, Any]
    current_type: str
    suggested_type: str
    state: str
    review_note: str
    created_at: datetime
    created_by: uuid.UUID
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None


class RoleDecision(Model):
    asset_type: Slug | None = None
    note: str = Field(default="", max_length=2000)


# Hunting views. Every row is a lead built from record counts, not a finding.


class HuntWho(Model):
    address: str
    asset_id: uuid.UUID | None
    asset_name: str | None
    asset_type: str | None


class HuntCounts(Model):
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    bytes: int
    evidence_ids: list[uuid.UUID]


class HuntWindow(Model):
    start: datetime
    end: datetime
    records: int
    truncated: bool


class AdminPair(HuntCounts):
    source: HuntWho
    target: HuntWho
    port: int
    protocol: str
    technique: str
    new: bool
    source_external: bool


class AdminFanOut(Model):
    source: HuntWho
    targets: int


class AdminActivity(HuntWindow):
    earlier_start: datetime
    earlier_records: int
    pairs: list[AdminPair]
    total: int
    fan_out: list[AdminFanOut]
    fan_out_at: int


class ExposedHost(HuntCounts):
    host: HuntWho
    port: int
    external_sources: int
    edge_device: bool


class EdgeOutbound(HuntCounts):
    device: HuntWho
    destination: str
    port: int


class EdgeManagement(HuntCounts):
    source: HuntWho
    device: HuntWho
    port: int


class EdgeExposure(HuntWindow):
    edge_devices: int
    exposed: list[ExposedHost]
    edge_outbound: list[EdgeOutbound]
    edge_management: list[EdgeManagement]


class RareDestination(HuntCounts):
    destination: str
    sources: list[HuntWho]
    ports: list[int]


class PeriodicFlow(HuntCounts):
    source: HuntWho
    destination: str
    port: int
    regularity: float
    median_gap_seconds: float
    gap_cv: float
    bytes_per_connection: int
    destination_sources: int


class RareAndSlow(HuntWindow):
    rare: list[RareDestination]
    rare_total: int
    periodic: list[PeriodicFlow]
    periodic_total: int
    external_destinations: int
    min_connections: int
    min_span_hours: float
    max_gap_cv: float


class CoverageRule(Model):
    id: str
    title: str
    data_present: bool
    hits: int


class CoverageView(Model):
    id: str
    title: str
    data_present: bool


class CoverageRow(Model):
    technique: str
    name: str
    tactic: str
    state: str
    rules: list[CoverageRule]
    views: list[CoverageView]


class Coverage(Model):
    start: datetime
    end: datetime
    techniques: list[CoverageRow]
    attribution: str


# Hunt notebooks. Hunts, notes and conclusions are analyst assertions; a saved view keeps the
# rows the view showed when it was saved, computed by the server from stored records.

Technique = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^T\d{4}(\.\d{3})?$")]
HuntText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=5000)]
EntryText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=20000)]


class HuntCreate(Model):
    title: Name
    hypothesis: HuntText = ""
    techniques: Annotated[list[Technique], Field(max_length=50)] = []


class HuntUpdate(Model):
    title: Name | None = None
    hypothesis: HuntText | None = None
    techniques: Annotated[list[Technique], Field(max_length=50)] | None = None
    version: int


class HuntConclude(Model):
    outcome: Annotated[str, StringConstraints(pattern="^(nothing_found|explained|escalated)$")]
    conclusion: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)
    ]
    version: int


class HuntReopen(Model):
    version: int


class HuntEntryCreate(Model):
    kind: Annotated[str, StringConstraints(pattern="^(note|view)$")]
    body: EntryText = ""
    view: (
        Annotated[str, StringConstraints(pattern="^(admin|edge|rare|periodic|coverage)$")] | None
    ) = None
    start: datetime | None = None
    end: datetime | None = None


class HuntRetract(Model):
    reason: Reason


class HuntOut(Model):
    id: uuid.UUID
    title: str
    hypothesis: str
    techniques: list[str]
    status: str
    outcome: str | None
    conclusion: str
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    updated_at: datetime | None
    updated_by_name: str
    concluded_at: datetime | None
    concluded_by_name: str
    version: int
    entries: int
    can_edit: bool


class HuntSnapshotRow(Model):
    text: str
    count: int
    evidence_ids: list[uuid.UUID]


class HuntEntryOut(Model):
    id: uuid.UUID
    kind: str
    body: str
    view: str | None
    window_start: datetime | None
    window_end: datetime | None
    snapshot_rows: list[HuntSnapshotRow]
    snapshot_total: int
    snapshot_records: int
    snapshot_truncated: bool
    evidence_ids: list[uuid.UUID]
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    retracted_at: datetime | None
    retracted_by_name: str
    retract_reason: str
    can_retract: bool


class HuntDetail(Model):
    hunt: HuntOut
    entries: list[HuntEntryOut]


# --- active discovery (M5) --------------------------------------------------------------------


class ScanProfileOut(Model):
    id: str
    label: str
    description: str
    ports: str
    needs_raw: bool
    available: bool


class ScannerState(Model):
    reachable: bool
    error: str = ""
    nmap_version: str = ""
    allowed: list[str] = []
    raw: bool = False
    max_addresses: int = 0
    max_rate: int = 0


class DiscoveryStatus(Model):
    enabled: bool
    scanner: ScannerState
    profiles: list[ScanProfileOut]
    can_scan: bool
    can_manage: bool
    max_addresses: int
    max_rate: int


class DiscoveryScopeCreate(Model):
    cidr: str = Field(min_length=1, max_length=50)
    kind: str = Field(pattern="^(allow|exclude)$")
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ""


class DiscoveryScopeOut(Model):
    id: uuid.UUID
    cidr: str
    kind: str
    label: str
    created_at: datetime
    created_by_name: str


class ScanJobCreate(Model):
    profile: str = Field(max_length=32)
    targets: list[Annotated[str, StringConstraints(max_length=50)]] = Field(
        min_length=1, max_length=256
    )
    exclusions: list[Annotated[str, StringConstraints(max_length=50)]] = Field(
        default=[], max_length=256
    )
    ports: str = Field(default="", max_length=600)
    max_rate: int = Field(default=100, ge=1, le=10_000)
    host_timeout: int = Field(default=300, ge=10, le=3600)
    # What makes this scan authorized: a change ticket, engagement letter or similar.
    authorization: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=8, max_length=2000)
    ]
    acknowledged: bool


class ScanJobOut(Model):
    id: uuid.UUID
    profile: str
    targets: list[str]
    exclusions: list[str]
    ports: str
    max_rate: int
    host_timeout: int
    address_count: int
    authorization: str
    status: str
    cancel_requested: bool
    requested_at: datetime
    requested_by: uuid.UUID
    requested_by_name: str
    started_at: datetime | None
    finished_at: datetime | None
    error: str
    scanner_version: str
    evidence_id: uuid.UUID | None
    import_job_id: uuid.UUID | None
    import_status: str | None
    observations: int


# --- AI gateway (ADR 0015) ---------------------------------------------------------------------


class AiRelayState(Model):
    reachable: bool
    error: str = ""
    allowed: list[str] = []
    allow_remote: bool = False
    key_set: bool = False


class AiSettingsOut(Model):
    enabled: bool
    base_url: str
    model: str
    location: str
    remote_acknowledged_at: datetime | None
    remote_acknowledged_by: str
    max_output_tokens: int
    temperature: float
    context_window: int
    structured_output: bool
    updated_at: datetime | None
    updated_by: str


class AiAdminOverview(Model):
    operator_enabled: bool
    relay: AiRelayState
    settings: AiSettingsOut


class AiSettingsUpdate(Model):
    enabled: bool
    base_url: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
    model: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]
    location: str = Field(pattern="^(local|remote)$")
    # Must be true to save a remote provider: the administrator confirms that data chosen for
    # AI features will leave the network.
    remote_acknowledged: bool = False
    max_output_tokens: int = Field(default=700, ge=50, le=4096)
    temperature: float = Field(default=0.2, ge=0, le=2)
    # The context window the model server gives the model (Ollama: OLLAMA_CONTEXT_LENGTH).
    context_window: int = Field(default=16384, ge=8192, le=1048576)
    structured_output: bool = True


class AiModelsQuery(Model):
    base_url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    location: str = Field(pattern="^(local|remote)$")


class AiModelsOut(Model):
    models: list[str]
    addresses: list[str]
    external: bool


class AiTestResult(Model):
    ok: bool
    reply: str = ""
    model: str = ""
    duration_ms: int | None = None
    error: str = ""


class AiStatus(Model):
    """What any member needs to know to offer or hide AI actions in a workspace."""

    available: bool
    reason: str
    model: str
    provider_host: str
    location: str
    workspace_enabled: bool
    can_manage: bool


class WorkspaceAiUpdate(Model):
    enabled: bool


class AiExplainCommand(Model):
    event_id: uuid.UUID


class AiRequestOut(Model):
    id: uuid.UUID
    feature: str
    subject_type: str
    subject_id: uuid.UUID
    requested_by: uuid.UUID
    requested_by_name: str = ""
    requested_at: datetime
    status: str
    base_url: str
    model: str
    location: str
    system_prompt: str
    input_text: str
    input_sha256: str
    output_text: str
    response_model: str
    finish_reason: str
    prompt_tokens: int | None
    completion_tokens: int | None
    duration_ms: int | None
    error: str
    finished_at: datetime | None


# --- map overlays: analyst drawings, adversary paths, map activity ---------------------------

AnnotationKind = Literal["rect", "ellipse", "text", "note", "arrow", "freehand"]
# Colors are theme tokens, not CSS values, so a stored annotation can never inject styles.
OverlayColor = Literal["accent", "danger", "warn", "ok", "muted", "text"]
LayerName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Coordinate = Annotated[float, Field(ge=-1e6, le=1e6)]
TechniqueId = Annotated[
    str, StringConstraints(strip_whitespace=True, pattern=r"^(T\d{4}(\.\d{3})?)?$")
]


class AnnotationGeometry(Model):
    x: Coordinate
    y: Coordinate
    w: float = Field(gt=0, le=1e5)
    h: float = Field(gt=0, le=1e5)
    # Arrow ends and freehand strokes, relative to (x, y).
    points: list[tuple[Coordinate, Coordinate]] | None = Field(default=None, max_length=2000)


def check_geometry(kind: str, g: AnnotationGeometry) -> None:
    if kind == "arrow" and (g.points is None or len(g.points) != 2):
        raise ValueError("An arrow needs exactly two points.")
    if kind == "freehand" and (g.points is None or len(g.points) < 2):
        raise ValueError("A freehand stroke needs at least two points.")
    if kind not in ("arrow", "freehand") and g.points is not None:
        raise ValueError(f"A {kind} has no points.")


class AnnotationCreate(Model):
    kind: AnnotationKind
    layer: LayerName = "Notes"
    geometry: AnnotationGeometry
    color: OverlayColor = "accent"
    body: Annotated[str, StringConstraints(max_length=2000)] = ""

    @model_validator(mode="after")
    def _shape(self) -> "AnnotationCreate":
        check_geometry(self.kind, self.geometry)
        return self


class AnnotationUpdate(Model):
    version: int
    layer: LayerName | None = None
    geometry: AnnotationGeometry | None = None
    color: OverlayColor | None = None
    body: Annotated[str, StringConstraints(max_length=2000)] | None = None


class AnnotationOut(Model):
    """An analyst assertion drawn on a map."""

    id: uuid.UUID
    map_id: uuid.UUID
    layer: str
    kind: AnnotationKind
    geometry: AnnotationGeometry
    color: OverlayColor
    body: str
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    updated_at: datetime | None
    version: int
    can_edit: bool


class PathCreate(Model):
    name: Name
    description: Annotated[str, StringConstraints(max_length=5000)] = ""
    status: PathStatus = PathStatus.HYPOTHESIS
    confidence: Confidence = Confidence.UNKNOWN
    color: OverlayColor = "danger"


class PathUpdate(Model):
    version: int
    name: Name | None = None
    description: Annotated[str, StringConstraints(max_length=5000)] | None = None
    status: PathStatus | None = None
    confidence: Confidence | None = None
    color: OverlayColor | None = None


HopVerification = Literal["asserted", "suspected", "observed", "confirmed", "disproven"]


class HopCreate(Model):
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    technique: TechniqueId = ""
    occurred_at: datetime | None = None
    verification: HopVerification = "asserted"
    note: Annotated[str, StringConstraints(max_length=5000)] = ""
    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)


class HopUpdate(Model):
    version: int
    technique: TechniqueId | None = None
    occurred_at: datetime | None = None
    clear_occurred_at: bool = False
    verification: HopVerification | None = None
    note: Annotated[str, StringConstraints(max_length=5000)] | None = None
    evidence_ids: list[uuid.UUID] | None = Field(default=None, max_length=50)


class HopOut(Model):
    id: uuid.UUID
    seq: int
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    source_name: str
    target_name: str
    technique: str
    occurred_at: datetime | None
    verification: str
    note: str
    evidence_ids: list[uuid.UUID]
    created_by_name: str
    version: int


class PathOut(Model):
    """An analyst's account of adversary movement. Not proof: status says how far it is backed."""

    id: uuid.UUID
    name: str
    description: str
    status: PathStatus
    confidence: Confidence
    color: OverlayColor
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    updated_at: datetime | None
    version: int
    hops: list[HopOut]


class ActivityBucket(Model):
    start: datetime
    end: datetime
    connections: int


class ActivityEdge(Model):
    """Connections seen from one map asset to another in the window (orig -> resp)."""

    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    connections: int
    bytes: int
    first_seen: datetime
    last_seen: datetime
    services: list[str]


class ActivityNode(Model):
    asset_id: uuid.UUID
    connections: int
    peers_off_map: int


class MapActivity(Model):
    """Observed connection records for the assets on a map. Only what was collected: a quiet
    period can mean nothing happened or that nothing was collected."""

    range_start: datetime | None
    range_end: datetime | None
    window_start: datetime | None
    window_end: datetime | None
    buckets: list[ActivityBucket]
    edges: list[ActivityEdge]
    nodes: list[ActivityNode]
    ambiguous_addresses: list[str]
    records_read: int


# --- investigation core: findings, hypotheses, indicators (M7) ------------------------------

Severity = Literal["informational", "low", "medium", "high", "critical"]
FindingVerification = Literal[
    "observed", "inferred", "suspected", "confirmed", "disproven", "unresolved"
]
ReviewStatus = Literal["draft", "in_review", "approved", "changes_requested"]
HypothesisStatus = Literal["open", "supported", "refuted", "inconclusive", "converted"]
IndicatorType = Literal[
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
]
Disposition = Literal["unknown", "benign", "suspicious", "malicious"]
LinkSource = Literal["finding", "hypothesis"]
LinkTarget = Literal[
    "asset", "evidence", "indicator", "path", "hypothesis", "finding", "relationship"
]
LinkRole = Literal["affected", "supporting", "contradicting", "related"]
LongText = Annotated[str, StringConstraints(max_length=20000)]
TechniqueList = list[TechniqueId]


class LinkOut(Model):
    id: uuid.UUID
    target_type: LinkTarget
    target_id: uuid.UUID
    role: LinkRole
    note: str
    label: str
    detail: str
    exists: bool
    created_by_name: str
    created_at: datetime


class LinkCreate(Model):
    source_type: LinkSource
    source_id: uuid.UUID
    target_type: LinkTarget
    target_id: uuid.UUID
    role: LinkRole
    note: Annotated[str, StringConstraints(max_length=2000)] = ""


class FindingCreate(Model):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    summary: LongText = ""
    description: LongText = ""
    severity: Severity = "medium"
    confidence: Confidence = Confidence.UNKNOWN
    verification: FindingVerification = "suspected"
    techniques: TechniqueList = Field(default_factory=list, max_length=50)
    impact: LongText = ""
    remediation: LongText = ""
    assigned_to: uuid.UUID | None = None

    @field_validator("verification")
    @classmethod
    def _not_confirmed(cls, v: str) -> str:
        if v == "confirmed":
            raise ValueError("A new finding cannot start as confirmed; it needs review first.")
        return v


class FindingUpdate(Model):
    version: int
    title: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
        | None
    ) = None
    summary: LongText | None = None
    description: LongText | None = None
    severity: Severity | None = None
    confidence: Confidence | None = None
    verification: FindingVerification | None = None
    techniques: TechniqueList | None = Field(default=None, max_length=50)
    impact: LongText | None = None
    remediation: LongText | None = None
    evidence_exception: Annotated[str, StringConstraints(max_length=5000)] | None = None
    assigned_to: uuid.UUID | None = None
    unassign: bool = False


class FindingReview(Model):
    version: int
    decision: Literal["submit", "approve", "request_changes"]
    note: Annotated[str, StringConstraints(max_length=5000)] = ""


class FindingOut(Model):
    id: uuid.UUID
    title: str
    summary: str
    description: str
    severity: Severity
    confidence: Confidence
    verification: FindingVerification
    review_status: ReviewStatus
    techniques: list[str]
    impact: str
    remediation: str
    evidence_exception: str
    assigned_to: uuid.UUID | None
    assigned_to_name: str
    reviewed_by_name: str
    reviewed_at: datetime | None
    review_note: str
    created_at: datetime
    created_by: uuid.UUID
    created_by_name: str
    updated_at: datetime | None
    version: int
    counts: dict[str, int]
    links: list[LinkOut] = Field(default_factory=list)


class HypothesisCreate(Model):
    statement: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)
    ]
    confidence: Confidence = Confidence.UNKNOWN
    techniques: TechniqueList = Field(default_factory=list, max_length=50)
    needed_collection: Annotated[str, StringConstraints(max_length=5000)] = ""


class HypothesisUpdate(Model):
    version: int
    statement: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)]
        | None
    ) = None
    status: Literal["open", "supported", "refuted", "inconclusive"] | None = None
    confidence: Confidence | None = None
    techniques: TechniqueList | None = Field(default=None, max_length=50)
    needed_collection: Annotated[str, StringConstraints(max_length=5000)] | None = None
    conclusion: Annotated[str, StringConstraints(max_length=5000)] | None = None


class HypothesisOut(Model):
    id: uuid.UUID
    statement: str
    status: HypothesisStatus
    confidence: Confidence
    techniques: list[str]
    needed_collection: str
    conclusion: str
    converted_finding_id: uuid.UUID | None
    created_at: datetime
    created_by_name: str
    updated_at: datetime | None
    version: int
    counts: dict[str, int]
    links: list[LinkOut] = Field(default_factory=list)


class IndicatorCreate(Model):
    type: IndicatorType
    value: Annotated[str, StringConstraints(min_length=1, max_length=2000)]
    description: Annotated[str, StringConstraints(max_length=5000)] = ""
    disposition: Disposition = "unknown"
    confidence: Confidence = Confidence.UNKNOWN
    severity: Severity = "medium"
    source: Annotated[str, StringConstraints(max_length=300)] = ""
    tags: list[Tag] = Field(default_factory=list, max_length=20)
    expires_at: datetime | None = None


class IndicatorUpdate(Model):
    version: int
    description: Annotated[str, StringConstraints(max_length=5000)] | None = None
    disposition: Disposition | None = None
    confidence: Confidence | None = None
    severity: Severity | None = None
    source: Annotated[str, StringConstraints(max_length=300)] | None = None
    tags: list[Tag] | None = Field(default=None, max_length=20)
    expires_at: datetime | None = None
    clear_expiry: bool = False


class IndicatorOut(Model):
    id: uuid.UUID
    type: IndicatorType
    value: str
    description: str
    disposition: Disposition
    confidence: Confidence
    severity: Severity
    source: str
    tags: list[str]
    expires_at: datetime | None
    expired: bool
    matchable: bool
    created_at: datetime
    created_by_name: str
    version: int


class IndicatorImport(Model):
    """CSV text: type,value[,disposition[,description]] per line. A header line is optional."""

    text: Annotated[str, StringConstraints(max_length=2_000_000)]
    source: Annotated[str, StringConstraints(max_length=300)] = ""
    dry_run: bool = True


class IndicatorImportRow(Model):
    line: int
    type: str
    value: str
    status: Literal["new", "exists", "error"]
    message: str = ""


class IndicatorImportResult(Model):
    dry_run: bool
    created: int
    existing: int
    errors: int
    rows: list[IndicatorImportRow]


class IndicatorMatch(Model):
    """A stored record that contains the indicator. A lead, not a confirmed compromise."""

    record_type: str
    record_id: uuid.UUID
    evidence_id: uuid.UUID
    ts: datetime
    field: str
    summary: str


class IndicatorMatches(Model):
    indicator_id: uuid.UUID
    total: int
    items: list[IndicatorMatch]


class IndicatorSweepRow(Model):
    indicator_id: uuid.UUID
    total: int


# --- investigation graph --------------------------------------------------------------------

GraphBasis = Literal["observed", "asserted", "inferred"]


class GraphNodeOut(Model):
    key: str
    type: str
    label: str
    detail: str


class GraphEdgeOut(Model):
    source: str
    target: str
    kind: str
    basis: GraphBasis
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_ids: list[uuid.UUID]


class GraphExpansion(Model):
    node: GraphNodeOut
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    truncated: list[str]


class GraphPath(Model):
    found: bool
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    expanded: int
    max_depth: int


# ATT&CK reference data and matrix. Technique IDs and names come from an operator-loaded MITRE
# bundle, or from the short built-in list when none is loaded.
AttackDomain = Literal["enterprise", "ics", "mobile"]


class AttackFileOut(Model):
    name: str
    size: int


class AttackSetOut(Model):
    id: uuid.UUID
    domain: AttackDomain
    filename: str
    sha256: str
    size: int
    name: str
    version: str
    modified: str
    tactic_count: int
    technique_count: int
    active: bool
    loaded_at: datetime


class AttackOverview(Model):
    folder: str
    files: list[AttackFileOut]
    sets: list[AttackSetOut]
    attribution: str


class AttackLoad(Model):
    filename: str = Field(min_length=1, max_length=255)


class AttackSetUpdate(Model):
    active: bool


class AttackTactic(Model):
    id: str
    name: str
    shortname: str
    techniques: list[str]


class AttackTechnique(Model):
    id: str
    name: str
    parent: str | None
    tactics: list[str]
    platforms: list[str]


class AttackRef(Model):
    id: str
    title: str
    state: str


class AttackCell(Model):
    technique: str
    coverage: str | None
    rules: list[CoverageRule]
    views: list[CoverageView]
    hits: int
    findings: list[AttackRef]
    hypotheses: list[AttackRef]
    hunts: list[AttackRef]
    hops: list[AttackRef]


class AttackMatrix(Model):
    domain: AttackDomain
    source: Literal["loaded", "builtin"]
    set_name: str
    version: str
    available_domains: list[AttackDomain]
    start: datetime
    end: datetime
    tactics: list[AttackTactic]
    techniques: list[AttackTechnique]
    cells: list[AttackCell]
    # Technique IDs that rules or workspace records use but this ATT&CK version does not list
    # (revoked, deprecated, mistyped or from another domain).
    unmatched: list[str]
    attribution: str


# Workspace overview. Every number is a count of stored rows; the page prints what it counts.
class OverviewAssetRef(Model):
    id: uuid.UUID
    name: str


class OverviewAssets(Model):
    total: int
    by_assessment: dict[str, int]
    by_lifecycle: dict[str, int]
    by_source: dict[str, int]
    with_address: int
    seen_in_window: int
    unseen_examples: list[OverviewAssetRef]


class OverviewCommunications(Model):
    pairs: int
    records: int
    new_pairs: int | None


class OverviewFindings(Model):
    total: int
    by_verification: dict[str, int]
    open_by_severity: dict[str, int]
    in_review: int
    hypotheses: dict[str, int]


class OverviewRuleCount(Model):
    id: str
    title: str
    count: int


class OverviewDetections(Model):
    matches: int
    suppressed: int
    by_rule: list[OverviewRuleCount]


class OverviewFailure(Model):
    evidence_id: uuid.UUID
    filename: str
    error: str
    at: datetime


class OverviewImports(Model):
    evidence_uploaded: int
    jobs: dict[str, int]
    recent_failures: list[OverviewFailure]
    pending_observations: int


class OverviewSource(Model):
    id: str
    label: str
    days: list[int]
    last: datetime


class OverviewLiveSource(Model):
    id: uuid.UUID
    name: str
    kind: str
    last_seen_at: datetime | None
    revoked: bool


class OverviewCollection(Model):
    day_starts: list[datetime]
    sources: list[OverviewSource]
    live_sources: list[OverviewLiveSource]
    gaps: list[str]


class Overview(Model):
    start: datetime
    end: datetime
    days: int
    assets: OverviewAssets
    communications: OverviewCommunications
    findings: OverviewFindings
    detections: OverviewDetections
    imports: OverviewImports
    collection: OverviewCollection


# Blast radius: assets reachable from a starting set according to records. An inference; every
# edge carries its basis and the records it rests on.
BlastKind = Literal["admin", "relationship", "account", "directory"]


class BlastAsset(Model):
    id: uuid.UUID
    name: str
    asset_type: str
    criticality: str
    assessment_state: str
    hop: int


class BlastEdge(Model):
    source: uuid.UUID
    target: uuid.UUID
    hop: int
    kind: BlastKind
    basis: GraphBasis
    detail: str
    technique: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_ids: list[uuid.UUID]
    relationship_id: uuid.UUID | None = None
    # Shared-account and directory edges: the account, and for directory edges the right.
    account: str = ""
    right: str = ""


class BlastRadius(Model):
    seeds: list[uuid.UUID]
    depth: int
    start: datetime
    end: datetime
    assets: list[BlastAsset]
    edges: list[BlastEdge]
    notes: list[str]


# Lateral movement paths through a blast radius (ADR 0036). Techniques come from a fixed
# playbook; confidence is worked out by rules and says how well records support the step.
PathConfidence = Literal["low", "moderate", "high"]


class BlastTechnique(Model):
    id: str
    name: str
    tactic: str
    role: Literal["precondition", "primary", "follow_on"]
    why: str
    check: str


class BlastSign(Model):
    technique: str
    detail: str
    count: int
    first_seen: datetime
    last_seen: datetime
    evidence_ids: list[uuid.UUID]


class BlastDetection(Model):
    on: Literal["source", "target"]
    rule: str
    title: str
    techniques: list[str]
    count: int
    last_seen: datetime
    evidence_ids: list[uuid.UUID]


class BlastStep(Model):
    source: uuid.UUID
    target: uuid.UUID
    source_name: str
    target_name: str
    edges: list[BlastEdge]
    techniques: list[BlastTechnique]
    signs: list[BlastSign]
    detections: list[BlastDetection]
    confidence: PathConfidence
    reasons: list[str]


class BlastPath(Model):
    key: str
    target: uuid.UUID
    target_name: str
    target_criticality: str
    confidence: PathConfidence
    reasons: list[str]
    techniques: list[str]
    steps: list[BlastStep]


class BlastPaths(Model):
    seeds: list[uuid.UUID]
    depth: int
    start: datetime
    end: datetime
    assets: list[BlastAsset]
    paths: list[BlastPath]
    notes: list[str]


class BlastFact(Model):
    id: str
    text: str
    paths: list[str]


class BlastAiTechnique(Model):
    step: int
    technique: str
    name: str
    facts: list[str]
    reason: str
    from_playbook: bool


class BlastAiPath(Model):
    likelihood: PathConfidence
    reason: str
    facts: list[str]
    techniques: list[BlastAiTechnique]
    checks: list[str]


class BlastAiSummary(Model):
    text: str
    facts: list[str]


class BlastAiDiscarded(Model):
    item: str
    reason: str


class BlastAiResult(Model):
    paths: dict[str, BlastAiPath] = Field(default_factory=dict)
    summary: BlastAiSummary | None = None
    discarded: list[BlastAiDiscarded] = Field(default_factory=list)
    problem: str = ""


class BlastReviewOut(Model):
    path_key: str
    state: Literal["accepted", "rejected"]
    adversary_path_id: uuid.UUID | None
    note: str
    reviewed_by_name: str
    reviewed_at: datetime


class BlastAssessmentCreate(Model):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=40)
    depth: int = Field(default=2, ge=1, le=3)
    days: int = Field(default=7, ge=1, le=92)
    kinds: list[BlastKind] | None = None
    ask_ai: bool = False


class BlastAssessmentSummary(Model):
    id: uuid.UUID
    seeds: list[uuid.UUID]
    seed_names: list[str]
    depth: int
    days: int
    path_count: int
    ai_status: str
    accepted: int
    rejected: int
    created_by_name: str
    created_at: datetime


class BlastAssessmentOut(Model):
    id: uuid.UUID
    seeds: list[uuid.UUID]
    depth: int
    days: int
    kinds: list[BlastKind]
    start: datetime
    end: datetime
    assets: list[BlastAsset]
    paths: list[BlastPath]
    notes: list[str]
    facts: list[BlastFact]
    request: AiRequestOut | None
    ai: BlastAiResult | None
    reviews: list[BlastReviewOut]
    created_by_name: str
    created_at: datetime


class BlastPathAccept(Model):
    name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ""
    # Use the checked AI assessment's techniques and likelihood where it gave them.
    use_ai: bool = True


class BlastPathReject(Model):
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000)] = ""


class AiExplainSelection(Model):
    asset_ids: list[uuid.UUID] = Field(default_factory=list, max_length=40)
    relationship_ids: list[uuid.UUID] = Field(default_factory=list, max_length=40)
    include_blast: bool = False
    depth: int = Field(default=2, ge=1, le=3)
    days: int = Field(default=7, ge=1, le=92)
    # A set of assets can come from a segment or an adversary path; naming it keeps earlier
    # answers listed with that segment or path.
    segment_id: uuid.UUID | None = None
    path_id: uuid.UUID | None = None


# --- Sigma rules (ADR 0025) ---------------------------------------------------------------------


class SigmaSource(Model):
    source: str = Field(min_length=1, max_length=64 * 1024)


class SigmaTest(SigmaSource):
    days: int = Field(default=7, ge=1, le=92)


class SigmaRuleCreate(SigmaSource):
    enabled: bool = True


class SigmaRuleUpdate(Model):
    version: int
    source: str | None = Field(default=None, min_length=1, max_length=64 * 1024)
    enabled: bool | None = None


class SigmaCheck(Model):
    title: str
    rule_uid: str
    description: str
    author: str
    sigma_status: str
    sigma_level: str
    level: str
    category: str
    record_kind: str
    techniques: list[str]
    tags: list[str]
    references: list[str]
    falsepositives: list[str]
    fields: list[str]
    notes: list[str]


class SigmaSample(Model):
    ts: datetime
    computer: str
    image: str
    command_line: str
    parent_image: str
    user_name: str
    summary: str
    evidence_id: uuid.UUID | None
    record_id: uuid.UUID | None


class SigmaTestOut(Model):
    check: SigmaCheck
    start: datetime
    end: datetime
    records: int
    matches: int
    limited: bool
    sample: list[SigmaSample]


class SigmaRuleOut(Model):
    id: uuid.UUID
    detection_rule: str
    title: str
    rule_uid: str
    description: str
    author: str
    sigma_status: str
    sigma_level: str
    level: str
    category: str
    techniques: list[str]
    enabled: bool
    source: str
    sha256: str
    error: str
    created_at: datetime
    created_by_name: str
    updated_at: datetime | None
    updated_by_name: str
    version: int


# --- identity view (ADR 0026) -------------------------------------------------------------------


class IdentityName(Model):
    name: str
    sources: list[str]


class IdentityAccess(Model):
    kind: str
    basis: Literal["observed", "potential"]
    source: str
    detail: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    via: str
    evidence_ids: list[uuid.UUID]


class IdentityHost(Model):
    host: str
    is_address: bool
    asset_id: uuid.UUID | None
    asset_name: str
    observed: bool
    potential: bool
    access: list[IdentityAccess]


class IdentityOut(Model):
    key: str
    user: str
    domain: str
    names: list[IdentityName]
    join: Literal["inferred", "same_name"]
    notes: list[str]
    sid: str
    enabled: bool | None
    admin_count: bool | None
    groups: list[str]
    hosts: list[IdentityHost]


class DirectoryCounts(Model):
    objects: int
    users: int
    computers: int
    groups: int
    edges: int


class IdentityView(Model):
    start: datetime
    end: datetime
    identities: list[IdentityOut]
    total: int
    directory: DirectoryCounts


# --- reports (ADR 0027) -------------------------------------------------------------------------

ReportTemplate = Literal["executive", "technical"]


class ReportCreate(Model):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    template: ReportTemplate = "executive"
    summary: str = Field(default="", max_length=20_000)
    recommendations: str = Field(default="", max_length=20_000)
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    map_id: uuid.UUID | None = None
    days: int = Field(default=30, ge=1, le=92)


class ReportUpdate(Model):
    version: int
    title: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
        | None
    ) = None
    template: ReportTemplate | None = None
    summary: str | None = Field(default=None, max_length=20_000)
    recommendations: str | None = Field(default=None, max_length=20_000)
    finding_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)
    map_id: uuid.UUID | None = None
    clear_map: bool = False
    days: int | None = Field(default=None, ge=1, le=92)


class ReportOut(Model):
    id: uuid.UUID
    title: str
    template: str
    summary: str
    recommendations: str
    finding_ids: list[uuid.UUID]
    map_id: uuid.UUID | None
    days: int
    created_at: datetime
    created_by_name: str
    updated_at: datetime | None
    version: int


# --- map from evidence ------------------------------------------------------------------------


class MapFromEvidence(Model):
    """Accept what one or more evidence items (or a live source) proposed and place it on a map.

    Give ``map_id`` to add to an existing map, ``map_name`` to create one, or neither to use
    the workspace's automatically built map.
    """

    evidence_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    source_id: uuid.UUID | None = None
    map_id: uuid.UUID | None = None
    map_name: Name | None = None


class GatewayOut(Model):
    """A gateway inferred from next-hop MAC addresses (ADR 0032)."""

    segment_id: uuid.UUID
    asset_id: uuid.UUID
    address: str
    mac: str
    hosts: int


class MapFromEvidenceResult(Model):
    map_id: uuid.UUID
    map_created: bool
    accepted: int
    linked: int
    left_for_review: int
    placed: int
    already_on_map: int
    groups: int
    segments_created: int = 0
    relationships_created: int = 0
    gateways: list[GatewayOut] = Field(default_factory=list)
    truncated: bool


# --- AI map proposals (ADR 0034) ---------------------------------------------------------------


class AiMapProposalRequest(Model):
    map_id: uuid.UUID | None = None
    days: int = Field(default=30, ge=1, le=92)


class AiMapFact(Model):
    id: str
    text: str


class AiMapSuggestionOut(Model):
    id: uuid.UUID
    run_id: uuid.UUID
    request_id: uuid.UUID
    kind: str
    state: str
    confidence: str
    payload: dict[str, Any]
    problem: str
    facts: list[AiMapFact]
    segment_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    source_asset_id: uuid.UUID | None
    target_asset_id: uuid.UUID | None
    member_ids: list[uuid.UUID]
    # Current names of the records it is about, by record id.
    names: dict[str, str]
    model: str
    location: str
    applied: dict[str, Any]
    review_note: str
    created_at: datetime
    reviewed_by_name: str = ""
    reviewed_at: datetime | None


class AiMapChunkOut(Model):
    request_id: uuid.UUID
    status: str
    error: str
    segments: list[str]
    assets: list[str]
    facts: int
    duration_ms: int | None


class AiMapRunOut(Model):
    id: uuid.UUID
    map_id: uuid.UUID | None
    status: str
    window_start: datetime
    window_end: datetime
    created_at: datetime
    requested_by_name: str
    model: str
    location: str
    chunks: list[AiMapChunkOut]
    counts: dict[str, int]
    facts: int
    note: str = ""


class AiMapRunDetail(AiMapRunOut):
    suggestions: list[AiMapSuggestionOut]


class AiMapAccept(Model):
    name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] | None = None
    role: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] | None = None
    asset_type: Slug | None = None
    rel_type: Slug | None = None
    note: Annotated[str, StringConstraints(max_length=2000)] | None = None


class AiMapReject(Model):
    note: Annotated[str, StringConstraints(max_length=2000)] = ""


# --- known vulnerabilities (ADR 0037) ---------------------------------------------------------


class VulnSetOut(Model):
    id: uuid.UUID
    kind: str
    filename: str
    sha256: str
    size: int
    status: str
    error: str
    records: int
    data_version: str
    loaded_at: datetime


class VulnFileOut(Model):
    name: str
    size: int
    kind: str | None
    kind_label: str


class VulnDataOverview(Model):
    folder: str
    files: list[VulnFileOut]
    sets: list[VulnSetOut]
    notice: str


class VulnSetLoad(Model):
    filename: str = Field(min_length=1, max_length=255)


class VulnStatus(Model):
    nvd_sets: int
    nvd_records: int
    kev_sets: int
    kev_records: int
    notice: str


class SoftwareSource(Model):
    source: str
    observed: str
    evidence_id: str


class SoftwareOut(Model):
    part: str
    vendor: str
    product: str
    version: str
    sources: list[SoftwareSource]
    backport_possible: bool
    inferred: bool


class KevOut(Model):
    name: str
    date_added: str
    due_date: str
    required_action: str
    ransomware: str


class VulnMatchOut(Model):
    cve_id: str
    software: int
    matched_by: str
    conditional: bool
    all_versions: bool
    summary: str
    published: str
    cvss_score: float | None
    cvss_version: str
    severity: str
    kev: KevOut | None


class AssetVulnsOut(Model):
    asset_id: uuid.UUID
    status: VulnStatus
    software: list[SoftwareOut]
    matches: list[VulnMatchOut]


class WorkspaceVulnRow(Model):
    asset_id: uuid.UUID
    asset_name: str
    asset_type: str
    software: int
    matches: int
    kev: int
    top_score: float | None
    top: list[VulnMatchOut]


class WorkspaceVulnsOut(Model):
    status: VulnStatus
    assets_checked: int
    rows: list[WorkspaceVulnRow]
