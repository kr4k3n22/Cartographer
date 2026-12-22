/**
 * Typed client for the Cartographer API. All requests go to /api/* on this origin; the web
 * server forwards them to the API container. Writes carry the CSRF token from /auth/me.
 */

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken = "";

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

function messageFrom(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d: { loc?: unknown[]; msg?: string }) =>
          `${(d.loc ?? []).slice(1).join(".")}: ${d.msg ?? "invalid"}`.replace(/^: /, ""),
        )
        .join("; ");
    }
  }
  return `The request failed (HTTP ${status}).`;
}

export async function api<T>(
  path: string,
  init: { method?: string; body?: unknown; query?: Record<string, string | number | undefined | readonly (string | number)[]> } = {},
): Promise<T> {
  const method = init.method ?? "GET";
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(init.query ?? {})) {
    if (Array.isArray(v)) for (const item of v) params.append(k, String(item));
    else if (v !== undefined && v !== "") params.set(k, String(v));
  }
  const qs = params.size ? `?${params}` : "";
  const headers: Record<string, string> = {};
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(`/api/v1${path}${qs}`, {
    method,
    headers,
    credentials: "same-origin",
    body: init.body === undefined ? null : JSON.stringify(init.body),
  });
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  const body: unknown = text ? JSON.parse(text) : undefined;
  if (!response.ok) throw new ApiError(response.status, messageFrom(body, response.status));
  return body as T;
}

async function rawSend(url: string, method: string, body: Blob): Promise<unknown> {
  const response = await fetch(url, {
    method,
    headers: { "Content-Type": "application/octet-stream", "X-CSRF-Token": csrfToken },
    credentials: "same-origin",
    body,
  });
  const text = await response.text();
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : undefined;
  } catch {
    parsed = undefined;
  }
  if (!response.ok) throw new ApiError(response.status, messageFrom(parsed, response.status));
  return parsed;
}

/**
 * Upload evidence in chunks. The web server buffers whole request bodies, so files go up in
 * pieces the API appends in order; the API hashes the assembled file on completion.
 */
export async function uploadEvidence<T>(
  workspaceId: string,
  file: File,
  meta: Record<string, string>,
  onProgress: (sent: number, total: number) => void,
): Promise<T> {
  const base = `/workspaces/${workspaceId}/uploads`;
  const body: Record<string, string | number> = { filename: file.name, size: file.size };
  for (const [k, v] of Object.entries(meta)) if (v) body[k] = v;
  const session = await api<{ id: string; chunk_size: number }>(base, { method: "POST", body });
  try {
    for (let offset = 0; offset < file.size; offset += session.chunk_size) {
      const part = file.slice(offset, offset + session.chunk_size);
      await rawSend(`/api/v1${base}/${session.id}?offset=${offset}`, "PUT", part);
      onProgress(Math.min(offset + part.size, file.size), file.size);
    }
    return await api<T>(`${base}/${session.id}/complete`, { method: "POST" });
  } catch (error) {
    await api(`${base}/${session.id}`, { method: "DELETE" }).catch(() => undefined);
    throw error;
  }
}

// --- types mirroring apps/api/src/cartographer/api/schemas.py ---------------------------------

export type Role = "workspace_admin" | "lead_analyst" | "analyst" | "reviewer";
export type SourceKind = "analyst_assertion" | "inventory_import" | "observation" | "inference";

export interface User {
  id: string;
  username: string;
  display_name: string;
  is_system_admin: boolean;
  is_active: boolean;
  is_service: boolean;
  /** IANA zone the UI shows times in; empty means the browser's zone. */
  time_zone: string;
  created_at: string;
}

export interface Me {
  user: User;
  csrf_token: string;
}

export interface Workspace {
  id: string;
  name: string;
  description: string;
  organization: string;
  environment: string;
  handling_marking: string;
  status: string;
  version: number;
  ai_enabled: boolean;
  auto_map: boolean;
  role: Role | null;
}

export interface Segment {
  id: string;
  kind: "subnet" | "vlan" | "segment" | "dmz" | "external";
  name: string;
  cidr: string | null;
  vlan_id: number | null;
  /** Purdue model level ("0" to "5", or "3.5" for the industrial DMZ), set by an analyst. */
  purdue_level?: PurdueLevel | null;
  parent_id: string | null;
  description: string;
  source_kind: SourceKind;
  version: number;
}

export interface Identifier {
  id: string;
  kind: string;
  value: string;
  valid_from: string | null;
  valid_to: string | null;
  source_kind: SourceKind;
  source_ref: string;
  created_at: string;
}

export interface AssetSummary {
  id: string;
  name: string;
  asset_type: string;
  assessment_state: string;
  lifecycle_state: string;
  criticality: string;
  tags: string[];
  source_kind: SourceKind;
  version: number;
  updated_at: string;
  primary_ip: string | null;
  segment_ids: string[];
  /** The newest device identification: inferred by rules, never an analyst's statement. */
  device?: DeviceBrief | null;
}

export interface DeviceBrief {
  label: string;
  device_class: string;
  os: string;
  os_version: string;
  vendor: string;
  model: string;
  confidence: number;
  level: "high" | "medium" | "low";
  state: string;
  identified_at: string;
  inferred: true;
}

export interface Asset extends AssetSummary {
  description: string;
  custom_fields: Record<string, unknown>;
  identifiers: Identifier[];
  created_at: string;
}

export interface Relationship {
  id: string;
  source_asset_id: string;
  target_asset_id: string;
  rel_type: string;
  direction: "directed" | "bidirectional" | "undirected";
  label: string;
  protocol: string;
  port: number | null;
  description: string;
  confidence: string;
  verification: string;
  source_kind: SourceKind;
  version: number;
}

export interface MapInfo {
  id: string;
  name: string;
  description: string;
  auto_built: boolean;
  version: number;
}

export interface MapNode {
  id: string;
  asset_id: string | null;
  segment_id: string | null;
  x: number;
  y: number;
  width: number | null;
  height: number | null;
}

export interface MapDetail {
  map: MapInfo;
  nodes: MapNode[];
  assets: AssetSummary[];
  segments: Segment[];
  relationships: Relationship[];
}

export interface Page<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  username: string;
  action: string;
  object_type: string;
  object_id: string | null;
  prior: Record<string, unknown> | null;
  new: Record<string, unknown> | null;
  outcome: string;
}

export interface Member {
  user_id: string;
  username: string;
  display_name: string;
  role: Role;
  is_service: boolean;
  /** Granted active discovery in this workspace, on top of the role. */
  can_scan: boolean;
}

export interface CsvRow {
  row: number;
  status: "ok" | "warning" | "error";
  name: string;
  messages: string[];
  asset_id: string | null;
}

export interface CsvResult {
  dry_run: boolean;
  rows: CsvRow[];
  created: number;
  errors: number;
  warnings: number;
}

export const ASSET_TYPES = [
  "server", "workstation", "laptop", "domain_controller", "dns_server", "dhcp_server",
  "web_server", "mail_server", "database_server", "file_server", "application_server",
  "hypervisor", "virtual_machine", "container", "router", "switch", "firewall",
  "access_point", "vpn_concentrator", "load_balancer", "proxy", "security_appliance",
  "storage", "printer", "iot", "plc", "hmi", "ot_device", "mobile_device",
  "voip_server", "ntp_server", "log_collector", "tv", "game_console", "media_player", "camera",
  "external_service", "unknown",
];
export const ASSESSMENT = [
  "unknown", "unassessed", "assessed", "suspected_compromise", "confirmed_compromise", "remediated",
];
export const LIFECYCLE = ["unknown", "active", "isolated", "offline", "retired"];
export const CRITICALITY = ["unknown", "low", "medium", "high", "critical"];
export const CONFIDENCE = ["unknown", "low", "moderate", "high"];
export const VERIFICATION = [
  "asserted", "observed", "inferred", "suspected", "confirmed", "disproven", "unresolved",
];
export const IDENTIFIER_KINDS = [
  "ipv4", "ipv6", "mac", "hostname", "fqdn", "netbios", "serial", "cloud_id", "other",
];
export const REL_TYPES = [
  "connected_to", "communicates_with", "routes_through", "resolves_to", "hosted_on", "member_of",
  "authenticates_to", "administers", "depends_on", "accesses_share", "rdp_connection",
  "smb_connection", "ssh_connection", "http_connection", "sends_email", "backs_up_to",
];
export type PurdueLevel = "0" | "1" | "2" | "3" | "3.5" | "4" | "5";
export const PURDUE_LEVELS: { value: PurdueLevel; text: string }[] = [
  { value: "5", text: "Level 5, enterprise network" },
  { value: "4", text: "Level 4, business systems" },
  { value: "3.5", text: "Level 3.5, industrial DMZ" },
  { value: "3", text: "Level 3, site operations" },
  { value: "2", text: "Level 2, area supervisory control" },
  { value: "1", text: "Level 1, basic control" },
  { value: "0", text: "Level 0, physical process" },
];
export const SEGMENT_KINDS = ["subnet", "vlan", "segment", "dmz", "external"];

export function label(value: string): string {
  return value.replace(/_/g, " ");
}

// --- evidence and imports (M2) ----------------------------------------------------------------

export type EvidenceFormat =
  | "nmap_xml"
  | "inventory_csv"
  | "pcap"
  | "zeek_log"
  | "flow_csv"
  | "sysmon"
  | "bloodhound"
  | "unknown";
export type JobStatus = "queued" | "running" | "succeeded" | "failed";
export type ReviewState = "pending" | "accepted" | "rejected";

export interface ImportJob {
  id: string;
  evidence_id: string;
  parser: EvidenceFormat;
  parser_version: string;
  options: { profile?: string; profile_name?: string; mapping?: Record<string, string | string[]> };
  status: JobStatus;
  stats: Record<string, unknown>;
  warnings: string[];
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Evidence {
  id: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  detected_format: EvidenceFormat;
  description: string;
  source_description: string;
  collected_at: string | null;
  investigation_id: string | null;
  derived_from_id: string | null;
  ingest_source_id: string | null;
  uploaded_at: string;
  uploaded_by: string;
  uploaded_by_name: string;
  latest_job: ImportJob | null;
  pending_observations: number;
}

export interface ServiceObservation {
  id: string;
  host_observation_id: string;
  evidence_id: string;
  asset_id: string | null;
  observed_at: string | null;
  protocol: string;
  port: number;
  state: string;
  service_name: string;
  product: string;
  version: string;
  extra_info: string;
  method: string;
}

export interface HostObservation {
  id: string;
  evidence_id: string;
  evidence_filename: string;
  job_id: string;
  source_kind: SourceKind;
  observed_at: string | null;
  label: string;
  data: {
    addresses?: { kind: string; value: string; vendor?: string }[];
    hostnames?: { name: string; type: string }[];
    os_guesses?: { name: string; accuracy: number | null }[];
    identifiers?: { kind: string; value: string }[];
    reported_type?: string;
    reported_criticality?: string;
    reported_segments?: string[];
    row?: number;
    [key: string]: unknown;
  };
  suggested_asset_id: string | null;
  suggested_asset_name: string;
  suggestion_reason: string;
  review_state: ReviewState;
  asset_id: string | null;
  reviewed_at: string | null;
  services: ServiceObservation[];
}

export const FORMAT_LABEL: Record<EvidenceFormat, string> = {
  nmap_xml: "Nmap XML",
  inventory_csv: "Inventory CSV",
  pcap: "Packet capture",
  zeek_log: "Zeek log",
  flow_csv: "Flow CSV",
  sysmon: "Sysmon events",
  bloodhound: "BloodHound collector file",
  unknown: "Not recognized",
};

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function serviceText(s: ServiceObservation): string {
  const detail = [s.product, s.version].filter(Boolean).join(" ");
  return `${s.port}/${s.protocol} ${s.service_name || "unknown"}${detail ? ` (${detail})` : ""}`;
}

// --- packet captures (M3) ---------------------------------------------------------------------

export interface Conversation {
  id: string;
  evidence_id: string;
  uid: string;
  ts: string;
  duration: number | null;
  proto: string;
  service: string;
  orig_h: string;
  orig_p: number;
  resp_h: string;
  resp_p: number;
  orig_bytes: number | null;
  resp_bytes: number | null;
  orig_pkts: number | null;
  resp_pkts: number | null;
  conn_state: string;
  history: string;
  orig_l2: string;
  resp_l2: string;
  record_count: number;
  last_ts: string | null;
  /** Set on a Sysmon record matched to the network sensor's record of it (ADR 0031). */
  matched_conversation_id: string | null;
  match_delta_ms: number | null;
}

/** The endpoint's record of the same connection: always an inference. */
export interface MatchedEndpoint {
  basis: "inferred";
  rule: string;
  conversation_id: string;
  evidence_id: string;
  delta_ms: number | null;
  computer: string;
  image: string;
  user_name: string;
  process_guid: string;
  command_line: string;
}

export interface ProtocolEvent {
  id: string;
  evidence_id: string;
  uid: string;
  ts: string;
  protocol: string;
  orig_h: string;
  resp_h: string;
  resp_p: number | null;
  summary: string;
  detail: Record<string, unknown>;
}

export interface ConversationDetail {
  conversation: Conversation;
  events: ProtocolEvent[];
  packets: {
    evidence_id: string;
    filename: string;
    sha256: string;
    is_capture: boolean;
    bpf_filter: string;
    display_filter: string;
    start: string;
    end: string;
  };
  endpoints: MatchedEndpoint[];
}

export interface Communication {
  orig_h: string;
  resp_h: string;
  proto: string;
  resp_p: number;
  service: string;
  conversations: number;
  orig_bytes: number;
  resp_bytes: number;
  first_seen: string;
  last_seen: string;
  answered: number;
}

export interface TrafficHost {
  ip: string;
  started: number;
  answered: number;
  bytes_sent: number;
  bytes_received: number;
  peers: number;
  first_seen: string;
  last_seen: string;
  asset_id: string | null;
  asset_name: string;
}

/** One entry per evidence file, or one per live source covering all of its batches. */
export interface TrafficSource {
  evidence_id: string | null;
  ingest_source_id: string | null;
  batches: number;
  filename: string;
  format: EvidenceFormat;
  records: number;
  rows: number;
  first_seen: string | null;
  last_seen: string | null;
  derived_from_id: string | null;
}

export interface TrafficSummary {
  conversations: number;
  rows: number;
  excluded_records: number;
  matched_records: number;
  sources: TrafficSource[];
  hosts: number;
  bytes: number;
  first_seen: string | null;
  last_seen: string | null;
  by_proto: Record<string, number>;
  events_by_protocol: Record<string, number>;
}

/** Zeek connection states, in words. Unknown states are shown as Zeek wrote them. */
export const CONN_STATE: Record<string, string> = {
  S0: "no reply",
  S1: "established, not closed",
  SF: "completed",
  REJ: "rejected",
  S2: "established, originator closed",
  S3: "established, responder closed",
  RSTO: "established, originator reset",
  RSTR: "established, responder reset",
  RSTOS0: "originator SYN then reset",
  RSTRH: "responder SYN-ACK then reset",
  SH: "originator SYN then FIN",
  SHR: "responder SYN-ACK then FIN",
  OTH: "midstream, no handshake seen",
};

// --- historical imports (M4) ------------------------------------------------------------------

/** Formats whose records land in the traffic tables. */
export const TRAFFIC_FORMATS: EvidenceFormat[] = ["pcap", "zeek_log", "flow_csv", "sysmon"];
/** Formats that are CSV text and can be imported as flows with a chosen mapping. */
export const CSV_FORMATS: EvidenceFormat[] = ["inventory_csv", "flow_csv", "unknown"];

export interface ImportProfile {
  id: string;
  name: string;
  description: string;
  builtin: boolean;
  mapping: Record<string, string[]>;
}

export interface ImportTemplate {
  id: string;
  title: string;
  source: string;
  purpose: string;
  query: string;
  profile: string;
  notes: string;
}

export interface CsvColumns {
  columns: string[];
  detected_profile: string | null;
  fields: Record<string, string>;
  required: string[];
}

export interface WindowSummary {
  start: string;
  end: string;
  records: number;
  pairs: number;
  bytes: number;
  sources: TrafficSource[];
}

export interface PairChange {
  orig_h: string;
  resp_h: string;
  proto: string;
  resp_p: number;
  service: string;
  a_records: number;
  b_records: number;
  a_bytes: number;
  b_bytes: number;
  a_first: string | null;
  a_last: string | null;
  b_first: string | null;
  b_last: string | null;
}

export interface TrafficComparison {
  a: WindowSummary;
  b: WindowSummary;
  new_in_b: { total: number; items: PairChange[] };
  not_seen_in_b: { total: number; items: PairChange[] };
  changed: { total: number; items: PairChange[] };
  unchanged: number;
  truncated: boolean;
}

/** Which column each field would read under a profile, or null when a required one is missing. */
export function resolveProfile(columns: string[], profile: ImportProfile, required: string[]): Record<string, string> | null {
  const lower = columns.map((c) => c.trim().toLowerCase());
  const out: Record<string, string> = {};
  for (const [field, candidates] of Object.entries(profile.mapping)) {
    const hit = candidates.find((c) => lower.includes(c.trim().toLowerCase()));
    if (hit) out[field] = columns[lower.indexOf(hit.trim().toLowerCase())] ?? hit;
  }
  return required.every((f) => f in out) ? out : null;
}

// --- entity resolution (M4) -------------------------------------------------------------------

export type CandidateConfidence = "low" | "moderate" | "high";

export interface AssetBrief {
  id: string;
  name: string;
  asset_type: string;
  source_kind: SourceKind;
  identifier_count: number;
  observation_count: number;
}

export interface CandidateEvidence {
  kind: string;
  detail: string;
  a_values: string[];
  b_values: string[];
  sources: string[];
}

export interface ResolutionDecision {
  id: string;
  asset_a_id: string;
  asset_b_id: string;
  reason: string;
  created_at: string;
  created_by: string;
}

export interface MergeCandidate {
  asset_a: AssetBrief;
  asset_b: AssetBrief;
  confidence: CandidateConfidence;
  ip_only: boolean;
  supporting: CandidateEvidence[];
  conflicting: CandidateEvidence[];
  rationale: string;
  decision: ResolutionDecision | null;
}

export interface ResolutionAction {
  id: string;
  kind: "merge" | "split";
  source_asset_id: string;
  target_asset_id: string;
  source_name: string;
  target_name: string;
  reason: string;
  created_at: string;
  created_by: string;
  created_by_name: string;
  undone_at: string | null;
  undone_by: string | null;
  moved: Record<string, number>;
  source_exists: boolean;
  target_exists: boolean;
}

export interface UndoResult {
  action: ResolutionAction;
  not_restored: Record<string, string[]>;
}

/** "3 identifiers, 1 relationship" from a merge or split record's counts. */
export function movedSummary(moved: Record<string, number>): string {
  const parts = Object.entries(moved)
    .filter(([, n]) => n > 0)
    .map(([key, n]) => {
      const text = label(key);
      return `${n} ${n === 1 ? text.replace(/s( removed| added)?$/, "$1") : text}`;
    });
  return parts.length ? parts.join(", ") : "nothing besides the record itself";
}

const SKIPPED_LABEL: Record<string, [string, string]> = {
  identifiers: ["identifier", "identifiers"],
  relationships: ["relationship", "relationships"],
  map_nodes: ["map position", "map positions"],
  host_observations: ["observation", "observations"],
  host_suggestions: ["observation suggestion", "observation suggestions"],
  service_observations: ["service", "services"],
  notes: ["note", "notes"],
  decisions: ["not-the-same decision", "not-the-same decisions"],
};

/** One sentence for an undo that could not put everything back. Empty when it did. */
export function notRestoredText(skipped: Record<string, string[]>): string {
  const parts = Object.entries(skipped)
    .filter(([, ids]) => ids.length > 0)
    .map(([key, ids]) => {
      const [one, many] = SKIPPED_LABEL[key] ?? [label(key), label(key)];
      return `${ids.length} ${ids.length === 1 ? one : many}`;
    });
  return parts.length
    ? `Left in place because later changes touched them: ${parts.join(", ")}.`
    : "";
}

// --- live ingestion ---------------------------------------------------------------------------

export type IngestKind = "zeek" | "sysmon";

export interface IngestSource {
  id: string;
  name: string;
  kind: IngestKind;
  description: string;
  /** Push sources have a token; folder sources read a folder on the host instead. */
  token_prefix: string | null;
  folder_path: string | null;
  last_scan_at: string | null;
  last_scan_error: string;
  service_user_id: string;
  created_at: string;
  created_by: string;
  revoked_at: string | null;
  last_seen_at: string | null;
  batches: number;
  bytes_received: number;
  pending_jobs: number;
  failed_jobs: number;
  last_error: string;
}

export interface FolderSourceFile {
  rel_path: string;
  size_bytes: number;
  outcome: "read" | "duplicate" | "skipped" | "failed";
  note: string;
  evidence_id: string | null;
  seen_at: string;
}

export interface LogFolders {
  mounted: boolean;
  folders: string[];
}

export interface IngestSourceToken {
  source: IngestSource;
  token: string;
}

export const INGEST_KIND_LABEL: Record<IngestKind, string> = {
  zeek: "Zeek logs",
  sysmon: "Sysmon events",
};

export type EndpointKind =
  | "process_create"
  | "network_connect"
  | "process_access"
  | "file_create"
  | "registry_set"
  | "dns_query";

export const ENDPOINT_KIND_LABEL: Record<EndpointKind, string> = {
  process_create: "Process started",
  network_connect: "Network connection",
  process_access: "Process access",
  file_create: "Credential file written",
  registry_set: "Registry value set",
  dns_query: "DNS query",
};

export interface EndpointEvent {
  id: string;
  evidence_id: string;
  ts: string;
  computer: string;
  event_id: number;
  kind: EndpointKind;
  process_guid: string;
  parent_process_guid: string;
  image: string;
  command_line: string;
  parent_image: string;
  parent_command_line: string;
  user_name: string;
  target: string;
  granted_access: string;
  hashes: string;
  orig_h: string;
  orig_p: number | null;
  resp_h: string;
  resp_p: number | null;
  proto: string;
  extra: Record<string, unknown>;
}

/** The file name of a Windows or POSIX path, for compact tables. */
export function baseName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

/** A one-line description of what an endpoint event did, built only from its own fields. */
export function endpointSummary(e: EndpointEvent): string {
  const text = (k: string) => (typeof e.extra[k] === "string" ? (e.extra[k] as string) : "");
  switch (e.kind) {
    case "process_create":
      return e.parent_image ? `started by ${baseName(e.parent_image)}` : "started";
    case "network_connect": {
      const dir = e.extra.initiated === false ? "accepted from" : "connected to";
      const peer = e.extra.initiated === false ? e.orig_h : e.resp_h;
      const port = e.extra.initiated === false ? e.orig_p : e.resp_p;
      const name = text(e.extra.initiated === false ? "source_hostname" : "destination_hostname");
      return `${dir} ${peer}${port !== null ? `:${port}` : ""}/${e.proto || "?"}${name ? ` (${name})` : ""}`;
    }
    case "process_access":
      return `opened ${baseName(e.target)}${e.granted_access ? ` with access ${e.granted_access}` : ""}`;
    case "file_create":
      return `wrote ${e.target}`;
    case "registry_set":
      return `set ${e.target}${text("details") ? ` to ${text("details")}` : ""}`;
    case "dns_query": {
      const answers = Array.isArray(e.extra.answers) ? (e.extra.answers as unknown[]).map(String) : [];
      return `looked up ${e.target}${answers.length ? `: ${answers.join(", ")}` : ""}`;
    }
  }
}

export interface ForwarderExample {
  title: string;
  file: string;
  text: string;
}

/**
 * Example forwarder configurations for a live source. These are text for the operator to copy;
 * nothing here runs. The token is only known right after it is created or replaced.
 */
export function forwarderExamples(kind: IngestKind, origin: string, token: string): ForwarderExample[] {
  const url = `${origin}/api/v1/ingest`;
  const u = new URL(url);
  const tls = u.protocol === "https:";
  const port = u.port || (tls ? "443" : "80");
  const curl: ForwarderExample = {
    title: "Test with curl",
    file: "shell",
    text: [
      `curl -sS -X POST ${url} \\`,
      `  -H 'Authorization: Bearer ${token}' \\`,
      `  -H 'Content-Type: application/x-ndjson' \\`,
      `  --data-binary @events.ndjson`,
    ].join("\n"),
  };
  if (kind === "zeek") {
    return [
      {
        title: "Vector on the Zeek sensor (Zeek writing JSON logs)",
        file: "vector.toml",
        text: [
          "[sources.zeek]",
          'type = "file"',
          'include = ["/opt/zeek/logs/current/*.log"]',
          "",
          "[sinks.cartographer]",
          'type = "http"',
          'inputs = ["zeek"]',
          `uri = "${url}"`,
          'method = "post"',
          'compression = "gzip"',
          'encoding.codec = "json"',
          'framing.method = "newline_delimited"',
          'auth.strategy = "bearer"',
          `auth.token = "${token}"`,
          "batch.max_bytes = 4000000",
          "batch.timeout_secs = 10",
        ].join("\n"),
      },
      curl,
    ];
  }
  return [
    {
      title: "Fluent Bit on the Windows host",
      file: "fluent-bit.conf",
      text: [
        "[INPUT]",
        "    Name         winevtlog",
        "    Channels     Microsoft-Windows-Sysmon/Operational",
        "    Interval_Sec 1",
        "    DB           C:\\fluent-bit\\sysmon.sqlite",
        "",
        "[OUTPUT]",
        "    Name        http",
        "    Match       *",
        `    Host        ${u.hostname}`,
        `    Port        ${port}`,
        "    URI         /api/v1/ingest",
        "    Format      json_lines",
        "    Compress    gzip",
        `    Header      Authorization Bearer ${token}`,
        `    tls         ${tls ? "On" : "Off"}`,
        ...(tls ? ["    tls.verify  On"] : []),
      ].join("\n"),
    },
    curl,
  ];
}

// --- analyst notes on assets ------------------------------------------------------------------

/** An analyst assertion: free text with its author. Shown as text, never as HTML. */
export interface AssetNote {
  id: string;
  asset_id: string;
  asset_name: string;
  body: string;
  pinned: boolean;
  created_at: string;
  created_by: string;
  created_by_name: string;
  updated_at: string | null;
  updated_by: string | null;
  updated_by_name: string;
  version: number;
  revisions: number;
  can_edit: boolean;
}

export interface AssetNoteRevision {
  version: number;
  body: string;
  written_at: string;
  written_by: string;
  written_by_name: string;
  replaced_at: string;
  replaced_by: string;
  replaced_by_name: string;
}

/** "Alex, 12/13/2026 …, edited by Sam …" for a note's byline. */
export function noteByline(n: AssetNote, when: (ts: string) => string): string {
  const first = `${n.created_by_name || "unknown"}, ${when(n.created_at)}`;
  if (!n.updated_at) return first;
  const by = n.updated_by && n.updated_by !== n.created_by ? ` by ${n.updated_by_name || "unknown"}` : "";
  return `${first} (changed${by} ${when(n.updated_at)})`;
}

// --- baselines --------------------------------------------------------------------------------

export type BaselineStatus = "queued" | "running" | "ready" | "failed";
export type Level = "low" | "medium" | "high";

export interface Baseline {
  id: string;
  name: string;
  description: string;
  train_start: string;
  train_end: string;
  status: BaselineStatus;
  error: string;
  stats: {
    entries?: Record<string, number>;
    addresses?: number;
    peer_groups?: string[];
    truncated_facets?: string[];
    training_days?: number;
    ip_reference?: { id: string; filename: string; loaded_at: string }[];
    counts_paired_once?: boolean;
    updates?: number;
    imports_read?: number;
    last_update_at?: string;
  };
  created_at: string;
  created_by: string;
  created_by_name: string;
  computed_at: string | null;
  /** Keeps reading imports that finish after it was computed (ADR 0038). */
  follows_new_data: boolean;
}

/** One import a following baseline read, and what it changed. */
export interface BaselineUpdate {
  job_id: string;
  evidence_id: string;
  filename: string;
  live_source: string;
  created_at: string;
  added: number;
  changed: number;
  removed: number;
  unpaired: number;
}

// --- live traffic -------------------------------------------------------------------------------

export interface LivePair {
  orig_h: string;
  resp_h: string;
  orig_asset_id: string | null;
  orig_asset_name: string;
  resp_asset_id: string | null;
  resp_asset_name: string;
  connections: number;
  answered: number;
  bytes: number;
  services: string[];
  first_seen: string;
  last_seen: string;
  /** Connections per slice of the window, oldest first. */
  activity: number[];
  /** Whether the chosen baseline had this pair before the window; null without a baseline. */
  known: boolean | null;
}

export interface LiveBatch {
  job_id: string;
  evidence_id: string;
  filename: string;
  live_source: string;
  folder: boolean;
  finished_at: string;
  records: number;
}

export interface LiveTraffic {
  now: string;
  newest_record: string | null;
  newest_batch: string | null;
  window_start: string | null;
  window_end: string | null;
  slice_seconds: number;
  pairs: LivePair[];
  pairs_total: number;
  connections: Conversation[];
  connections_total: number;
  batches: LiveBatch[];
  matched_records: number;
  baseline_id: string | null;
  baseline_name: string;
  baseline_follows: boolean;
}

export interface BaselineEntry {
  facet: string;
  subject: string;
  value: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface Deviation {
  facet: string;
  subject: string;
  value: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
  evidence_ids: string[];
  level: Level;
  reason: string;
  peer_group: string;
  group_hosts: number;
  suppressed_by: string | null;
  asset_id: string | null;
  asset_name: string;
}

export interface DeviationPage {
  baseline_id: string;
  start: string;
  end: string;
  items: Deviation[];
  total: number;
  offset: number;
  limit: number;
  suppressed: number;
  by_facet: Record<string, number>;
  truncated_facets: string[];
  skipped_facets: string[];
  reference_changed: boolean;
}

export interface BaselineComparison {
  a: Baseline;
  b: Baseline;
  added: BaselineEntry[];
  added_by_facet: Record<string, number>;
  dropped: BaselineEntry[];
  dropped_by_facet: Record<string, number>;
}

export interface Suppression {
  id: string;
  facet: string;
  subject: string;
  value: string;
  reason: string;
  created_at: string;
  created_by: string;
  created_by_name: string;
  expires_at: string | null;
}

/** Mirrors FACETS in core/baseline.py: whose behaviour it is, and what they did. */
export const FACET_TEXT: Record<string, [string, string]> = {
  new_host: ["address", "was not seen in training"],
  peer_out: ["address", "talked to"],
  port_out: ["address", "used outbound port"],
  service_in: ["address", "answered on port"],
  hour: ["address", "was active at"],
  dns: ["address", "looked up"],
  tls_sni: ["address", "opened TLS to server name"],
  tls_version: ["address", "used TLS version"],
  tls_ja3: ["address", "sent TLS client fingerprint (JA3)"],
  tls_ja4: ["address", "sent TLS client fingerprint (JA4)"],
  tls_ja3s: ["address", "answered TLS with server fingerprint (JA3S)"],
  asn_out: ["address", "talked to network"],
  country_out: ["address", "talked to address space registered in"],
  kerberos: ["account", "requested Kerberos tickets for"],
  account_host: ["account", "ran processes on"],
  process_port: ["computer", "had a process connect out"],
  port_out_group: ["peer group", "used outbound port"],
  service_in_group: ["peer group", "answered on port"],
};

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** The viewer's zone as an offset from UTC right now, for showing UTC hour buckets locally. */
export interface LocalOffset {
  minutes: number;
  abbr: string;
}

/**
 * "Wed 03:00 UTC" for an hour-of-week value (Monday 00:00 UTC is 0). Baselines count hours in
 * UTC so they do not shift with daylight saving; with a local offset the same hour is also given
 * in the viewer's zone, at today's offset: "Wed 03:00 UTC (Tue 22:00 EST)".
 */
export function hourOfWeek(value: string, local?: LocalOffset): string {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > 167) return value;
  const utc = `${DAYS[Math.floor(n / 24)]} ${String(n % 24).padStart(2, "0")}:00 UTC`;
  if (!local || local.abbr === "UTC") return utc;
  const week = 7 * 24 * 60;
  const m = (((n * 60 + local.minutes) % week) + week) % week;
  const at = `${DAYS[Math.floor(m / 1440)]} ${String(Math.floor((m % 1440) / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
  return `${utc} (${at} ${local.abbr})`;
}

/** One line for a deviation: "10.0.0.1 used outbound port 4444/tcp". */
export function deviationText(d: Pick<Deviation, "facet" | "subject" | "value">, local?: LocalOffset): string {
  const [, verb] = FACET_TEXT[d.facet] ?? ["", label(d.facet)];
  if (d.facet === "new_host") return `${d.subject} ${verb}`;
  const value = d.facet === "hour" ? hourOfWeek(d.value, local) : d.value;
  return `${d.subject} ${verb} ${value}`;
}

export interface ReferenceFile {
  name: string;
  size: number;
  file_format: string | null;
  format_label: string;
}

export interface IpReferenceSet {
  id: string;
  filename: string;
  file_format: string;
  sha256: string;
  size: number;
  attribution: string;
  status: "queued" | "loading" | "ready" | "failed";
  error: string;
  provides_asn: boolean;
  provides_country: boolean;
  networks: number;
  active: boolean;
  loaded_at: string;
  loaded_by: string;
}

export interface IpReferenceOverview {
  folder: string;
  files: ReferenceFile[];
  sets: IpReferenceSet[];
}

/** "ASN and country", "ASN", "country" or "nothing usable" for a loaded set. */
export function referenceProvides(s: Pick<IpReferenceSet, "provides_asn" | "provides_country">): string {
  const parts = [s.provides_asn && "ASN", s.provides_country && "country"].filter(Boolean);
  return parts.length ? parts.join(" and ") : "nothing usable";
}

export interface ProfileEntry {
  subject: string;
  value: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
}

/** An account found in records tied to a device (Sysmon user, Kerberos client). Not a logon session. */
export interface AccountSeen {
  account: string;
  source: "sysmon" | "kerberos" | string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
  system: boolean;
  evidence_ids: string[];
  detail: string;
}

export interface DeviceProfile {
  asset_id: string;
  addresses: string[];
  names: string[];
  baseline: { id: string; name: string; train_start: string; train_end: string } | null;
  facets: Record<string, { total: number; items: ProfileEntry[] }>;
  accounts: AccountSeen[];
}

export interface SummaryFacet {
  entries: number;
  subjects: number;
  top: { value: string; subjects: number; count: number }[];
}

/** How an account was seen, in words, for the device panel. */
export function accountSource(a: Pick<AccountSeen, "source" | "detail">): string {
  if (a.source === "kerberos") return `requested Kerberos tickets from this device's address (${a.detail})`;
  if (a.source === "sysmon") return `named in Sysmon events from this computer${a.detail ? ` (${a.detail.replace(/_/g, " ")})` : ""}`;
  return a.source;
}

export interface DetectionRule {
  id: string;
  title: string;
  techniques: string[];
  level: Level;
  needs: string;
  description: string;
  data_present: boolean;
  /** "builtin" for the fixed rules, "sigma" for rules analysts added. */
  source: "builtin" | "sigma" | string;
  enabled: boolean;
}

/** Records that match a rule. The match is read from the records; intent is not claimed. */
export interface DetectionHit {
  rule: string;
  title: string;
  techniques: string[];
  rule_source: "builtin" | "sigma" | string;
  ts: string;
  last_ts: string | null;
  subject: string;
  summary: string;
  level: Level;
  evidence_id: string | null;
  record_kind: "endpoint_event" | "protocol_event" | string;
  record_id: string | null;
  computer: string;
  address: string;
  image: string;
  command_line: string;
  parent_image: string;
  parent_command_line: string;
  user_name: string;
  process_guid: string;
  count: number;
  related: string[];
  suppressed_by: string | null;
}

export interface DetectionPage {
  start: string;
  end: string;
  items: DetectionHit[];
  total: number;
  offset: number;
  limit: number;
  suppressed: number;
  by_rule: Record<string, number>;
  truncated_rules: string[];
  /** Sigma rules that could not run, with the reason. */
  failed_rules: Record<string, string>;
}

export interface ProcessTree {
  process: EndpointEvent | null;
  ancestors: EndpointEvent[];
  missing_parent: boolean;
  children: EndpointEvent[];
  activity: EndpointEvent[];
}

/** Suppressions for detections share the baseline table, with the facet "rule:<id>". */
export const RULE_FACET = "rule:";

export function isRuleFacet(facet: string): boolean {
  return facet.startsWith(RULE_FACET);
}

export type HitScope = "exact" | "subject" | "process";

/**
 * The suppression that hides a hit. "exact" is this process name on this host, "subject" is
 * any match of the rule on this host, "process" is this process name on any host. Hits with no
 * process (network rules) can only be hidden per host.
 */
export function hitSuppression(
  hit: Pick<DetectionHit, "rule" | "subject" | "image">,
  scope: HitScope,
  reason: string,
): { facet: string; subject: string; value: string; reason: string } {
  const value = hit.image ? baseName(hit.image).toLowerCase() : "";
  return {
    facet: RULE_FACET + hit.rule,
    subject: scope === "process" && value ? "" : hit.subject,
    value: scope === "subject" ? "" : value,
    reason: reason.trim(),
  };
}

export interface RoleSignal {
  kind: "service" | "protocol" | "scan" | string;
  detail: string;
  weight: number;
  strength: number;
  contribution: number;
  clients: number;
  records: number;
  evidence_ids: string[];
}

export interface RoleCandidate {
  role: string;
  label: string;
  asset_type: string;
  score: number;
  signals: RoleSignal[];
}

/** A rules-based estimate; never applied to an asset without an analyst accepting it. */
export interface RoleAssessment {
  id: string;
  asset_id: string;
  asset_name: string;
  window_start: string;
  window_end: string;
  method: string;
  server_score: number;
  roles: RoleCandidate[];
  basis: {
    services_answered?: number;
    inbound_clients?: number;
    outbound_peers?: number;
    protocol_records?: number;
    scanned_open_ports?: number;
    previously_rejected?: string;
  };
  current_type: string;
  suggested_type: string;
  state: "pending" | "accepted" | "rejected" | "superseded" | "informational";
  review_note: string;
  created_at: string;
  reviewed_at: string | null;
}

// --- Device identification (ADR 0033) ----------------------------------------------------------

export type DeviceAttr = "os" | "os_version" | "device_class" | "vendor" | "model";

export interface DeviceSignal {
  source: string;
  rule: string;
  /** The value as recorded (a user agent, a host name, a DNS name). Untrusted text. */
  observed: string;
  weight: number;
  claims: Partial<Record<DeviceAttr, string>>;
  note: string;
  records: number;
  evidence_ids: string[];
}

export interface DeviceAttribute {
  value: string;
  score: number;
  level: "high" | "medium" | "low";
  contested: boolean;
  candidates: { value: string; score: number; signals: number[] }[];
}

/** A rules-based identification; never applied to an asset without an analyst accepting it. */
export interface DeviceIdentification {
  id: string;
  asset_id: string;
  asset_name: string;
  window_start: string;
  window_end: string;
  method: string;
  label: string;
  device_class: string;
  os: string;
  os_version: string;
  vendor: string;
  model: string;
  confidence: number;
  attributes: { values: Partial<Record<DeviceAttr, DeviceAttribute>>; signals: DeviceSignal[] };
  basis: {
    names?: string[];
    macs?: string[];
    addresses?: string[];
    missing?: string[];
    random_macs?: number;
    previously_rejected?: string;
    [key: string]: unknown;
  };
  current_type: string;
  suggested_type: string;
  state: "pending" | "accepted" | "rejected" | "superseded" | "informational";
  review_note: string;
  created_at: string;
  reviewed_at: string | null;
}

/** Device class names in words. */
export const DEVICE_CLASSES: Record<string, string> = {
  computer: "Computer", laptop: "Laptop", server: "Server", virtual_machine: "Virtual machine",
  mobile: "Phone or tablet", phone: "Phone", tablet: "Tablet", tv: "TV", media_player: "Media player",
  smart_speaker: "Smart speaker", game_console: "Game console", printer: "Printer", camera: "Camera",
  network: "Network device", router: "Router", access_point: "Access point", storage: "Network storage",
  iot: "Smart home or IoT device", sbc: "Single-board computer",
};

/** "72%" for a 0..1 score. */
export function scorePercent(score: number): string {
  return `${Math.round(Math.min(1, Math.max(0, score)) * 100)}%`;
}

/** One line on what a role signal rests on: "13 clients, 40 sessions" or "12 records". */
export function signalBasis(s: Pick<RoleSignal, "kind" | "clients" | "records">): string {
  if (s.kind === "scan") return "seen open in a scan, not in traffic";
  const parts = [];
  if (s.clients) parts.push(`${s.clients} client${s.clients === 1 ? "" : "s"}`);
  if (s.records) parts.push(`${s.records} ${s.kind === "service" ? "session" : "record"}${s.records === 1 ? "" : "s"}`);
  return parts.join(", ");
}

// --- Hunting views -------------------------------------------------------------------------

export type HuntWho = { address: string; asset_id: string | null; asset_name: string | null; asset_type: string | null };
export type HuntCounts = {
  count: number; first_seen: string | null; last_seen: string | null; bytes: number; evidence_ids: string[];
};
export type HuntWindow = { start: string; end: string; records: number; truncated: boolean };
export type AdminPair = HuntCounts & {
  source: HuntWho; target: HuntWho; port: number; protocol: string; technique: string; new: boolean;
  source_external: boolean;
};
export type AdminActivity = HuntWindow & {
  earlier_start: string; earlier_records: number; pairs: AdminPair[]; total: number;
  fan_out: { source: HuntWho; targets: number }[]; fan_out_at: number;
};
export type ExposedHost = HuntCounts & { host: HuntWho; port: number; external_sources: number; edge_device: boolean };
export type EdgeOutbound = HuntCounts & { device: HuntWho; destination: string; port: number };
export type EdgeManagement = HuntCounts & { source: HuntWho; device: HuntWho; port: number };
export type EdgeExposure = HuntWindow & {
  edge_devices: number; exposed: ExposedHost[]; edge_outbound: EdgeOutbound[]; edge_management: EdgeManagement[];
};
export type RareDestination = HuntCounts & { destination: string; sources: HuntWho[]; ports: number[] };
export type PeriodicFlow = HuntCounts & {
  source: HuntWho; destination: string; port: number; regularity: number; median_gap_seconds: number;
  gap_cv: number; bytes_per_connection: number; destination_sources: number;
};
export type RareAndSlow = HuntWindow & {
  rare: RareDestination[]; rare_total: number; periodic: PeriodicFlow[]; periodic_total: number;
  external_destinations: number; min_connections: number; min_span_hours: number; max_gap_cv: number;
};
export type CoverageState = "rule_with_data" | "view_with_data" | "no_data";
export type CoverageRow = {
  technique: string; name: string; tactic: string; state: CoverageState;
  rules: { id: string; title: string; data_present: boolean; hits: number }[];
  views: { id: string; title: string; data_present: boolean }[];
};
export type Coverage = { start: string; end: string; techniques: CoverageRow[]; attribution: string };

/** "web-01 (10.30.0.10)" when the address belongs to an asset, else the address. */
export function whoText(w: HuntWho): string {
  return w.asset_name ? `${w.asset_name} (${w.address})` : w.address;
}

/** A gap in seconds as a short duration: "45 s", "15 min", "2.5 h", "3 d". */
export function gapText(seconds: number): string {
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 90 * 60) return `${Math.round(seconds / 60)} min`;
  if (seconds < 36 * 3600) return `${Number((seconds / 3600).toFixed(1))} h`;
  return `${Number((seconds / 86400).toFixed(1))} d`;
}

export const COVERAGE_STATE: Record<CoverageState, string> = {
  rule_with_data: "Rule, data present",
  view_with_data: "Hunting view only, data present",
  no_data: "Covered, but no matching data here",
};

/** Techniques grouped by tactic, keeping the server's order. */
export function byTactic(rows: CoverageRow[]): [string, CoverageRow[]][] {
  const out: [string, CoverageRow[]][] = [];
  for (const r of rows) {
    const last = out[out.length - 1];
    if (last && last[0] === r.tactic) last[1].push(r);
    else out.push([r.tactic, [r]]);
  }
  return out;
}

// --- Hunt notebooks ------------------------------------------------------------------------

export type HuntOutcome = "nothing_found" | "explained" | "escalated";
export type HuntView = "admin" | "edge" | "rare" | "periodic" | "coverage";
export type Hunt = {
  id: string; title: string; hypothesis: string; techniques: string[]; status: "open" | "concluded";
  outcome: HuntOutcome | null; conclusion: string; created_at: string; created_by: string;
  created_by_name: string; updated_at: string | null; updated_by_name: string; concluded_at: string | null;
  concluded_by_name: string; version: number; entries: number; can_edit: boolean;
};
export type HuntEntry = {
  id: string; kind: "note" | "view"; body: string; view: HuntView | null;
  window_start: string | null; window_end: string | null;
  snapshot_rows: { text: string; count: number; evidence_ids: string[] }[];
  snapshot_total: number; snapshot_records: number; snapshot_truncated: boolean; evidence_ids: string[];
  created_at: string; created_by: string; created_by_name: string;
  retracted_at: string | null; retracted_by_name: string; retract_reason: string; can_retract: boolean;
};
export type HuntDetail = { hunt: Hunt; entries: HuntEntry[] };

export const HUNT_OUTCOME: Record<HuntOutcome, string> = {
  nothing_found: "Nothing found",
  explained: "Activity explained",
  escalated: "Escalated",
};
export const HUNT_VIEW: Record<HuntView, string> = {
  admin: "Admin protocols",
  edge: "Edge exposure",
  rare: "Rare destinations",
  periodic: "Connections on a steady clock",
  coverage: "ATT&CK coverage",
};

/** Technique IDs typed by an analyst, as the API accepts them: "t1021.001, T1071" -> ["T1021.001", "T1071"]. */
export function parseTechniques(text: string): { ok: string[]; bad: string[] } {
  const ok: string[] = [];
  const bad: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    if (!raw) continue;
    const t = raw.toUpperCase();
    if (/^T\d{4}(\.\d{3})?$/.test(t)) { if (!ok.includes(t)) ok.push(t); } else bad.push(raw);
  }
  return { ok, bad };
}

/** "Concluded by Dana: Activity explained" or "Open since <date>". */
export function huntState(h: Pick<Hunt, "status" | "outcome" | "concluded_by_name">): string {
  if (h.status === "open" || !h.outcome) return "Open";
  return `${HUNT_OUTCOME[h.outcome]}${h.concluded_by_name ? `, concluded by ${h.concluded_by_name}` : ""}`;
}

// --- active discovery (M5) --------------------------------------------------------------------

export interface ScanProfile {
  id: string;
  label: string;
  description: string;
  ports: "none" | "optional" | "required";
  needs_raw: boolean;
  available: boolean;
}

export interface DiscoveryStatus {
  enabled: boolean;
  scanner: {
    reachable: boolean;
    error: string;
    nmap_version: string;
    allowed: string[];
    raw: boolean;
    max_addresses: number;
    max_rate: number;
  };
  profiles: ScanProfile[];
  can_scan: boolean;
  can_manage: boolean;
  max_addresses: number;
  max_rate: number;
}

export interface DiscoveryScope {
  id: string;
  cidr: string;
  kind: "allow" | "exclude";
  label: string;
  created_at: string;
  created_by_name: string;
}

export type ScanStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface ScanJob {
  id: string;
  profile: string;
  targets: string[];
  exclusions: string[];
  ports: string;
  max_rate: number;
  host_timeout: number;
  address_count: number;
  authorization: string;
  status: ScanStatus;
  cancel_requested: boolean;
  requested_at: string;
  requested_by: string;
  requested_by_name: string;
  started_at: string | null;
  finished_at: string | null;
  error: string;
  scanner_version: string;
  evidence_id: string | null;
  import_job_id: string | null;
  import_status: JobStatus | null;
  observations: number;
}

/** Split a typed list of addresses and ranges on commas, spaces or new lines. */
export function splitTargets(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean))];
}

/** "Waiting for the scanner", "Scanning", ... for a scan job's state. */
export function scanStatusText(j: Pick<ScanJob, "status" | "cancel_requested" | "import_status">): string {
  if (j.status === "running") return j.cancel_requested ? "Stopping" : "Scanning";
  if (j.status === "queued") return "Waiting for the scanner";
  if (j.status === "cancelled") return "Cancelled";
  if (j.status === "failed") return "Failed";
  if (j.import_status === "queued" || j.import_status === "running") return "Done, parsing results";
  if (j.import_status === "failed") return "Done, parsing failed";
  return "Done";
}


// --- AI gateway (ADR 0015) ---------------------------------------------------------------------

export interface AiRelayState {
  reachable: boolean;
  error: string;
  allowed: string[];
  allow_remote: boolean;
  key_set: boolean;
}

export interface AiSettings {
  enabled: boolean;
  base_url: string;
  model: string;
  location: "local" | "remote";
  remote_acknowledged_at: string | null;
  remote_acknowledged_by: string;
  max_output_tokens: number;
  temperature: number;
  context_window: number;
  structured_output: boolean;
  updated_at: string | null;
  updated_by: string;
}

export interface AiAdminOverview {
  operator_enabled: boolean;
  relay: AiRelayState;
  settings: AiSettings;
}

export interface AiModels {
  models: string[];
  addresses: string[];
  external: boolean;
}

export interface AiTestResult {
  ok: boolean;
  reply: string;
  model: string;
  duration_ms: number | null;
  error: string;
}

export interface AiStatus {
  available: boolean;
  reason: string;
  model: string;
  provider_host: string;
  location: "local" | "remote";
  workspace_enabled: boolean;
  can_manage: boolean;
}

export interface AiRequest {
  id: string;
  feature: string;
  subject_type: string;
  subject_id: string;
  requested_by: string;
  requested_by_name: string;
  requested_at: string;
  status: "queued" | "running" | "succeeded" | "failed";
  base_url: string;
  model: string;
  location: "local" | "remote";
  system_prompt: string;
  input_text: string;
  input_sha256: string;
  output_text: string;
  response_model: string;
  finish_reason: string;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  duration_ms: number | null;
  error: string;
  finished_at: string | null;
}

export const AI_FEATURE_LABEL: Record<string, string> = {
  explain_command: "Explain a command line",
  explain_selection: "Explain part of the map",
  propose_map: "Propose map structure",
};

// --- AI map proposals (ADR 0034) -------------------------------------------------------------

export type AiMapState = "pending" | "accepted" | "rejected" | "discarded" | "superseded";

export interface AiMapSuggestion {
  id: string;
  run_id: string;
  request_id: string;
  kind: "segment" | "asset" | "group" | "relationship";
  state: AiMapState;
  confidence: string;
  /** Plain text from the model, already cut to length and cleaned by the server. */
  payload: {
    name?: string;
    role?: string;
    asset_type?: string;
    rel_type?: string;
    protocol?: string;
    port?: number | null;
    port_note?: string;
    direction_note?: string;
    reason?: string;
    handles?: Record<string, string>;
    members?: string[];
  };
  problem: string;
  facts: { id: string; text: string }[];
  segment_id: string | null;
  asset_id: string | null;
  source_asset_id: string | null;
  target_asset_id: string | null;
  member_ids: string[];
  names: Record<string, string>;
  model: string;
  location: "local" | "remote";
  applied: Record<string, unknown>;
  review_note: string;
  created_at: string;
  reviewed_by_name: string;
  reviewed_at: string | null;
}

export interface AiMapChunk {
  request_id: string;
  status: AiRequest["status"];
  error: string;
  segments: string[];
  assets: string[];
  facts: number;
  duration_ms: number | null;
}

export interface AiMapRun {
  id: string;
  map_id: string | null;
  status: "running" | "done" | "failed";
  window_start: string;
  window_end: string;
  created_at: string;
  requested_by_name: string;
  model: string;
  location: "local" | "remote";
  chunks: AiMapChunk[];
  counts: Partial<Record<AiMapState, number>>;
  facts: number;
  note: string;
}

export interface AiMapRunDetail extends AiMapRun {
  suggestions: AiMapSuggestion[];
}

/** One line saying what a suggestion proposes, for lists and the map. */
export function aiSuggestionText(s: AiMapSuggestion): string {
  const p = s.payload;
  const n = (id: string | null) => (id ? s.names[id] ?? "a removed record" : "?");
  switch (s.kind) {
    case "segment":
      return [p.name ? `Name ${n(s.segment_id)} "${p.name}"` : n(s.segment_id), p.role && p.role !== "unknown" ? `role ${label(p.role)}` : ""]
        .filter(Boolean)
        .join(", ");
    case "asset":
      return `${n(s.asset_id)}: ${[p.role, p.asset_type ? label(p.asset_type) : "", p.name ? `rename to "${p.name}"` : ""].filter(Boolean).join(", ")}`;
    case "group":
      return `Group "${p.name}": ${s.member_ids.map(n).join(", ")}`;
    case "relationship":
      return `${n(s.source_asset_id)} ${label(p.rel_type ?? "")} ${n(s.target_asset_id)}${p.port ? ` (${p.protocol ? `${p.protocol}/` : ""}${p.port})` : ""}`;
  }
}

/** The host of a provider URL, for labels ("qwen3 on cartographer-ollama"). */
export function aiHost(baseUrl: string): string {
  try {
    return new URL(baseUrl).hostname;
  } catch {
    return baseUrl;
  }
}

export function aiPending(r: Pick<AiRequest, "status">): boolean {
  return r.status === "queued" || r.status === "running";
}

export interface SearchHit {
  kind: "asset" | "segment";
  id: string;
  label: string;
  detail: string;
}

// --- map overlays ----------------------------------------------------------------------------

export type AnnotationKind = "rect" | "ellipse" | "text" | "note" | "arrow" | "freehand";
export type OverlayColor = "accent" | "danger" | "warn" | "ok" | "muted" | "text";
export const OVERLAY_COLORS: OverlayColor[] = ["accent", "danger", "warn", "ok", "muted", "text"];

export interface AnnotationGeometry {
  x: number;
  y: number;
  w: number;
  h: number;
  points?: [number, number][] | null;
}

/** A shape, label or note an analyst drew on a map: an analyst assertion. */
export interface Annotation {
  id: string;
  map_id: string;
  layer: string;
  kind: AnnotationKind;
  geometry: AnnotationGeometry;
  color: OverlayColor;
  body: string;
  created_at: string;
  created_by: string;
  created_by_name: string;
  updated_at: string | null;
  version: number;
  can_edit: boolean;
}

export type PathStatus = "hypothesis" | "supported" | "confirmed" | "disproven";
export const PATH_STATUSES: PathStatus[] = ["hypothesis", "supported", "confirmed", "disproven"];
export const HOP_VERIFICATION = ["asserted", "suspected", "observed", "confirmed", "disproven"] as const;

export interface PathHop {
  id: string;
  seq: number;
  source_asset_id: string;
  target_asset_id: string;
  source_name: string;
  target_name: string;
  technique: string;
  occurred_at: string | null;
  verification: (typeof HOP_VERIFICATION)[number];
  note: string;
  evidence_ids: string[];
  created_by_name: string;
  version: number;
}

/** An analyst's account of adversary movement. Not proof: the status says how far it is backed. */
export interface AdversaryPath {
  id: string;
  name: string;
  description: string;
  status: PathStatus;
  confidence: string;
  color: OverlayColor;
  created_at: string;
  created_by: string;
  created_by_name: string;
  updated_at: string | null;
  version: number;
  hops: PathHop[];
}

export interface ActivityEdge {
  source_asset_id: string;
  target_asset_id: string;
  connections: number;
  bytes: number;
  first_seen: string;
  last_seen: string;
  services: string[];
}

/** Observed connection records for the assets on a map; only what was collected. */
export interface MapActivity {
  range_start: string | null;
  range_end: string | null;
  window_start: string | null;
  window_end: string | null;
  buckets: { start: string; end: string; connections: number }[];
  edges: ActivityEdge[];
  nodes: { asset_id: string; connections: number; peers_off_map: number }[];
  ambiguous_addresses: string[];
  records_read: number;
}

// --- findings, hypotheses, indicators -------------------------------------------------------

export type Severity = "informational" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];
export type FindingVerification = "observed" | "inferred" | "suspected" | "confirmed" | "disproven" | "unresolved";
export const FINDING_VERIFICATIONS: FindingVerification[] = [
  "suspected", "inferred", "observed", "confirmed", "disproven", "unresolved",
];
export type ReviewStatus = "draft" | "in_review" | "approved" | "changes_requested";
export type HypothesisStatus = "open" | "supported" | "refuted" | "inconclusive" | "converted";
export type ConfidenceLevel = "unknown" | "low" | "moderate" | "high";
export const CONFIDENCE_LEVELS: ConfidenceLevel[] = ["unknown", "low", "moderate", "high"];
export type IndicatorType =
  | "ipv4" | "ipv6" | "domain" | "url" | "email" | "md5" | "sha1" | "sha256" | "filename"
  | "file_path" | "registry_key" | "mutex" | "certificate_sha1" | "account" | "yara_rule" | "sigma_rule";
export const INDICATOR_TYPES: IndicatorType[] = [
  "ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "filename", "file_path",
  "registry_key", "mutex", "certificate_sha1", "account", "yara_rule", "sigma_rule",
];
export type Disposition = "unknown" | "benign" | "suspicious" | "malicious";
export const DISPOSITIONS: Disposition[] = ["unknown", "benign", "suspicious", "malicious"];
export type LinkSource = "finding" | "hypothesis";
export type LinkTarget = "asset" | "evidence" | "indicator" | "path" | "hypothesis" | "finding" | "relationship";
export type LinkRole = "affected" | "supporting" | "contradicting" | "related";
export const LINK_ROLES: LinkRole[] = ["affected", "supporting", "contradicting", "related"];

export interface InvestigationLinkOut {
  id: string;
  target_type: LinkTarget;
  target_id: string;
  role: LinkRole;
  note: string;
  label: string;
  detail: string;
  exists: boolean;
  created_by_name: string;
  created_at: string;
}

export interface Finding {
  id: string;
  title: string;
  summary: string;
  description: string;
  severity: Severity;
  confidence: ConfidenceLevel;
  verification: FindingVerification;
  review_status: ReviewStatus;
  techniques: string[];
  impact: string;
  remediation: string;
  evidence_exception: string;
  assigned_to: string | null;
  assigned_to_name: string;
  reviewed_by_name: string;
  reviewed_at: string | null;
  review_note: string;
  created_at: string;
  created_by: string;
  created_by_name: string;
  updated_at: string | null;
  version: number;
  counts: Record<string, number>;
  links: InvestigationLinkOut[];
}

export interface Hypothesis {
  id: string;
  statement: string;
  status: HypothesisStatus;
  confidence: ConfidenceLevel;
  techniques: string[];
  needed_collection: string;
  conclusion: string;
  converted_finding_id: string | null;
  created_at: string;
  created_by_name: string;
  updated_at: string | null;
  version: number;
  counts: Record<string, number>;
  links: InvestigationLinkOut[];
}

export interface Indicator {
  id: string;
  type: IndicatorType;
  value: string;
  description: string;
  disposition: Disposition;
  confidence: ConfidenceLevel;
  severity: Severity;
  source: string;
  tags: string[];
  expires_at: string | null;
  expired: boolean;
  matchable: boolean;
  created_at: string;
  created_by_name: string;
  version: number;
}

export interface IndicatorImportResult {
  dry_run: boolean;
  created: number;
  existing: number;
  errors: number;
  rows: { line: number; type: string; value: string; status: "new" | "exists" | "error"; message: string }[];
}

export interface IndicatorMatches {
  indicator_id: string;
  total: number;
  items: { record_type: string; record_id: string; evidence_id: string; ts: string; field: string; summary: string }[];
}

export interface ReferencedBy {
  source_type: LinkSource;
  source_id: string;
  role: LinkRole;
  label: string;
  detail: string;
}

/** Sum of a record's link counts for one target type, across roles. */
export function linkCount(counts: Record<string, number>, target: LinkTarget, role?: LinkRole): number {
  let n = 0;
  for (const [key, value] of Object.entries(counts)) {
    const [r, t] = [key.slice(0, key.indexOf("_")), key.slice(key.indexOf("_") + 1)];
    if (t === target && (!role || r === role)) n += value;
  }
  return n;
}

/** Sum of a record's link counts for one role, across target types. */
export function roleCount(counts: Record<string, number>, role: LinkRole): number {
  let n = 0;
  for (const [key, value] of Object.entries(counts)) if (key.startsWith(`${role}_`)) n += value;
  return n;
}

/** What a finding still needs before it can be marked confirmed, in plain words. */
export function confirmBlockers(f: Pick<Finding, "review_status" | "evidence_exception" | "counts">): string[] {
  const out: string[] = [];
  if (f.review_status !== "approved") out.push("approval by a reviewer other than the author");
  if (!linkCount(f.counts, "evidence", "supporting") && !f.evidence_exception.trim()) {
    out.push("supporting evidence, or a recorded reason there is none");
  }
  return out;
}

export const words = (s: string): string => s.replaceAll("_", " ");

const ACTION_TEXT: Record<string, string> = {
  "link.created": "Link added",
  "link.deleted": "Link removed",
  "review.submit": "Submitted for review",
  "review.approve": "Approved",
  "review.request_changes": "Changes requested",
  created: "Created",
  updated: "Edited",
  converted: "Turned into a finding",
  imported: "Imported",
};

/** Audit action names in words: "finding.review.approve" reads "Approved". */
export function actionText(action: string): string {
  if (ACTION_TEXT[action]) return ACTION_TEXT[action];
  const rest = action.slice(action.indexOf(".") + 1);
  return ACTION_TEXT[rest] ?? words(rest).replaceAll(".", " ");
}

// --- reports ----------------------------------------------------------------------------------

export type ReportTemplate = "executive" | "technical";

export interface Report {
  id: string;
  title: string;
  template: ReportTemplate;
  summary: string;
  recommendations: string;
  finding_ids: string[];
  map_id: string | null;
  days: number;
  created_at: string;
  created_by_name: string;
  updated_at: string | null;
  version: number;
}

export interface ReportFinding {
  id: string;
  title: string;
  severity: Severity;
  verification: FindingVerification;
  review_status: ReviewStatus;
  confidence: string;
  reviewed_by: string;
  reviewed_at: string | null;
  summary: string;
  description: string;
  impact: string;
  remediation: string;
  techniques: { id: string; name: string }[];
  assets: { id: string; name: string; role: string }[];
  indicators: { id: string; type: string; value: string; disposition: string }[];
  evidence: { id: string; filename: string; sha256: string }[];
  evidence_exception: string;
  created_at: string;
}

/** Everything a report shows, read fresh from the workspace each time. */
export interface ReportContent {
  report: {
    id: string;
    title: string;
    template: ReportTemplate;
    summary: string;
    recommendations: string;
    days: number;
    map_id: string | null;
    version: number;
    scope: string;
  };
  workspace: { id: string; name: string; organization: string; handling_marking: string };
  generated_at: string;
  window: { start: string; end: string };
  counts: {
    findings: number;
    by_severity: Partial<Record<Severity, number>>;
    by_verification: Partial<Record<FindingVerification, number>>;
    approved: number;
    assets: number;
  };
  findings: ReportFinding[];
  techniques: { id: string; name: string }[];
  assets: { id: string; name: string; asset_type: string; criticality: string; assessment_state: string }[];
  indicators: { id: string; type: string; value: string; disposition: string; confidence: string; source: string; description: string }[];
  hypotheses: { id: string; statement: string; status: string; needed_collection: string }[];
  paths: {
    id: string;
    name: string;
    status: string;
    hops: { seq: number; source: string; target: string; technique: string; verification: string; occurred_at: string | null }[];
  }[];
  detections: { rule: string; title: string; matches: number }[];
}

// --- known vulnerabilities (ADR 0037) ----------------------------------------------------------

export type VulnStatus = { nvd_sets: number; nvd_records: number; kev_sets: number; kev_records: number; notice: string };
export type SoftwareSource = { source: string; observed: string; evidence_id: string };
export type SoftwareItem = {
  part: string;
  vendor: string;
  product: string;
  version: string;
  sources: SoftwareSource[];
  backport_possible: boolean;
  inferred: boolean;
};
export type KevEntry = { name: string; date_added: string; due_date: string; required_action: string; ransomware: string };
export type VulnMatch = {
  cve_id: string;
  software: number;
  matched_by: string;
  conditional: boolean;
  all_versions: boolean;
  summary: string;
  published: string;
  cvss_score: number | null;
  cvss_version: string;
  severity: string;
  kev: KevEntry | null;
};
export type AssetVulns = { asset_id: string; status: VulnStatus; software: SoftwareItem[]; matches: VulnMatch[] };
export type WorkspaceVulnRow = {
  asset_id: string;
  asset_name: string;
  asset_type: string;
  software: number;
  matches: number;
  kev: number;
  top_score: number | null;
  top: VulnMatch[];
};
export type WorkspaceVulns = { status: VulnStatus; assets_checked: number; rows: WorkspaceVulnRow[] };
export type VulnSetRow = {
  id: string;
  kind: "nvd" | "kev";
  filename: string;
  sha256: string;
  size: number;
  status: "queued" | "loading" | "ready" | "failed";
  error: string;
  records: number;
  data_version: string;
  loaded_at: string;
};
export type VulnDataOverview = {
  folder: string;
  files: { name: string; size: number; kind: "nvd" | "kev" | null; kind_label: string }[];
  sets: VulnSetRow[];
  notice: string;
};
