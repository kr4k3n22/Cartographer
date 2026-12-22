"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, LayoutGrid, X } from "lucide-react";
import { useState } from "react";
import { Time } from "@/components/Time";
import {
  ASSET_TYPES,
  aiSuggestionText,
  api,
  label,
  type AiMapRun,
  type AiMapRunDetail,
  type AiMapSuggestion,
  type AiStatus,
} from "@/lib/api";

const KIND_TITLE: Record<AiMapSuggestion["kind"], string> = {
  segment: "Segments",
  asset: "Assets",
  group: "Groups",
  relationship: "Relationships",
};
// The relationship types the server accepts for AI suggestions (mapai.REL_TYPES).
const AI_REL_TYPES = [
  "communicates_with", "routes_through", "resolves_to", "hosted_on", "authenticates_to",
  "administers", "depends_on", "accesses_share", "rdp_connection", "smb_connection",
  "ssh_connection", "http_connection", "backs_up_to",
];
const SEGMENT_ROLES = [
  "home_lan", "workstations", "servers", "iot", "media", "guest", "management", "lab", "storage",
  "dmz", "voice", "cameras", "external", "mixed", "unknown",
];

export const aiKey = (workspaceId: string, mapId: string | null) => ["ai-map-suggestions", workspaceId, mapId];

/** Pending AI suggestions for one map. Shared by the panel and the map overlay. */
export function useAiSuggestions(workspaceId: string, mapId: string | null, enabled: boolean) {
  return useQuery({
    queryKey: aiKey(workspaceId, mapId),
    enabled: enabled && Boolean(mapId),
    queryFn: () =>
      api<AiMapSuggestion[]>(`/workspaces/${workspaceId}/ai/map-suggestions`, {
        query: { map_id: mapId ?? "", state: "pending" },
      }),
  });
}

/**
 * Left-panel section: ask the model to propose the map's structure, follow the run, and go
 * through what it proposed. Nothing here changes the map until an analyst accepts an item.
 */
export function AiProposalsPanel({
  workspaceId,
  mapId,
  canEdit,
  pending,
  selected,
  onSelect,
}: {
  workspaceId: string;
  mapId: string;
  canEdit: boolean;
  pending: AiMapSuggestion[];
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const base = `/workspaces/${workspaceId}`;
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const status = useQuery({ queryKey: ["ai-status", base], queryFn: () => api<AiStatus>(`${base}/ai/status`) });
  const runs = useQuery({
    queryKey: ["ai-map-runs", workspaceId, mapId],
    queryFn: () => api<AiMapRun[]>(`${base}/ai/map-proposals`, { query: { map_id: mapId } }),
    refetchInterval: (q) => (q.state.data?.[0]?.status === "running" ? 3000 : false),
  });
  const latest = runs.data?.[0] ?? null;
  const detail = useQuery({
    queryKey: ["ai-map-run", workspaceId, latest?.id, latest?.status],
    enabled: Boolean(latest) && latest?.status !== "running",
    queryFn: () => api<AiMapRunDetail>(`${base}/ai/map-proposals/${latest!.id}`),
  });
  const ask = useMutation({
    mutationFn: () => api<AiMapRun>(`${base}/ai/map-proposals`, { method: "POST", body: { map_id: mapId } }),
    onSuccess: () => {
      setError("");
      void qc.invalidateQueries({ queryKey: ["ai-map-runs", workspaceId, mapId] });
      void qc.invalidateQueries({ queryKey: aiKey(workspaceId, mapId) });
    },
    onError: (e) => setError(e.message),
  });
  const wasRunning = latest?.status === "running";
  const s = status.data;
  if (!s?.available && !latest) {
    return <p className="small muted">AI is not available in this workspace. {s?.reason ?? ""}</p>;
  }
  const discarded = (detail.data?.suggestions ?? []).filter((x) => x.state === "discarded");
  const done = latest ? latest.chunks.filter((c) => c.status === "succeeded" || c.status === "failed").length : 0;
  return (
    <div className="stack" style={{ gap: 8 }}>
      {s?.available && canEdit && (
        <div className="stack" style={{ gap: 4 }}>
          <button type="button" disabled={ask.isPending || wasRunning} onClick={() => ask.mutate()}>
            <LayoutGrid size={14} /> {wasRunning ? "The model is working…" : "Ask the model to suggest structure"}
          </button>
          <span className="small muted">
            Sends numbered facts about this map&apos;s segments and assets (names, addresses, device identification,
            services, looked-up names and connections between assets) to {s.model} on {s.provider_host}
            {s.location === "remote" ? ", outside your network" : ""}. Nothing changes until you accept a suggestion.
          </span>
        </div>
      )}
      {error && <p className="error small" role="alert">{error}</p>}
      {latest && (
        <p className="small muted" style={{ margin: 0 }}>
          {latest.status === "running"
            ? `Running: ${done} of ${latest.chunks.length} parts answered.`
            : latest.status === "failed"
              ? `The last run failed: ${latest.chunks.find((c) => c.error)?.error ?? "no answer"}`
              : `Last run ${latest.model}, ${latest.facts} facts in ${latest.chunks.length} part${latest.chunks.length === 1 ? "" : "s"}`}
          {latest.status !== "running" && <>, <Time value={latest.created_at} /></>}
          {latest.note ? ` ${latest.note}` : ""}
        </p>
      )}
      {pending.length === 0 && latest?.status === "done" && (
        <p className="small muted" style={{ margin: 0 }}>No suggestions are waiting for review.</p>
      )}
      {(["segment", "asset", "group", "relationship"] as const).map((kind) => {
        const rows = pending.filter((x) => x.kind === kind);
        if (!rows.length) return null;
        return (
          <div key={kind} className="stack" style={{ gap: 2 }}>
            <strong className="small">{KIND_TITLE[kind]} ({rows.length})</strong>
            <ul className="plain ai-list">
              {rows.map((x) => (
                <li key={x.id}>
                  <button
                    type="button"
                    className={`link ai-row ${selected === `ai:${x.id}` ? "active" : ""}`}
                    onClick={() => onSelect(`ai:${x.id}`)}
                    title={x.payload.reason ?? ""}
                  >
                    <span className="grow">{aiSuggestionText(x)}</span>
                    <span className="muted small">{x.confidence}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
      {discarded.length > 0 && (
        <details>
          <summary className="small muted">{discarded.length} dropped by Cartographer&apos;s checks</summary>
          <ul className="plain small">
            {discarded.map((x) => (
              <li key={x.id} className="muted">
                {label(x.kind)}: {x.problem}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

/** Right-panel detail for one suggestion: what it proposes, why, the facts it cites, and the
 * decision. Values can be edited before accepting. */
export function AiSuggestionPanel({
  workspaceId,
  suggestion: x,
  canEdit,
  onDone,
}: {
  workspaceId: string;
  suggestion: AiMapSuggestion;
  canEdit: boolean;
  onDone: () => void;
}) {
  const base = `/workspaces/${workspaceId}`;
  const qc = useQueryClient();
  const p = x.payload;
  const [name, setName] = useState(p.name ?? "");
  const [role, setRole] = useState(p.role ?? "");
  const [assetType, setAssetType] = useState(p.asset_type ?? "");
  const [relType, setRelType] = useState(p.rel_type ?? "");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["ai-map-suggestions", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["map", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["annotations", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["assets", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["segments", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["ai-map-run", workspaceId] });
  };
  const decide = useMutation({
    mutationFn: (accept: boolean) =>
      accept
        ? api<AiMapSuggestion>(`${base}/ai/map-suggestions/${x.id}/accept`, {
            method: "POST",
            body: {
              name: x.kind === "asset" || x.kind === "segment" || x.kind === "group" ? name : null,
              role: x.kind === "asset" || x.kind === "segment" ? role : null,
              asset_type: x.kind === "asset" ? assetType || null : null,
              rel_type: x.kind === "relationship" ? relType : null,
              note: note || null,
            },
          })
        : api<AiMapSuggestion>(`${base}/ai/map-suggestions/${x.id}/reject`, { method: "POST", body: { note } }),
    onSuccess: () => { setError(""); refresh(); onDone(); },
    onError: (e) => setError(e.message),
  });
  return (
    <div className="stack">
      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
        <span className="badge warn">AI suggestion, not verified</span>
        <span className="small muted">
          {x.model} ({x.location === "remote" ? "outside the network" : "in the network"}), confidence it gave:{" "}
          {x.confidence || "none"}
        </span>
      </div>
      <h2 style={{ margin: 0 }}>{aiSuggestionText(x)}</h2>
      {p.reason && (
        <p className="small" style={{ margin: 0 }}>
          <span className="muted">Reason given: </span>
          {p.reason}
        </p>
      )}
      {p.port_note && <p className="small muted" style={{ margin: 0 }}>{p.port_note}</p>}
      {p.direction_note && <p className="small muted" style={{ margin: 0 }}>{p.direction_note}</p>}
      <div className="stack" style={{ gap: 4 }}>
        <strong className="small">Facts it cites</strong>
        <ol className="plain small ai-facts">
          {x.facts.map((f) => (
            <li key={f.id}>
              <span className="mono muted">{f.id}</span> {f.text}
            </li>
          ))}
        </ol>
        <p className="small muted" style={{ margin: 0 }}>
          Cartographer checked that these facts were sent and mention what the suggestion is about. Whether they
          support it is for you to judge.
        </p>
      </div>
      {canEdit && x.state === "pending" && (
        <form
          className="stack"
          style={{ gap: 6 }}
          onSubmit={(e) => {
            e.preventDefault();
            decide.mutate(true);
          }}
        >
          {(x.kind === "segment" || x.kind === "asset" || x.kind === "group") && (
            <label className="stack small" style={{ gap: 2 }}>
              {x.kind === "asset" ? "Rename to (leave empty to keep the name)" : "Name"}
              <input value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />
            </label>
          )}
          {x.kind === "asset" && (
            <>
              <label className="stack small" style={{ gap: 2 }}>
                Role
                <input value={role} maxLength={120} onChange={(e) => setRole(e.target.value)} />
              </label>
              <label className="stack small" style={{ gap: 2 }}>
                Asset type
                <select value={assetType} onChange={(e) => setAssetType(e.target.value)}>
                  <option value="">Keep the recorded type</option>
                  {ASSET_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
                </select>
              </label>
            </>
          )}
          {x.kind === "segment" && (
            <label className="stack small" style={{ gap: 2 }}>
              Role
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                {SEGMENT_ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
              </select>
            </label>
          )}
          {x.kind === "relationship" && (
            <label className="stack small" style={{ gap: 2 }}>
              Relationship type
              <select value={relType} onChange={(e) => setRelType(e.target.value)}>
                {AI_REL_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
              </select>
            </label>
          )}
          <label className="stack small" style={{ gap: 2 }}>
            Note (optional)
            <input value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
          </label>
          <p className="small muted" style={{ margin: 0 }}>
            {x.kind === "group"
              ? "Accepting tags each asset with the group's name, moves them next to each other inside their segment on this map, and draws a labelled box around them on the Groups layer."
              : x.kind === "relationship"
                ? "Accepting records the relationship as your assertion, with this suggestion noted in its description."
                : "Accepting makes the change as your decision, noted in the description and the audit log."}
          </p>
          {error && <p className="error small" role="alert">{error}</p>}
          <div className="row" style={{ gap: 6 }}>
            <button className="primary" disabled={decide.isPending}><Check size={14} /> Accept</button>
            <button type="button" disabled={decide.isPending} onClick={() => decide.mutate(false)}>
              <X size={14} /> Reject
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
