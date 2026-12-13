"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import { AiAnswer } from "@/components/AiAnswer";
import { Time } from "@/components/Time";
import { AI_FEATURE_LABEL, aiPending, api, type AiRequest, type AiStatus } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

export default function WorkspaceAiPage() {
  const ws = useWorkspace();
  const base = `/workspaces/${ws.id}`;
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const status = useQuery({ queryKey: ["ai-status", base], queryFn: () => api<AiStatus>(`${base}/ai/status`) });
  const log = useQuery({
    queryKey: ["ai-requests", base],
    queryFn: () => api<AiRequest[]>(`${base}/ai/requests`, { query: { limit: 200 } }),
    refetchInterval: (q) => (q.state.data?.some(aiPending) ? 3000 : false),
  });
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api<AiStatus>(`${base}/ai`, { method: "PUT", body: { enabled } }),
    onSuccess: () => {
      setError("");
      void qc.invalidateQueries({ queryKey: ["ai-status", base] });
      void qc.invalidateQueries({ queryKey: ["workspace", ws.id] });
    },
    onError: (e) => setError(e.message),
  });
  const s = status.data;
  return (
    <div className="stack">
      <h1 style={{ marginBottom: 0 }}>AI</h1>
      <p className="muted" style={{ margin: 0 }}>
        AI features send data you pick to the language model a system administrator set up, and show the answer as an
        unverified suggestion. Nothing a model says changes the inventory. Every request is listed below with exactly what
        was sent.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      {s && (
        <section className="card stack" aria-label="AI in this workspace">
          <strong>{s.available ? `Available: ${s.model} on ${s.provider_host}` : s.reason}</strong>
          {s.model && (
            <p className="small muted" style={{ margin: 0 }}>
              {s.location === "remote"
                ? "This provider is outside your network. Data sent to it leaves the network."
                : "This provider runs inside your network."}
            </p>
          )}
          {s.can_manage ? (
            <label className="row">
              <input type="checkbox" checked={s.workspace_enabled} disabled={toggle.isPending}
                onChange={(e) => toggle.mutate(e.target.checked)} />
              Allow AI features in this workspace
            </label>
          ) : (
            <p className="small muted" style={{ margin: 0 }}>
              AI is {s.workspace_enabled ? "allowed" : "not allowed"} in this workspace. A workspace administrator decides.
            </p>
          )}
          <p className="small muted" style={{ margin: 0 }}>
            Available now: explaining a process command line, from a process chain on the Traffic or Detections page.
          </p>
        </section>
      )}

      <section className="stack" aria-label="AI request log">
        <h2 style={{ marginBottom: 0 }}>Request log</h2>
        <table className="grid">
          <thead><tr><th>Asked</th><th>By</th><th>Feature</th><th>Model</th><th>Status</th><th>Tokens in / out</th><th /></tr></thead>
          <tbody>
            {log.data?.length === 0 && <tr><td colSpan={7} className="muted">No AI requests in this workspace.</td></tr>}
            {log.data?.map((r) => (
              <Fragment key={r.id}>
                <tr>
                  <td className="small"><Time value={r.requested_at} /></td>
                  <td>{r.requested_by_name}</td>
                  <td>{AI_FEATURE_LABEL[r.feature] ?? r.feature}</td>
                  <td className="small">{r.model}{r.location === "remote" && <span className="badge warn" style={{ marginLeft: 4 }}>remote</span>}</td>
                  <td>{r.status}{r.duration_ms !== null && <span className="small muted"> ({(r.duration_ms / 1000).toFixed(1)} s)</span>}</td>
                  <td className="small">{r.prompt_tokens ?? "?"} / {r.completion_tokens ?? "?"}</td>
                  <td><button type="button" onClick={() => setOpen(open === r.id ? null : r.id)}>{open === r.id ? "Hide" : "Show"}</button></td>
                </tr>
                {open === r.id && (
                  <tr>
                    <td colSpan={7}><AiAnswer r={r} showInput /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
