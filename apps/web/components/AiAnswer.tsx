"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Time } from "@/components/Time";
import { aiHost, aiPending, api, type AiRequest, type AiStatus } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

/**
 * One AI answer, labelled as a suggestion with the model and where it ran. The answer is plain
 * text: React escapes it, and nothing in it is turned into links or markup.
 */
export function AiAnswer({ r, showInput = false }: { r: AiRequest; showInput?: boolean }) {
  return (
    <div className="stack small" style={{ gap: 4 }}>
      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
        <span className="badge warn">AI suggestion, not verified</span>
        <span className="muted">
          {r.model} on {aiHost(r.base_url)} ({r.location === "remote" ? "outside the network" : "in the network"}), asked by{" "}
          {r.requested_by_name || "unknown"} <Time value={r.requested_at} />
        </span>
      </div>
      {aiPending(r) && <p className="muted" style={{ margin: 0 }}>Waiting for the model…</p>}
      {r.status === "failed" && <p className="error" style={{ margin: 0 }}>{r.error}</p>}
      {r.status === "succeeded" && (
        <p style={{ margin: 0, whiteSpace: "pre-wrap" }}>{r.output_text || "(The model returned no text.)"}</p>
      )}
      {r.finish_reason === "length" && (
        <p className="small muted" style={{ margin: 0 }}>The answer was cut at the length limit.</p>
      )}
      {showInput && (
        <details>
          <summary className="muted">What was sent</summary>
          <p className="muted" style={{ margin: "4px 0" }}>What the model was told:</p>
          <pre className="small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{r.system_prompt}</pre>
          <p className="muted" style={{ margin: "4px 0" }}>Data (SHA-256 {r.input_sha256.slice(0, 16)}…):</p>
          <pre className="small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{r.input_text}</pre>
        </details>
      )}
    </div>
  );
}

/**
 * "Explain with AI" for one recorded process start. Shown only when AI is available in this
 * workspace; earlier answers for the same event are listed whether or not it still is.
 */
export function ExplainCommand({ base, eventId }: { base: string; eventId: string }) {
  const { canEdit } = useWorkspace();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const status = useQuery({ queryKey: ["ai-status", base], queryFn: () => api<AiStatus>(`${base}/ai/status`) });
  const history = useQuery({
    queryKey: ["ai-requests", base, eventId],
    queryFn: () => api<AiRequest[]>(`${base}/ai/requests`, { query: { subject_id: eventId, limit: 20 } }),
    refetchInterval: (q) => (q.state.data?.some(aiPending) ? 2000 : false),
  });
  const ask = useMutation({
    mutationFn: () => api<AiRequest>(`${base}/ai/explain-command`, { method: "POST", body: { event_id: eventId } }),
    onSuccess: () => { setError(""); void qc.invalidateQueries({ queryKey: ["ai-requests", base, eventId] }); },
    onError: (e) => setError(e.message),
  });
  const s = status.data;
  const rows = history.data ?? [];
  if (!s?.available && rows.length === 0) return null;
  const busy = ask.isPending || rows.some(aiPending);
  return (
    <section className="stack" aria-label="AI explanation" style={{ gap: 6 }}>
      {s?.available && canEdit && (
        <div className="row">
          <button type="button" disabled={busy} onClick={() => ask.mutate()}>
            {busy ? "Asking the model…" : "Explain with AI"}
          </button>
          <span className="small muted">
            Sends this event&apos;s program, command line, parent, account and computer name to {s.model} on {s.provider_host}
            {s.location === "remote" ? ", outside your network" : ""}.
          </span>
        </div>
      )}
      {error && <p className="error small" role="alert">{error}</p>}
      {rows.map((r) => <AiAnswer key={r.id} r={r} />)}
    </section>
  );
}
