"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { Time } from "@/components/Time";
import { aiHost, aiPending, api, type AiStatus } from "@/lib/api";
import type { BlastKind } from "@/lib/blast";
import {
  CONFIDENCE_TONE,
  ROLE_TEXT,
  aiStep,
  byRole,
  factIndex,
  pathLabel,
  reviewOf,
  type BlastAiPath,
  type BlastAssessment,
  type BlastAssessmentSummary,
  type BlastPath,
  type BlastPaths,
  type PathConfidence,
} from "@/lib/blastPaths";
import { useWorkspace } from "@/lib/workspace";

const BASIS_TEXT = { observed: "observed", asserted: "analyst assertion", inferred: "inferred" } as const;

function Confidence({ value, what, prefix = "" }: { value: PathConfidence; what: string; prefix?: string }) {
  return <span className={`badge ${CONFIDENCE_TONE[value]}`} title={what}>{prefix}{value}</span>;
}

function TechniqueLink({ workspaceId, id }: { workspaceId: string; id: string }) {
  return <Link className="mono" href={`/w/${workspaceId}/attack?t=${encodeURIComponent(id)}&all=1`}>{id}</Link>;
}

function Facts({ ids, facts }: { ids: string[]; facts: Map<string, string> }) {
  if (ids.length === 0) return null;
  return (
    <span className="muted">
      {" "}[
      {ids.map((id, i) => (
        <span key={id}>
          {i > 0 && ", "}
          <abbr title={facts.get(id) ?? "Not among the facts sent"} className="mono">{id}</abbr>
        </span>
      ))}
      ]
    </span>
  );
}

/** One path: its steps, the techniques per step, and what the records show. */
function PathDetail({
  workspaceId,
  path,
  ai,
  facts,
}: {
  workspaceId: string;
  path: BlastPath;
  ai: BlastAiPath | undefined;
  facts: Map<string, string>;
}) {
  return (
    <ol className="plain stack small blast-steps" style={{ gap: 8 }}>
      {path.steps.map((s, i) => {
        const suggested = aiStep(ai, i + 1);
        return (
          <li key={`${s.source}-${s.target}`} className="stack" style={{ gap: 3 }}>
            <div className="row" style={{ gap: 6 }}>
              <strong>{i + 1}. {s.source_name} to {s.target_name}</strong>
              <Confidence value={s.confidence} what="How well the records support this step (rules)" />
            </div>
            {s.edges.map((e, j) => (
              <div key={j} className="muted blast-edge">
                {e.detail}
                {e.kind === "admin" && <>, {e.count} {e.count === 1 ? "record" : "records"}</>}
                {" "}<span className={`badge ${e.basis === "asserted" ? "assert" : ""}`}>{BASIS_TEXT[e.basis]}</span>
              </div>
            ))}
            {byRole(s.techniques).map(([role, list]) => (
              <div key={role} className="blast-roles">
                <span className="muted">{ROLE_TEXT[role]}:</span>{" "}
                {list.map((t, j) => (
                  <span key={t.id} title={`${t.why} To check: ${t.check}`}>
                    {j > 0 && "; "}
                    <TechniqueLink workspaceId={workspaceId} id={t.id} /> {t.name}
                  </span>
                ))}
              </div>
            ))}
            {s.signs.map((g, j) => (
              <div key={`s${j}`} className="blast-edge">
                On {s.target_name}: {g.detail}, {g.count} {g.count === 1 ? "time" : "times"}, last <Time value={g.last_seen} />{" "}
                (<TechniqueLink workspaceId={workspaceId} id={g.technique} />)
              </div>
            ))}
            {s.detections.map((d, j) => (
              <div key={`d${j}`} className="blast-edge">
                Detection on {d.on === "source" ? s.source_name : s.target_name}:{" "}
                <Link href={`/w/${workspaceId}/detections`}>{d.title}</Link>, {d.count}{" "}
                {d.count === 1 ? "match" : "matches"} ({d.techniques.join(", ")})
              </div>
            ))}
            {suggested.length > 0 && (
              <div className="blast-ai">
                <span className="badge warn">AI</span>{" "}
                {suggested.map((t, j) => (
                  <span key={j}>
                    {j > 0 && "; "}
                    <TechniqueLink workspaceId={workspaceId} id={t.technique} /> {t.name}
                    {!t.from_playbook && <span className="muted"> (not in the playbook)</span>}: {t.reason}
                    <Facts ids={t.facts} facts={facts} />
                  </span>
                ))}
              </div>
            )}
            <div className="muted">{s.reasons.join(" ")}</div>
          </li>
        );
      })}
    </ol>
  );
}

/** The model's view of one path, as a suggestion. */
function AiVerdict({ ai, facts }: { ai: BlastAiPath; facts: Map<string, string> }) {
  return (
    <div className="stack small blast-ai" style={{ gap: 2 }}>
      <div className="row" style={{ gap: 6 }}>
        <span className="badge warn">AI suggestion, not verified</span>
        <span>likelihood</span> <Confidence value={ai.likelihood} what="The model's view, checked only for its citations" />
      </div>
      {ai.reason && <span>{ai.reason}<Facts ids={ai.facts} facts={facts} /></span>}
      {ai.checks.length > 0 && (
        <ul className="plain">
          {ai.checks.map((c, i) => <li key={i}>To check: {c}</li>)}
        </ul>
      )}
    </div>
  );
}

/**
 * Likely lateral movement paths through the blast radius, mapped to ATT&CK by a fixed playbook,
 * with the records behind each step. Paths can be kept as an assessment, sent to the model for a
 * second opinion, and accepted (saved as an adversary path) or rejected one by one.
 */
export function BlastPathsSection({
  workspaceId,
  assetIds,
  depth,
  days,
  kinds,
}: {
  workspaceId: string;
  assetIds: string[];
  depth: number;
  days: number;
  kinds: BlastKind[];
}) {
  const base = `/workspaces/${workspaceId}`;
  const { canEdit } = useWorkspace();
  const qc = useQueryClient();
  const [assessmentId, setAssessmentId] = useState<string | null>(null);
  const [withAi, setWithAi] = useState(true);
  const [error, setError] = useState("");
  const [rejecting, setRejecting] = useState<string | null>(null);
  const [note, setNote] = useState("");

  const preview = useQuery({
    queryKey: ["blast-paths", workspaceId, assetIds, depth, days, [...kinds].sort()],
    queryFn: () => api<BlastPaths>(`${base}/blast-radius/paths`, { query: { asset: assetIds, depth, days, kind: kinds } }),
    enabled: assessmentId === null && kinds.length > 0,
  });
  const status = useQuery({ queryKey: ["ai-status", base], queryFn: () => api<AiStatus>(`${base}/ai/status`) });
  const earlier = useQuery({
    queryKey: ["blast-assessments", workspaceId, assetIds[0]],
    queryFn: () => api<BlastAssessmentSummary[]>(`${base}/blast-assessments`, { query: { asset: assetIds[0], limit: 10 } }),
    enabled: assetIds.length === 1,
  });
  const stored = useQuery({
    queryKey: ["blast-assessment", workspaceId, assessmentId],
    queryFn: () => api<BlastAssessment>(`${base}/blast-assessments/${assessmentId}`),
    enabled: assessmentId !== null,
    refetchInterval: (q) => (q.state.data?.request && aiPending(q.state.data.request) ? 2000 : false),
  });
  const refresh = (a: BlastAssessment) => {
    setError("");
    setAssessmentId(a.id);
    qc.setQueryData(["blast-assessment", workspaceId, a.id], a);
    void qc.invalidateQueries({ queryKey: ["blast-assessments", workspaceId] });
  };
  const keep = useMutation({
    mutationFn: () =>
      api<BlastAssessment>(`${base}/blast-assessments`, {
        method: "POST",
        body: { asset_ids: assetIds, depth, days, kinds, ask_ai: withAi && !!status.data?.available },
      }),
    onSuccess: refresh,
    onError: (e) => setError(e.message),
  });
  const askAi = useMutation({
    mutationFn: (id: string) => api<BlastAssessment>(`${base}/blast-assessments/${id}/ai`, { method: "POST" }),
    onSuccess: refresh,
    onError: (e) => setError(e.message),
  });
  const review = useMutation({
    mutationFn: ({ id, key, action, body }: { id: string; key: string; action: "accept" | "reject"; body: object }) =>
      api<BlastAssessment>(`${base}/blast-assessments/${id}/paths/${key}/${action}`, { method: "POST", body }),
    onSuccess: (a) => {
      refresh(a);
      setRejecting(null);
      setNote("");
      void qc.invalidateQueries({ queryKey: ["paths", workspaceId] });
    },
    onError: (e) => setError(e.message),
  });

  const a = assessmentId ? stored.data : undefined;
  const data = a ?? preview.data;
  const facts = factIndex(a?.facts ?? []);
  const ai = a?.ai ?? null;
  const req = a?.request ?? null;
  const s = status.data;

  return (
    <section className="stack" aria-label="Likely paths" style={{ gap: 8 }}>
      <h4 className="blast-hop">Likely paths and ATT&amp;CK techniques</h4>
      <p className="small muted" style={{ margin: 0 }}>
        The strongest route the records show to each reached asset. Techniques come from a fixed playbook for each kind
        of access; confidence says how well the records support a step, not that anyone used it.
      </p>
      {earlier.data && earlier.data.length > 0 && (
        <label className="field inline small">
          Kept assessments
          <select value={assessmentId ?? ""} onChange={(e) => setAssessmentId(e.target.value || null)}>
            <option value="">Current records (not kept)</option>
            {earlier.data.map((x) => (
              <option key={x.id} value={x.id}>
                {new Date(x.created_at).toLocaleString()}, {x.path_count} paths, {x.accepted} accepted
                {x.ai_status ? `, AI ${x.ai_status}` : ""}
              </option>
            ))}
          </select>
        </label>
      )}
      {(preview.isLoading || stored.isLoading) && <p className="small muted">Working out paths…</p>}
      {(preview.error || stored.error) && <p className="error small" role="alert">{(preview.error ?? stored.error)?.message}</p>}
      {error && <p className="error small" role="alert">{error}</p>}

      {canEdit && !a && data && data.paths.length > 0 && (
        <div className="row small" style={{ gap: 8, flexWrap: "wrap" }}>
          <button type="button" disabled={keep.isPending} onClick={() => keep.mutate()}>
            {keep.isPending ? "Keeping…" : "Keep for review"}
          </button>
          {s?.available ? (
            <label className="row" style={{ gap: 4 }}>
              <input type="checkbox" checked={withAi} onChange={(e) => setWithAi(e.target.checked)} />
              Ask {s.model} for a second opinion
            </label>
          ) : (
            <span className="muted">AI is not available here; rules only.</span>
          )}
        </div>
      )}
      {a && (
        <div className="stack small" style={{ gap: 4 }}>
          <span className="muted">
            Kept by {a.created_by_name || "unknown"} <Time value={a.created_at} />, records from <Time value={a.start} /> to{" "}
            <Time value={a.end} />.
          </span>
          {req && (
            <span className="muted">
              Sent {a.facts.length} numbered facts to {req.model} on {aiHost(req.base_url)}
              {req.location === "remote" ? " (outside the network)" : ""}.{" "}
              {aiPending(req) && "Waiting for the model…"}
              {req.status === "failed" && <span className="error">{req.error}</span>}
              {req.status === "succeeded" && req.error && <span className="error">{req.error}</span>}
            </span>
          )}
          {canEdit && s?.available && !(req && aiPending(req)) && (
            <span>
              <button type="button" className="link" disabled={askAi.isPending} onClick={() => askAi.mutate(a.id)}>
                {req ? "Ask the model again" : "Ask the model for a second opinion"}
              </button>
            </span>
          )}
          {ai?.summary && (
            <div className="blast-ai">
              <span className="badge warn">AI suggestion, not verified</span> {ai.summary.text}
              <Facts ids={ai.summary.facts} facts={facts} />
            </div>
          )}
          {ai && ai.discarded.length > 0 && (
            <details>
              <summary className="muted">{ai.discarded.length} parts of the answer were dropped by the checks</summary>
              <ul className="plain">
                {ai.discarded.map((d, i) => <li key={i}>{d.reason}</li>)}
              </ul>
            </details>
          )}
        </div>
      )}

      {data && data.paths.length === 0 && <p className="small muted">No path leads out of the starting assets in this window.</p>}
      {data?.paths.map((p) => {
        const verdict = ai?.paths[p.key];
        const rv = a ? reviewOf(a, p.key) : undefined;
        return (
          <details key={p.key} className="blast-path">
            <summary className="row small" style={{ gap: 6, flexWrap: "wrap" }}>
              <span className="mono muted">{p.key}</span>
              <strong>{pathLabel(p)}</strong>
              {(p.target_criticality === "high" || p.target_criticality === "critical") && (
                <span className={`badge ${p.target_criticality}`}>{p.target_criticality}</span>
              )}
              <Confidence value={p.confidence} what="Weakest step, by rules" prefix="rules: " />
              {verdict && <span className="badge warn" title="AI likelihood, not verified">AI: {verdict.likelihood}</span>}
              {rv && <span className={`badge ${rv.state === "accepted" ? "ok" : ""}`}>{rv.state}</span>}
            </summary>
            <div className="stack" style={{ gap: 6, padding: "6px 0 4px 10px" }}>
              <PathDetail workspaceId={workspaceId} path={p} ai={verdict} facts={facts} />
              {verdict && <AiVerdict ai={verdict} facts={facts} />}
              {a && rv && (
                <p className="small muted" style={{ margin: 0 }}>
                  {rv.state === "accepted" ? "Saved as an adversary path" : "Rejected"} by {rv.reviewed_by_name}{" "}
                  <Time value={rv.reviewed_at} />.{rv.note && ` ${rv.note}`}
                  {rv.adversary_path_id && (
                    <>
                      {" "}<Link href={`/w/${workspaceId}?sel=${encodeURIComponent(`path:${rv.adversary_path_id}`)}`}>Show the saved path</Link>
                    </>
                  )}
                </p>
              )}
              {a && !rv && canEdit && (
                rejecting === p.key ? (
                  <div className="row small" style={{ gap: 6, flexWrap: "wrap" }}>
                    <input
                      aria-label="Why reject this path"
                      placeholder="Why (optional)"
                      value={note}
                      maxLength={2000}
                      onChange={(e) => setNote(e.target.value)}
                    />
                    <button type="button" disabled={review.isPending}
                      onClick={() => review.mutate({ id: a.id, key: p.key, action: "reject", body: { note } })}>
                      Reject
                    </button>
                    <button type="button" className="link" onClick={() => setRejecting(null)}>Cancel</button>
                  </div>
                ) : (
                  <div className="row small" style={{ gap: 6 }}>
                    <button type="button" disabled={review.isPending}
                      onClick={() => review.mutate({ id: a.id, key: p.key, action: "accept", body: { use_ai: true } })}>
                      Save as adversary path
                    </button>
                    <button type="button" className="link" onClick={() => setRejecting(p.key)}>Reject</button>
                    <span className="muted">Saved as a hypothesis with inferred hops.</span>
                  </div>
                )
              )}
            </div>
          </details>
        );
      })}
      {data?.notes.map((n, i) => <p key={i} className="small muted" style={{ margin: 0 }}>{n}</p>)}
    </section>
  );
}
