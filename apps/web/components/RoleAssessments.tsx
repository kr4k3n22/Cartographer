"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import {
  api,
  label,
  scorePercent,
  signalBasis,
  type Page,
  type RoleAssessment,
} from "@/lib/api";
import { Time } from "@/components/Time";

const EXPLAIN =
  "Scores come from fixed rules over the stored records: services this device answered and how many clients used them, " +
  "protocol records where it was the responder, and open ports from scans. They rank how strongly the records point " +
  "to a role. They are not measured probabilities, and few records simply means little to go on.";

function plural(n: number, word: string): string {
  return `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
}

/** Asset type names in words, keeping acronyms. */
export function typeName(t: string): string {
  return label(t).replace(/\btv\b/, "TV").replace(/\bvoip\b/, "VoIP").replace(/\bntp\b/, "NTP").replace(/\bot\b/, "OT");
}

export function RoleDetail({ a, workspaceId }: { a: RoleAssessment; workspaceId: string }) {
  return (
    <div className="stack small" style={{ gap: 4 }}>
      <div>
        <strong>Acts as a server: {scorePercent(a.server_score)}</strong>{" "}
        <span className="badge" title="Computed by rules, not observed directly">inferred</span>
        <span className="muted"> from records <Time date value={a.window_start} /> to <Time date value={a.window_end} /></span>
      </div>
      <span className="muted">
        Answered {plural(a.basis.services_answered ?? 0, "service")} for {plural(a.basis.inbound_clients ?? 0, "client")};
        talked out to {plural(a.basis.outbound_peers ?? 0, "peer")}; {plural(a.basis.protocol_records ?? 0, "protocol record")} as
        responder
        {a.basis.scanned_open_ports ? `; ${a.basis.scanned_open_ports} open ports in scans` : ""}.
      </span>
      {a.roles.length === 0 && <span className="muted">No records point to a server role.</span>}
      {a.roles.slice(0, 4).map((r) => (
        <details key={r.role}>
          <summary>
            {r.label} <strong>{scorePercent(r.score)}</strong>
          </summary>
          <ul className="plain" style={{ paddingLeft: 12 }}>
            {r.signals.map((s) => (
              <li key={s.detail}>
                {s.detail} <span className="muted">({signalBasis(s)})</span>
                {s.evidence_ids[0] && (
                  <> <Link href={`/w/${workspaceId}/traffic?evidence=${s.evidence_ids[0]}`}>evidence</Link></>
                )}
              </li>
            ))}
          </ul>
        </details>
      ))}
      {a.basis.previously_rejected && (
        <span className="muted">Not suggested again: an analyst rejected {typeName(a.basis.previously_rejected)} for this device.</span>
      )}
    </div>
  );
}

function Decide({ base, a, onDone }: { base: string; a: RoleAssessment; onDone: () => void }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const decide = useMutation({
    mutationFn: (action: "accept" | "reject") =>
      api(`${base}/role-assessments/${a.id}/${action}`, { method: "POST", body: { note } }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  return (
    <div className="row wrap small">
      <input aria-label={`Note for ${a.asset_name}`} value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)}
        placeholder="What you checked (optional)" className="grow" />
      <button className="primary" disabled={decide.isPending} onClick={() => decide.mutate("accept")}>
        Set type to {typeName(a.suggested_type)}
      </button>
      <button className="danger" disabled={decide.isPending} onClick={() => decide.mutate("reject")}>Reject</button>
      {error && <span className="error" role="alert">{error}</span>}
    </div>
  );
}

/** Pending role suggestions for the Review tab. */
export function RoleSuggestions({ workspaceId, canEdit }: { workspaceId: string; canEdit: boolean }) {
  const qc = useQueryClient();
  const base = `/workspaces/${workspaceId}`;
  const [error, setError] = useState("");
  const pending = useQuery({
    queryKey: ["role-assessments", workspaceId, "pending"],
    queryFn: () => api<Page<RoleAssessment>>(`${base}/role-assessments`, { query: { state: "pending", limit: 200 } }),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["role-assessments", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["assets"] });
    void qc.invalidateQueries({ queryKey: ["asset"] });
  };
  const run = useMutation({
    mutationFn: () => api<{ assessed: number; pending: number }>(`${base}/role-assessments`, { method: "POST", body: {} }),
    onSuccess: () => { setError(""); refresh(); },
    onError: (e) => setError(e.message),
  });
  const items = pending.data?.items ?? [];
  return (
    <section className="stack" aria-label="Suggested server roles" style={{ marginBottom: 24 }}>
      <h2 style={{ marginBottom: 0 }}>Suggested server roles</h2>
      <p className="small muted" style={{ margin: 0 }}>{EXPLAIN} Accepting sets the asset type as your decision; nothing changes until you do.</p>
      <div className="row">
        {canEdit && (
          <button disabled={run.isPending} onClick={() => run.mutate()}>
            {run.isPending ? "Assessing…" : "Assess all assets"}
          </button>
        )}
        {run.data && <span className="small muted">Assessed {run.data.assessed} assets, {run.data.pending} suggestions to review.</span>}
        {error && <span className="error" role="alert">{error}</span>}
      </div>
      {pending.data && items.length === 0 && <p className="muted small">No suggestions are waiting for review.</p>}
      {items.map((a) => (
        <div key={a.id} className="card stack" style={{ gap: 6 }}>
          <div className="row">
            <strong className="grow">{a.asset_name}</strong>
            <span className="small">recorded as {typeName(a.current_type)}, suggested {typeName(a.suggested_type)}</span>
          </div>
          <RoleDetail a={a} workspaceId={workspaceId} />
          {canEdit && <Decide base={base} a={a} onDone={refresh} />}
        </div>
      ))}
    </section>
  );
}

/** The newest assessment for one asset, for its panel. */
export function AssetRole({ workspaceId, assetId, canEdit }: { workspaceId: string; assetId: string; canEdit: boolean }) {
  const qc = useQueryClient();
  const base = `/workspaces/${workspaceId}`;
  const latest = useQuery({
    queryKey: ["role-assessments", workspaceId, "asset", assetId],
    queryFn: () => api<Page<RoleAssessment>>(`${base}/role-assessments`, { query: { asset_id: assetId, limit: 1 } }),
  });
  const run = useMutation({
    mutationFn: () => api(`${base}/role-assessments`, { method: "POST", body: { asset_ids: [assetId] } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["role-assessments", workspaceId] }),
  });
  const a = latest.data?.items[0];
  return (
    <div className="stack small">
      {!a && latest.data && <p className="muted" style={{ margin: 0 }}>Not assessed yet. {EXPLAIN}</p>}
      {a && <RoleDetail a={a} workspaceId={workspaceId} />}
      {a?.state === "pending" && (
        <p style={{ margin: 0 }}>
          Suggested type {typeName(a.suggested_type)} is waiting on the <Link href={`/w/${workspaceId}/review`}>Review</Link> tab.
        </p>
      )}
      {a && (a.state === "accepted" || a.state === "rejected") && (
        <p className="muted" style={{ margin: 0 }}>
          {a.state === "accepted" ? "Accepted" : "Rejected"}: {typeName(a.suggested_type)}{a.review_note ? `. ${a.review_note}` : ""}
        </p>
      )}
      {canEdit && (
        <div><button disabled={run.isPending} onClick={() => run.mutate()}>{a ? "Assess again" : "Assess this device"}</button></div>
      )}
    </div>
  );
}
