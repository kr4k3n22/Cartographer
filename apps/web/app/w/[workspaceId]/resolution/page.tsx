"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { AssetPanel, SourceBadge } from "@/components/DetailPanels";
import {
  api,
  label,
  movedSummary,
  notRestoredText,
  type AssetBrief,
  type AssetSummary,
  type CandidateEvidence,
  type MergeCandidate,
  type Page,
  type ResolutionAction,
  type Segment,
  type UndoResult,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

function EvidenceList({ title, items, a, b }: { title: string; items: CandidateEvidence[]; a: string; b: string }) {
  if (items.length === 0) return null;
  return (
    <>
      <dt>{title}</dt>
      <dd>
        <ul className="plain stack">
          {items.map((e) => (
            <li key={e.kind + e.detail}>
              {e.detail}
              {e.a_values.join() === e.b_values.join() ? (
                <span className="mono">: {e.a_values.join(", ")}</span>
              ) : (
                <div className="mono small">
                  {a}: {e.a_values.join(", ")}
                  <br />
                  {b}: {e.b_values.join(", ")}
                </div>
              )}
              {e.sources.length > 0 && <div className="muted small">Recorded by {e.sources.join("; ")}</div>}
            </li>
          ))}
        </ul>
      </dd>
    </>
  );
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

function AssetName({ asset, onOpen }: { asset: AssetBrief; onOpen: (id: string) => void }) {
  return (
    <div>
      <button className="link" onClick={() => onOpen(asset.id)}>{asset.name}</button>{" "}
      <span className="muted small">
        {label(asset.asset_type)} · {plural(asset.identifier_count, "identifier")} · {plural(asset.observation_count, "observation")}
      </span>{" "}
      <SourceBadge source={asset.source_kind} />
    </div>
  );
}

function CandidateCard({
  c,
  canEdit,
  busy,
  onOpen,
  onMerge,
  onDismiss,
  onReopen,
}: {
  c: MergeCandidate;
  canEdit: boolean;
  busy: boolean;
  onOpen: (id: string) => void;
  onMerge: (source: AssetBrief, target: AssetBrief, reason: string) => void;
  onDismiss: (reason: string) => void;
  onReopen: () => void;
}) {
  const [reason, setReason] = useState("");
  const { asset_a: a, asset_b: b } = c;
  return (
    <article className="card stack" aria-label={`Candidate ${a.name} and ${b.name}`}>
      <div className="row">
        <strong className="grow">Possible duplicate</strong>
        <span className={`badge ${c.confidence}`} title="How strongly the shared identifiers point to one asset">
          {c.confidence} confidence
        </span>
      </div>
      <AssetName asset={a} onOpen={onOpen} />
      <AssetName asset={b} onOpen={onOpen} />
      {c.ip_only && (
        <p className="warn small">
          Only an IP address is shared. Addresses are reassigned and shared, so this is a lead, not a match.
        </p>
      )}
      <dl className="facts small">
        <EvidenceList title="For" items={c.supporting} a={a.name} b={b.name} />
        <EvidenceList title="Against" items={c.conflicting} a={a.name} b={b.name} />
      </dl>
      <p className="small muted">{c.rationale}</p>
      {c.decision && (
        <p className="small">
          Marked not the same{c.decision.reason ? `: ${c.decision.reason}` : ""} (<Time value={c.decision.created_at} />).
        </p>
      )}
      {canEdit && !c.decision && (
        <div className="stack">
          <input
            aria-label={`Reason for ${a.name} and ${b.name}`}
            placeholder="Reason (required to merge)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <div className="row wrap">
            <button disabled={busy || !reason.trim()} onClick={() => onMerge(b, a, reason)}>
              Merge {b.name} into {a.name}
            </button>
            <button disabled={busy || !reason.trim()} onClick={() => onMerge(a, b, reason)}>
              Merge {a.name} into {b.name}
            </button>
            <button disabled={busy} onClick={() => onDismiss(reason)}>Not the same</button>
          </div>
        </div>
      )}
      {canEdit && c.decision && <div><button disabled={busy} onClick={onReopen}>Reopen</button></div>}
    </article>
  );
}

function ManualMerge({ onOpen, onDone }: { onOpen: (id: string) => void; onDone: (msg: string) => void }) {
  const ws = useWorkspace();
  const base = `/workspaces/${ws.id}`;
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const assets = useQuery({
    queryKey: ["assets", ws.id, "resolution-options"],
    queryFn: () => api<Page<AssetSummary>>(`${base}/assets`, { query: { limit: 500, sort: "name" } }),
  });
  const ready = source && target && source !== target;
  const preview = useQuery({
    queryKey: ["resolution-compare", ws.id, source, target],
    queryFn: () => api<MergeCandidate>(`${base}/resolution/compare`, { query: { a: source, b: target } }),
    enabled: Boolean(ready),
  });
  const merge = useMutation({
    mutationFn: () =>
      api<ResolutionAction>(`${base}/resolution/merge`, {
        method: "POST",
        body: { source_asset_id: source, target_asset_id: target, reason },
      }),
    onSuccess: (r) => {
      setSource("");
      setReason("");
      onDone(`Merged ${r.source_name} into ${r.target_name}: ${movedSummary(r.moved)}.`);
    },
    onError: (e) => setError(e.message),
  });
  const options = assets.data?.items ?? [];
  const pick = (value: string, set: (v: string) => void, name: string) => (
    <label className="field grow">
      {name}
      <select value={value} onChange={(e) => { setError(""); set(e.target.value); }}>
        <option value="">Choose an asset…</option>
        {options.map((a) => (
          <option key={a.id} value={a.id}>{a.name}{a.primary_ip ? ` (${a.primary_ip})` : ""}</option>
        ))}
      </select>
    </label>
  );
  return (
    <section className="card stack" aria-label="Merge two assets">
      <h2 style={{ margin: 0 }}>Merge two assets</h2>
      <p className="small muted">
        For duplicates the candidate list does not catch. The asset you keep holds on to its own name, type and
        other values; everything that pointed at the other one moves to it. Undo is available from the history.
      </p>
      <div className="row wrap">
        {pick(source, setSource, "Fold in")}
        {pick(target, setTarget, "Keep")}
      </div>
      {preview.data && (
        <dl className="facts small">
          <EvidenceList title="For" items={preview.data.supporting} a={preview.data.asset_a.name} b={preview.data.asset_b.name} />
          <EvidenceList title="Against" items={preview.data.conflicting} a={preview.data.asset_a.name} b={preview.data.asset_b.name} />
          <dt>Summary</dt>
          <dd>{preview.data.rationale}</dd>
        </dl>
      )}
      {source && (
        <div className="small"><button className="link" onClick={() => onOpen(source)}>Open the asset to fold in</button></div>
      )}
      <div className="row">
        <input className="grow" aria-label="Merge reason" placeholder="Reason (required)" value={reason} onChange={(e) => setReason(e.target.value)} />
        <button className="primary" disabled={!ready || !reason.trim() || merge.isPending} onClick={() => merge.mutate()}>
          Merge
        </button>
      </div>
      {source && target && source === target && <p className="error small">Pick two different assets.</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function History({ canEdit, onDone }: { canEdit: boolean; onDone: (msg: string) => void }) {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [error, setError] = useState("");
  const actions = useQuery({
    queryKey: ["resolution-actions", ws.id],
    queryFn: () => api<ResolutionAction[]>(`${base}/resolution/actions`),
  });
  const undo = useMutation({
    mutationFn: (id: string) => api<UndoResult>(`${base}/resolution/actions/${id}/undo`, { method: "POST" }),
    onSuccess: (r) => {
      const verb = r.action.kind === "merge" ? "merge" : "split";
      onDone(`Undid the ${verb} of ${r.action.source_name} and ${r.action.target_name}. ${notRestoredText(r.not_restored)}`.trim());
      void qc.invalidateQueries({ queryKey: ["resolution-actions", ws.id] });
    },
    onError: (e) => setError(e.message),
  });
  return (
    <section className="stack" aria-label="Merge and split history">
      <h2 style={{ margin: 0 }}>History</h2>
      {error && <p className="error" role="alert">{error}</p>}
      {actions.data?.length === 0 && <p className="muted small">No merges or splits yet.</p>}
      <table className="grid small">
        <tbody>
          {actions.data?.map((a) => (
            <tr key={a.id}>
              <td className="muted"><Time value={a.created_at} /></td>
              <td>
                {a.kind === "merge" ? (
                  <>Merged <strong>{a.source_name}</strong> into <strong>{a.target_name}</strong></>
                ) : (
                  <>Split <strong>{a.target_name}</strong> off <strong>{a.source_name}</strong></>
                )}
                <div className="muted">{movedSummary(a.moved)}</div>
              </td>
              <td>{a.reason}</td>
              <td className="muted">by {a.created_by_name}</td>
              <td>
                {a.undone_at ? (
                  <span className="muted">undone <Time value={a.undone_at} /></span>
                ) : (
                  canEdit && (
                    <button disabled={undo.isPending} onClick={() => { setError(""); undo.mutate(a.id); }}>
                      Undo
                    </button>
                  )
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

export default function ResolutionPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [includeIpOnly, setIncludeIpOnly] = useState(true);
  const [showDismissed, setShowDismissed] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const candidates = useQuery({
    queryKey: ["resolution-candidates", ws.id, includeIpOnly, showDismissed],
    queryFn: () =>
      api<MergeCandidate[]>(`${base}/resolution/candidates`, {
        query: { include_ip_only: String(includeIpOnly), include_dismissed: String(showDismissed) },
      }),
  });
  const segments = useQuery({ queryKey: ["segments", ws.id], queryFn: () => api<Segment[]>(`${base}/segments`) });
  const refresh = () => {
    for (const key of ["resolution-candidates", "resolution-actions", "assets", "resolution-compare"]) {
      void qc.invalidateQueries({ queryKey: [key, ws.id] });
    }
    void qc.invalidateQueries({ queryKey: ["map"] });
    void qc.invalidateQueries({ queryKey: ["asset", ws.id] });
  };
  const done = (msg: string) => {
    setError("");
    setNotice(msg);
    refresh();
  };
  const merge = useMutation({
    mutationFn: (v: { source: AssetBrief; target: AssetBrief; reason: string }) =>
      api<ResolutionAction>(`${base}/resolution/merge`, {
        method: "POST",
        body: { source_asset_id: v.source.id, target_asset_id: v.target.id, reason: v.reason },
      }),
    onSuccess: (r) => {
      if (open === r.source_asset_id) setOpen(r.target_asset_id);
      done(`Merged ${r.source_name} into ${r.target_name}: ${movedSummary(r.moved)}.`);
    },
    onError: (e) => setError(e.message),
  });
  const dismiss = useMutation({
    mutationFn: (v: { a: string; b: string; reason: string }) =>
      api(`${base}/resolution/decisions`, { method: "POST", body: { asset_a_id: v.a, asset_b_id: v.b, reason: v.reason } }),
    onSuccess: () => done("Marked as not the same. The pair will not be proposed again unless you reopen it."),
    onError: (e) => setError(e.message),
  });
  const reopen = useMutation({
    mutationFn: (id: string) => api(`${base}/resolution/decisions/${id}`, { method: "DELETE" }),
    onSuccess: () => done("Reopened."),
    onError: (e) => setError(e.message),
  });
  const busy = merge.isPending || dismiss.isPending || reopen.isPending;
  const items = candidates.data ?? [];

  return (
    <div className="workbench" style={{ gridTemplateColumns: open ? "1fr 380px" : "1fr" }}>
      <main className="pad stack" style={{ overflow: "auto" }}>
        <h1 style={{ margin: 0 }}>Entity resolution</h1>
        <p className="muted">
          Assets that share identifiers or a name, with what supports and what contradicts treating them as one.
          Nothing is merged automatically. A merge keeps a full record and can be undone; a split moves chosen
          identifiers and observations onto a new asset (open an asset and use Split).
        </p>
        <div className="row wrap">
          <label className="row small">
            <input type="checkbox" checked={includeIpOnly} onChange={(e) => setIncludeIpOnly(e.target.checked)} />
            Include pairs that share only an IP address
          </label>
          <label className="row small">
            <input type="checkbox" checked={showDismissed} onChange={(e) => setShowDismissed(e.target.checked)} />
            Show pairs marked not the same
          </label>
          <span className="muted small grow">
            {candidates.data ? `${items.length} candidate pair${items.length === 1 ? "" : "s"}` : "Loading…"}
          </span>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        {notice && <p role="status">{notice}</p>}
        {candidates.data && items.length === 0 && (
          <p className="muted">No assets share an identifier or a name right now.</p>
        )}
        <div className="cards">
          {items.map((c) => (
            <CandidateCard
              key={`${c.asset_a.id}-${c.asset_b.id}`}
              c={c}
              canEdit={ws.canEdit}
              busy={busy}
              onOpen={setOpen}
              onMerge={(source, target, reason) => { setNotice(""); merge.mutate({ source, target, reason }); }}
              onDismiss={(reason) => { setNotice(""); dismiss.mutate({ a: c.asset_a.id, b: c.asset_b.id, reason }); }}
              onReopen={() => c.decision && reopen.mutate(c.decision.id)}
            />
          ))}
        </div>
        {ws.canEdit && <ManualMerge onOpen={setOpen} onDone={done} />}
        <History canEdit={ws.canEdit} onDone={done} />
      </main>
      {open && (
        <aside className="pad" style={{ overflow: "auto", borderLeft: "1px solid var(--border)" }}>
          <div className="row"><span className="grow" /><button onClick={() => setOpen(null)}>Close</button></div>
          <AssetPanel
            key={open}
            workspaceId={ws.id}
            assetId={open}
            canEdit={ws.canEdit}
            segments={segments.data ?? []}
            onDeleted={() => setOpen(null)}
            onChanged={refresh}
            onSplit={(id) => setOpen(id)}
          />
        </aside>
      )}
    </div>
  );
}
