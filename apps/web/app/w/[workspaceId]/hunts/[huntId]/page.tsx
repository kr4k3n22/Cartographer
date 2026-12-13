"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  api,
  HUNT_OUTCOME,
  HUNT_VIEW,
  huntState,
  parseTechniques,
  type HuntDetail,
  type HuntEntry,
  type HuntOutcome,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";


function Entry({ entry, base, onDone }: { entry: HuntEntry; base: string; onDone: (d: HuntDetail) => void }) {
  const ws = useWorkspace();
  const [retracting, setRetracting] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const retract = useMutation({
    mutationFn: () => api<HuntDetail>(`${base}/entries/${entry.id}/retract`, { method: "POST", body: { reason } }),
    onSuccess: (d) => { setRetracting(false); onDone(d); },
    onError: (e) => setError(e.message),
  });
  const gone = !!entry.retracted_at;
  return (
    <article className="card" style={gone ? { opacity: 0.7 } : undefined} aria-label={entry.kind === "note" ? "Note" : "Saved view"}>
      <div className="row small muted" style={{ justifyContent: "space-between" }}>
        <span>
          <span className="badge assert">{entry.kind === "note" ? "note" : "saved view"}</span>{" "}
          {entry.created_by_name}, <Time value={entry.created_at} />
        </span>
        {entry.can_retract && !retracting && (
          <button type="button" className="danger small" onClick={() => setRetracting(true)}>Retract</button>
        )}
      </div>
      {gone && (
        <p className="warn small" role="note">
          Retracted by {entry.retracted_by_name}, <Time value={entry.retracted_at} />: <span className="note-body">{entry.retract_reason}</span>
        </p>
      )}
      {entry.kind === "view" && entry.view && (
        <>
          <h3 style={{ margin: "8px 0 2px" }}>{HUNT_VIEW[entry.view]}</h3>
          <p className="muted small" style={{ margin: 0 }}>
            <Time value={entry.window_start} /> to <Time value={entry.window_end} />, as it stood when saved:{" "}
            {entry.snapshot_records.toLocaleString()} records read, {entry.snapshot_total} row
            {entry.snapshot_total === 1 ? "" : "s"}{entry.snapshot_total > entry.snapshot_rows.length ? `, first ${entry.snapshot_rows.length} kept` : ""}.
            {entry.snapshot_truncated && <strong> The record limit was reached for this window.</strong>}
          </p>
          {entry.snapshot_rows.length === 0 ? <p className="muted">The view had no rows.</p> : (
            <ul className="plain stack" style={{ gap: 3, marginTop: 6 }}>
              {entry.snapshot_rows.map((r, i) => (
                <li key={i} className="row" style={{ gap: 8, alignItems: "baseline" }}>
                  <span className="mono small grow">{r.text}</span>
                  {r.evidence_ids.map((id, j) => (
                    <Link key={id} className="small" href={`/w/${ws.id}/traffic?${new URLSearchParams({ evidence: id, view: "sessions" })}`}>
                      evidence{r.evidence_ids.length > 1 ? ` ${j + 1}` : ""}
                    </Link>
                  ))}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {entry.body && <p className="note-body" style={{ marginBottom: 0 }}>{entry.body}</p>}
      {retracting && (
        <form className="row" style={{ marginTop: 8 }} onSubmit={(e) => { e.preventDefault(); retract.mutate(); }}>
          <input className="grow" value={reason} onChange={(e) => setReason(e.target.value)} required maxLength={2000}
            placeholder="Why this entry is wrong" aria-label="Reason for retracting" />
          <button className="danger" disabled={!reason.trim() || retract.isPending}>Retract entry</button>
          <button type="button" onClick={() => setRetracting(false)}>Cancel</button>
          {error && <span className="error" role="alert">{error}</span>}
        </form>
      )}
    </article>
  );
}

function AddNote({ base, onDone }: { base: string; onDone: (d: HuntDetail) => void }) {
  const [body, setBody] = useState("");
  const [error, setError] = useState("");
  const add = useMutation({
    mutationFn: () => api<HuntDetail>(`${base}/entries`, { method: "POST", body: { kind: "note", body } }),
    onSuccess: (d) => { setBody(""); onDone(d); },
    onError: (e) => setError(e.message),
  });
  return (
    <form className="card stack" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
      <label className="field">Add a note
        <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={3} maxLength={20000}
          placeholder="What you checked, what you ruled out, what to look at next." />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={!body.trim() || add.isPending}>Add note</button>
        <span className="muted small">To add a view, open Hunting and use Save to hunt.</span>
      </div>
    </form>
  );
}

function Conclude({ base, version, onDone }: { base: string; version: number; onDone: (d: HuntDetail) => void }) {
  const [outcome, setOutcome] = useState<HuntOutcome>("nothing_found");
  const [conclusion, setConclusion] = useState("");
  const [error, setError] = useState("");
  const done = useMutation({
    mutationFn: () => api<HuntDetail>(`${base}/conclude`, { method: "POST", body: { outcome, conclusion, version } }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  return (
    <form className="card stack" onSubmit={(e) => { e.preventDefault(); done.mutate(); }} aria-label="Conclude the hunt">
      <h3 style={{ margin: 0 }}>Conclude</h3>
      <label className="field">Outcome
        <select value={outcome} onChange={(e) => setOutcome(e.target.value as HuntOutcome)}>
          {(Object.keys(HUNT_OUTCOME) as HuntOutcome[]).map((o) => <option key={o} value={o}>{HUNT_OUTCOME[o]}</option>)}
        </select>
      </label>
      <label className="field">Conclusion
        <textarea value={conclusion} onChange={(e) => setConclusion(e.target.value)} rows={3} maxLength={5000} required
          placeholder="What you found, or why the activity is expected, and what was handed on." />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div><button className="primary" disabled={!conclusion.trim() || done.isPending}>Conclude hunt</button></div>
    </form>
  );
}

function EditHunt({ detail, base, onDone }: { detail: HuntDetail; base: string; onDone: (d: HuntDetail) => void }) {
  const h = detail.hunt;
  const [error, setError] = useState("");
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<HuntDetail>(base, { method: "PATCH", body }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const t = parseTechniques(String(f.get("techniques") ?? ""));
    if (t.bad.length) {
      setError(`Not ATT&CK technique IDs: ${t.bad.join(", ")}.`);
      return;
    }
    setError("");
    save.mutate({ title: f.get("title"), hypothesis: f.get("hypothesis"), techniques: t.ok, version: h.version });
  }
  return (
    <form className="card stack" onSubmit={submit} aria-label="Edit hunt">
      <label className="field">Title<input name="title" defaultValue={h.title} required maxLength={200} /></label>
      <label className="field">Hypothesis<textarea name="hypothesis" defaultValue={h.hypothesis} rows={3} maxLength={5000} /></label>
      <label className="field">ATT&CK techniques<input name="techniques" defaultValue={h.techniques.join(", ")} /></label>
      {error && <p className="error" role="alert">{error}</p>}
      <div><button className="primary" disabled={save.isPending}>Save</button></div>
    </form>
  );
}

export default function HuntPage() {
  const ws = useWorkspace();
  const { huntId } = useParams<{ huntId: string }>();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}/hunts/${huntId}`;
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState("");
  const q = useQuery({ queryKey: ["hunt", ws.id, huntId], queryFn: () => api<HuntDetail>(base) });
  function onDone(d: HuntDetail) {
    qc.setQueryData(["hunt", ws.id, huntId], d);
    void qc.invalidateQueries({ queryKey: ["hunts", ws.id] });
    setEditing(false);
  }
  const reopen = useMutation({
    mutationFn: (version: number) => api<HuntDetail>(`${base}/reopen`, { method: "POST", body: { version } }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  if (q.error) return <main className="pad"><p className="error">{q.error.message}</p></main>;
  if (!q.data) return <main className="pad"><p className="muted">Loading…</p></main>;
  const { hunt: h, entries } = q.data;
  const open = h.status === "open";
  return (
    <main className="pad" style={{ maxWidth: 1100 }}>
      <p className="small"><Link href={`/w/${ws.id}/hunts`}>Hunts</Link></p>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
        <h1 style={{ marginBottom: 4 }}>{h.title}</h1>
        {h.can_edit && open && !editing && <button type="button" onClick={() => setEditing(true)}>Edit</button>}
      </div>
      <p className="muted small" style={{ marginTop: 0 }}>
        Started by {h.created_by_name}, <Time value={h.created_at} />
        {h.updated_at ? <>; last changed by {h.updated_by_name}, <Time value={h.updated_at} /></> : ""}.{" "}
        <span className="badge assert" title="Written by an analyst">analyst assertion</span>
      </p>
      {editing ? <EditHunt detail={q.data} base={base} onDone={onDone} /> : (
        <dl className="facts">
          <dt>Hypothesis</dt><dd className="note-body">{h.hypothesis || <span className="muted">none written</span>}</dd>
          <dt>Techniques</dt><dd className="mono">{h.techniques.join(", ") || <span className="muted">none</span>}</dd>
          <dt>State</dt><dd>{huntState(h)}{h.concluded_at ? <>, <Time value={h.concluded_at} /></> : ""}</dd>
          {!open && <><dt>Conclusion</dt><dd className="note-body">{h.conclusion}</dd></>}
        </dl>
      )}
      {!open && h.can_edit && (
        <p>
          <button type="button" onClick={() => reopen.mutate(h.version)} disabled={reopen.isPending}>Reopen hunt</button>
          {error && <span className="error" role="alert"> {error}</span>}
        </p>
      )}
      <h2>Entries</h2>
      {entries.length === 0 && <p className="muted">Nothing yet. Add a note, or save a view from the Hunting page.</p>}
      <div className="stack">
        {entries.map((e) => <Entry key={e.id} entry={e} base={base} onDone={onDone} />)}
      </div>
      {open && ws.role !== "reviewer" && (
        <div className="stack" style={{ marginTop: 14 }}>
          <AddNote base={base} onDone={onDone} />
          {h.can_edit && <Conclude base={base} version={h.version} onDone={onDone} />}
        </div>
      )}
    </main>
  );
}
