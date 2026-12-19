"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import {
  api, CONFIDENCE_LEVELS, DISPOSITIONS, INDICATOR_TYPES, SEVERITIES, words,
  type Disposition, type Indicator, type IndicatorImportResult, type IndicatorMatches, type IndicatorType,
} from "@/lib/api";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { ReferencedByList } from "@/components/investigate/parts";

function DispositionBadge({ value }: { value: Disposition }) {
  const cls = value === "malicious" ? "critical" : value === "suspicious" ? "high" : value === "benign" ? "ok" : "";
  return <span className={`badge ${cls}`}>{value}</span>;
}

function ImportDialog({ onDone }: { onDone: () => void }) {
  const ws = useWorkspace();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [source, setSource] = useState("");
  const [preview, setPreview] = useState<IndicatorImportResult | null>(null);
  const [error, setError] = useState("");
  const run = useMutation({
    mutationFn: (dry: boolean) =>
      api<IndicatorImportResult>(`/workspaces/${ws.id}/indicators/import`, { method: "POST", body: { text, source, dry_run: dry } }),
    onSuccess: (r) => {
      setError("");
      if (r.dry_run) setPreview(r);
      else { setOpen(false); setText(""); setPreview(null); onDone(); }
    },
    onError: (e) => setError(e.message),
  });
  const newCount = preview?.rows.filter((r) => r.status === "new").length ?? 0;
  return (
    <Dialog.Root open={open} onOpenChange={(v) => { setOpen(v); setPreview(null); setError(""); }}>
      <Dialog.Trigger asChild><button>Import CSV</button></Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/30" />
        <Dialog.Content className="fixed left-1/2 top-[8vh] z-50 w-[min(720px,calc(100vw-32px))] -translate-x-1/2 rounded-xl border border-line bg-panel p-5 shadow-[var(--shadow-pop)] outline-none">
          <div className="mb-3 flex items-center justify-between">
            <Dialog.Title className="m-0 text-[15px] font-semibold">Import indicators</Dialog.Title>
            <Dialog.Close asChild><button className="ghost icon" aria-label="Close"><X size={16} /></button></Dialog.Close>
          </div>
          <Dialog.Description className="muted small mb-3">
            One per line: <span className="mono">type,value[,disposition[,description]]</span>. Defanged values such
            as <span className="mono">10[.]0[.]0[.]1</span> are accepted. Existing indicators are skipped, never changed.
          </Dialog.Description>
          <div className="stack">
            <textarea className="mono" rows={9} value={text} spellCheck={false} aria-label="CSV text"
              placeholder={"type,value,disposition,description\ndomain,update-check[.]example,malicious,From vendor report 2026-11"}
              onChange={(e) => { setText(e.target.value); setPreview(null); }} />
            <label className="field">Source<input value={source} maxLength={300} onChange={(e) => setSource(e.target.value)} placeholder="Where these came from" /></label>
            {preview && (
              <div className="inv-preview">
                <p className="small">{newCount} new, {preview.existing} already present, {preview.errors} with errors.</p>
                <table className="data">
                  <thead><tr><th>Line</th><th>Type</th><th>Value</th><th>Result</th></tr></thead>
                  <tbody>
                    {preview.rows.slice(0, 200).map((r) => (
                      <tr key={r.line}>
                        <td className="mono">{r.line}</td><td className="small">{r.type}</td>
                        <td className="mono small" style={{ wordBreak: "break-all" }}>{r.value}</td>
                        <td className="small">{r.status === "error" ? <span className="error">{r.message}</span> : r.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row justify-end">
              <Dialog.Close asChild><button type="button">Cancel</button></Dialog.Close>
              {preview ? (
                <button className="primary" disabled={run.isPending || newCount === 0} onClick={() => run.mutate(false)}>
                  Add {newCount} indicator{newCount === 1 ? "" : "s"}
                </button>
              ) : (
                <button className="primary" disabled={run.isPending || !text.trim()} onClick={() => run.mutate(true)}>Check</button>
              )}
            </div>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function Detail({ i, onChanged, onDeleted }: { i: Indicator; onChanged: () => void; onDeleted: () => void }) {
  const ws = useWorkspace();
  const base = `/workspaces/${ws.id}/indicators/${i.id}`;
  const [error, setError] = useState("");
  const matches = useQuery({
    queryKey: ["indicator-matches", ws.id, i.id],
    enabled: i.matchable,
    queryFn: () => api<IndicatorMatches>(`${base}/matches`, { query: { limit: 50 } }),
  });
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Indicator>(base, { method: "PATCH", body: { version: i.version, ...body } }),
    onSuccess: () => { setError(""); onChanged(); },
    onError: (e) => setError(e.message),
  });
  const del = useMutation({
    mutationFn: () => api(base, { method: "DELETE" }),
    onSuccess: onDeleted,
    onError: (e) => setError(e.message),
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    save.mutate({
      disposition: String(d.get("disposition")),
      confidence: String(d.get("confidence")),
      severity: String(d.get("severity")),
      description: String(d.get("description") ?? ""),
      source: String(d.get("source") ?? ""),
    });
  }
  return (
    <div className="stack">
      <div>
        <div className="muted small">{words(i.type)}</div>
        <div className="mono" style={{ wordBreak: "break-all", fontSize: 13 }}>{i.value}</div>
        <div className="muted small" style={{ marginTop: 4 }}>
          Added by {i.created_by_name}, <Time value={i.created_at} />{i.source && <> · {i.source}</>}
        </div>
      </div>
      <form className="stack" onSubmit={submit} key={i.version}>
        <div className="row">
          <label className="field">Disposition
            <select name="disposition" defaultValue={i.disposition} disabled={!ws.canEdit}>{DISPOSITIONS.map((d) => <option key={d}>{d}</option>)}</select>
          </label>
          <label className="field">Confidence
            <select name="confidence" defaultValue={i.confidence} disabled={!ws.canEdit}>{CONFIDENCE_LEVELS.map((c) => <option key={c}>{c}</option>)}</select>
          </label>
          <label className="field">Severity
            <select name="severity" defaultValue={i.severity} disabled={!ws.canEdit}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
          </label>
        </div>
        <label className="field">Description<textarea name="description" rows={3} maxLength={5000} defaultValue={i.description} disabled={!ws.canEdit} /></label>
        <label className="field">Source<input name="source" maxLength={300} defaultValue={i.source} disabled={!ws.canEdit} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        {ws.canEdit && (
          <div className="row">
            <button disabled={save.isPending}>Save</button>
            <span className="grow" />
            <button type="button" className="danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete</button>
          </div>
        )}
      </form>

      <section>
        <h4 className="inv-h4">Seen in stored data</h4>
        {!i.matchable && <p className="muted small">Cartographer does not search stored records for this type.</p>}
        {matches.error && <p className="error">{matches.error.message}</p>}
        {matches.data && (
          <>
            <p className="muted small">
              {matches.data.total === 0
                ? "No stored connection, protocol or endpoint record contains this value."
                : `${matches.data.total === 1 ? "1 record contains" : `${matches.data.total}${matches.data.total >= 200 ? "+" : ""} records contain`} this value. A match is a lead to check, not proof of compromise.`}
            </p>
            <ul className="list inv-matches">
              {matches.data.items.map((m) => (
                <li key={`${m.record_type}-${m.record_id}-${m.field}`}>
                  <span className="badge">{m.record_type}</span>
                  <span className="grow min-w-0">
                    <span className="mono small block truncate" title={m.summary}>{m.summary}</span>
                    <span className="muted small">{m.field} · <Time value={m.ts} /></span>
                  </span>
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
      <section>
        <h4 className="inv-h4">Cited by</h4>
        <ReferencedByList targetType="indicator" targetId={i.id} />
        <p className="small" style={{ margin: "8px 0 0" }}>
          <Link href={`/w/${ws.id}/graph?n=${encodeURIComponent(`indicator:${i.id}`)}`}>Open in investigation graph</Link>
        </p>
      </section>
    </div>
  );
}

export default function IndicatorsPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const [url, setUrl] = useUrlState(
    { id: "", type: "", disposition: "", q: "" },
    { type: INDICATOR_TYPES, disposition: DISPOSITIONS },
  );
  const selected = /^[0-9a-f-]{36}$/.test(url.id) ? url.id : null;
  const setSelected = (v: string | null) => setUrl({ id: v ?? "" });
  const type = url.type as IndicatorType | "";
  const disposition = url.disposition as Disposition | "";
  const q = url.q;
  const setType = (v: IndicatorType | "") => setUrl({ type: v });
  const setDisposition = (v: Disposition | "") => setUrl({ disposition: v });
  const setQ = (v: string) => setUrl({ q: v });
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState("");
  const list = useQuery({
    queryKey: ["indicators", ws.id, type, disposition, q],
    queryFn: () => api<Indicator[]>(`/workspaces/${ws.id}/indicators`, { query: { type, disposition, q } }),
  });
  const sweep = useQuery({
    queryKey: ["indicator-sweep", ws.id],
    queryFn: () => api<{ indicator_id: string; total: number }[]>(`/workspaces/${ws.id}/indicator-sweep`),
  });
  const seen = new Map((sweep.data ?? []).map((s) => [s.indicator_id, s.total]));
  const refresh = () => {
    for (const k of ["indicators", "indicator-sweep", "indicator-matches", "audit"]) void qc.invalidateQueries({ queryKey: [k, ws.id] });
  };
  const create = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Indicator>(`/workspaces/${ws.id}/indicators`, { method: "POST", body }),
    onSuccess: (i) => { setAdding(false); setError(""); setSelected(i.id); refresh(); },
    onError: (e) => setError(e.message),
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    create.mutate({
      type: String(d.get("type")),
      value: String(d.get("value") ?? ""),
      disposition: String(d.get("disposition")),
      description: String(d.get("description") ?? ""),
    });
  }
  const current = list.data?.find((i) => i.id === selected);

  return (
    <div className="workbench inv-bench">
      <main className="pad">
        <div className="row" style={{ alignItems: "baseline" }}>
          <h1 className="grow">Indicators</h1>
          <a href={`/api/v1/workspaces/${ws.id}/indicators.csv`}>Export CSV</a>
          {ws.canEdit && <ImportDialog onDone={refresh} />}
          {ws.canEdit && !adding && <button className="primary" onClick={() => setAdding(true)}>Add indicator</button>}
        </div>
        <p className="muted" style={{ maxWidth: 900 }}>
          Values you are watching for, with your judgement of each. Cartographer looks for them in stored connections,
          protocol records and endpoint events. A match shows where to look; it is not a verdict.
        </p>
        {adding && (
          <form className="card stack" style={{ maxWidth: 720, marginBottom: 14 }} onSubmit={submit}>
            <div className="row">
              <label className="field">Type
                <select name="type" defaultValue="domain">{INDICATOR_TYPES.map((t) => <option key={t} value={t}>{words(t)}</option>)}</select>
              </label>
              <label className="field grow">Value<input name="value" required maxLength={2000} autoFocus className="mono" /></label>
              <label className="field">Disposition
                <select name="disposition" defaultValue="unknown">{DISPOSITIONS.map((d) => <option key={d}>{d}</option>)}</select>
              </label>
            </div>
            <label className="field">Description<input name="description" maxLength={5000} /></label>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row">
              <button className="primary" disabled={create.isPending}>Add</button>
              <button type="button" onClick={() => { setAdding(false); setError(""); }}>Cancel</button>
            </div>
          </form>
        )}
        <div className="row" style={{ marginBottom: 10 }}>
          <select aria-label="Type" value={type} onChange={(e) => setType(e.target.value as IndicatorType | "")}>
            <option value="">All types</option>
            {INDICATOR_TYPES.map((t) => <option key={t} value={t}>{words(t)}</option>)}
          </select>
          <select aria-label="Disposition" value={disposition} onChange={(e) => setDisposition(e.target.value as Disposition | "")}>
            <option value="">Any disposition</option>
            {DISPOSITIONS.map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
          <input type="search" placeholder="Search values and descriptions" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 260 }} />
        </div>
        {list.error && <p className="error">{list.error.message}</p>}
        {list.data?.length === 0 && <p className="muted">{type || disposition || q ? "No indicators match." : "No indicators yet."}</p>}
        {!!list.data?.length && (
          <table className="data">
            <thead><tr><th>Type</th><th>Value</th><th>Disposition</th><th title="Stored records that contain the value">Seen</th><th>Source</th><th>Added</th></tr></thead>
            <tbody>
              {list.data.map((i) => (
                <tr key={i.id} className={i.id === selected ? "selected" : ""} onClick={() => setSelected(i.id)} style={{ cursor: "pointer" }}>
                  <td className="small">{words(i.type)}</td>
                  <td className="mono small" style={{ maxWidth: 420, wordBreak: "break-all" }}>
                    <button type="button" className="link mono" onClick={() => setSelected(i.id)}>{i.value}</button>
                    {i.expired && <span className="badge" style={{ marginLeft: 6 }}>expired</span>}
                  </td>
                  <td><DispositionBadge value={i.disposition} /></td>
                  <td className="mono">{i.matchable ? (seen.get(i.id) ?? "…") : <span className="muted">n/a</span>}</td>
                  <td className="small">{i.source}</td>
                  <td className="small"><Time value={i.created_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="muted small" style={{ marginTop: 10 }}>
          To use an indicator in an investigation, link it from a <Link href={`/w/${ws.id}/findings`}>finding</Link> or{" "}
          <Link href={`/w/${ws.id}/hypotheses`}>hypothesis</Link>.
        </p>
      </main>
      {current && (
        <aside className="right">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
            <h3 style={{ margin: 0 }}>Indicator</h3>
            <button className="ghost icon" aria-label="Close" onClick={() => setSelected(null)}><X size={16} /></button>
          </div>
          <Detail key={current.id} i={current} onChanged={refresh} onDeleted={() => { setSelected(null); refresh(); }} />
        </aside>
      )}
    </div>
  );
}
