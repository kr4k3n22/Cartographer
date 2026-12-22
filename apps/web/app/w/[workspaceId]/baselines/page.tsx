"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import {
  api,
  deviationText,
  FACET_TEXT,
  hourOfWeek,
  type LocalOffset,
  isRuleFacet,
  label,
  type Baseline,
  type BaselineComparison,
  type BaselineEntry,
  type Deviation,
  type DeviationPage,
  type Level,
  type Page,
  type SummaryFacet,
  type Suppression,
  type BaselineUpdate,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

const PAGE = 100;


function facetName(facet: string): string {
  const [who, verb] = FACET_TEXT[facet] ?? ["", label(facet)];
  return facet === "new_host" ? "new address" : `${who} ${verb}`;
}

function entryValue(e: { facet: string; value: string }, local?: LocalOffset): string {
  return e.facet === "hour" ? hourOfWeek(e.value, local) : e.value;
}

function LevelBadge({ level }: { level: Level }) {
  return (
    <span className={`badge level-${level}`} title="Attention level: a heuristic from the kind of change, not a verdict">
      {level}
    </span>
  );
}

function SuppressForm({
  base,
  dev,
  onDone,
}: {
  base: string;
  dev: Deviation;
  onDone: () => void;
}) {
  const t = useTime();
  const [reason, setReason] = useState("");
  const [scope, setScope] = useState<"exact" | "subject" | "value">("exact");
  const [error, setError] = useState("");
  const create = useMutation({
    mutationFn: () =>
      api<Suppression>(`${base}/baseline-suppressions`, {
        method: "POST",
        body: {
          facet: dev.facet,
          subject: scope === "value" ? "" : dev.subject,
          value: scope === "subject" || dev.facet === "new_host" ? "" : dev.value,
          reason,
        },
      }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  return (
    <form
      className="stack small"
      style={{ marginTop: 6 }}
      onSubmit={(e) => { e.preventDefault(); create.mutate(); }}
      aria-label="Mark as expected"
    >
      {dev.facet !== "new_host" && (
        <label className="field">Hide
          <select value={scope} onChange={(e) => setScope(e.target.value as typeof scope)}>
            <option value="exact">this value for {dev.subject}</option>
            <option value="subject">any {facetName(dev.facet)} value for {dev.subject}</option>
            <option value="value">{entryValue(dev, t.offset)} for any {FACET_TEXT[dev.facet]?.[0] ?? "subject"}</option>
          </select>
        </label>
      )}
      <label className="field">Why it is expected
        <input value={reason} onChange={(e) => setReason(e.target.value)} required maxLength={2000}
          placeholder="Change ticket, owner, or what you checked" />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div><button className="primary" disabled={!reason.trim() || create.isPending}>Mark as expected</button></div>
    </form>
  );
}

function Deviations({ base, wsId, baseline, canEdit }: { base: string; wsId: string; baseline: Baseline; canEdit: boolean }) {
  const t = useTime();
  const qc = useQueryClient();
  const [form, setForm] = useState({ start: "", end: "" });
  const [range, setRange] = useState<{ start: string; end: string } | null>(null);
  const [facet, setFacet] = useState("");
  const [level, setLevel] = useState<Level | "">("");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const devs = useQuery({
    queryKey: ["deviations", baseline.id, range, facet, level, showSuppressed, offset],
    queryFn: () =>
      api<DeviationPage>(`${base}/baselines/${baseline.id}/deviations`, {
        query: {
          start: range?.start,
          end: range?.end,
          facet: facet || undefined,
          level: level || undefined,
          include_suppressed: showSuppressed ? "true" : undefined,
          offset,
          limit: PAGE,
        },
      }),
    enabled: range !== null,
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    setRange({ start: t.toUtc(form.start), end: t.toUtc(form.end) });
    setOffset(0);
  }
  const d = devs.data;
  return (
    <section className="stack" aria-label="Deviations">
      <h3 style={{ marginBottom: 0 }}>Compare a window with this baseline</h3>
      <p className="small muted" style={{ margin: 0 }}>
        Lists what happened in the window that the baseline does not contain. That something is new is read straight
        from the stored records; the attention level and the peer-group note are heuristics, not findings.
        {baseline.follows_new_data &&
          " This baseline keeps learning, so it has read the window too. Only what it had first seen before the window starts counts as known."}
      </p>
      <form className="row" onSubmit={submit} aria-label="Comparison window">
        <label className="field">From ({t.short})
          <input type="datetime-local" required value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} />
        </label>
        <label className="field">To ({t.short})
          <input type="datetime-local" required value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} />
        </label>
        <button className="primary">Compare</button>
        <button
          type="button"
          onClick={() => {
            const end = new Date();
            setRange({ start: new Date(end.getTime() - 24 * 3600 * 1000).toISOString(), end: end.toISOString() });
            setOffset(0);
          }}
        >
          Last 24 hours
        </button>
        <label className="field">Kind
          <select value={facet} onChange={(e) => { setFacet(e.target.value); setOffset(0); }}>
            <option value="">all</option>
            {Object.keys(FACET_TEXT).filter((f) => !f.endsWith("_group")).map((f) => (
              <option key={f} value={f}>{facetName(f)}</option>
            ))}
          </select>
        </label>
        <label className="field">Attention
          <select value={level} onChange={(e) => { setLevel(e.target.value as Level | ""); setOffset(0); }}>
            <option value="">any</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option>
          </select>
        </label>
        <label className="row small">
          <input type="checkbox" checked={showSuppressed} onChange={(e) => { setShowSuppressed(e.target.checked); setOffset(0); }} />
          Show items marked as expected
        </label>
      </form>
      {devs.error && <p className="error" role="alert">{devs.error.message}</p>}
      {d && (
        <p className="small">
          {d.total.toLocaleString()} differences
          {Object.keys(d.by_facet).length > 0 && ` (${Object.entries(d.by_facet).map(([f, n]) => `${facetName(f)}: ${n}`).join(", ")})`}.
          {d.suppressed > 0 && ` ${d.suppressed} marked as expected${showSuppressed ? " are shown" : " are hidden"}.`}
          {d.truncated_facets.length > 0 && ` Cut short for: ${d.truncated_facets.map(facetName).join(", ")}.`}
        </p>
      )}
      {d && d.skipped_facets.length > 0 && (
        <p className="small muted" style={{ margin: 0 }}>
          Not compared, because this baseline did not record them: {d.skipped_facets.map(facetName).join(", ")}.
          {d.skipped_facets.some((f) => f === "asn_out" || f === "country_out") &&
            " Networks and countries need an ASN or country database loaded before the baseline is built."}
        </p>
      )}
      {d?.reference_changed && (
        <p className="small" role="status" style={{ margin: 0 }}>
          The ASN or country data changed after this baseline was built, so some networks or countries may be listed
          only because the data changed. Build a new baseline to compare on the current data.
        </p>
      )}
      {d && (
        <table className="data">
          <thead><tr><th>Attention</th><th>What differs</th><th>Asset</th><th>Times</th><th>First</th><th>Last</th><th>Why it is listed</th><th /></tr></thead>
          <tbody>
            {d.items.length === 0 && <tr><td colSpan={8} className="muted">Nothing in this window differs from the baseline.</td></tr>}
            {d.items.map((x) => {
              const key = `${x.facet}|${x.subject}|${x.value}`;
              return (
                <tr key={key} className={x.suppressed_by ? "muted" : ""}>
                  <td><LevelBadge level={x.level} /> <span className="badge" title="Computed by comparison, not observed directly">inferred</span></td>
                  <td>
                    <span className="mono">{deviationText(x, t.offset)}</span>
                    {x.suppressed_by && <span className="badge">marked as expected</span>}
                  </td>
                  <td>{x.asset_id ? x.asset_name : <span className="muted">none</span>}</td>
                  <td>{x.count.toLocaleString()}</td>
                  <td className="small"><Time value={x.first_seen} /></td>
                  <td className="small"><Time value={x.last_seen} /></td>
                  <td className="small">
                    {x.reason}
                    {x.evidence_ids.length > 0 && (
                      <div>
                        Evidence:{" "}
                        {x.evidence_ids.map((id, i) => (
                          <span key={id}>
                            {i > 0 && ", "}
                            <Link href={`/w/${wsId}/traffic?evidence=${id}${(FACET_TEXT[x.facet]?.[0] ?? "") === "address" ? `&host=${encodeURIComponent(x.subject)}` : ""}`}>
                              {id.slice(0, 8)}
                            </Link>
                          </span>
                        ))}
                      </div>
                    )}
                    {open === key && (
                      <SuppressForm
                        base={base}
                        dev={x}
                        onDone={() => {
                          setOpen(null);
                          void qc.invalidateQueries({ queryKey: ["deviations", baseline.id] });
                          void qc.invalidateQueries({ queryKey: ["suppressions", wsId] });
                        }}
                      />
                    )}
                  </td>
                  <td>
                    {canEdit && !x.suppressed_by && (
                      <button type="button" onClick={() => setOpen(open === key ? null : key)}>
                        {open === key ? "Cancel" : "Expected"}
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {d && d.total > PAGE && (
        <div className="row">
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
          <span className="small muted">{offset + 1} to {Math.min(offset + PAGE, d.total)} of {d.total.toLocaleString()}</span>
          <button disabled={offset + PAGE >= d.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>
      )}
    </section>
  );
}

function NetworkSummary({ base, baseline }: { base: string; baseline: Baseline }) {
  const t = useTime();
  const summary = useQuery({
    queryKey: ["baseline-summary", baseline.id],
    queryFn: () => api<Record<string, SummaryFacet>>(`${base}/baselines/${baseline.id}/summary`),
  });
  const facets = Object.keys(FACET_TEXT).filter((f) => summary.data?.[f]);
  if (summary.error) return <p className="error small">{summary.error.message}</p>;
  if (!summary.data) return null;
  return (
    <section className="stack" aria-label="Network overview">
      <h3 style={{ marginBottom: 0 }}>Network overview</h3>
      <p className="small muted" style={{ margin: 0 }}>
        What the whole network did in the training window, by kind. Values are ranked by how many subjects share them.
        Open an asset on the map or the Assets tab to see its own part of this baseline.
      </p>
      {facets.length === 0 && <p className="muted small">The training window had no records to learn from.</p>}
      <div className="summary-grid" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))", gap: 12 }}>
        {facets.map((f) => {
          const s = summary.data[f];
          if (!s) return null;
          const [who] = FACET_TEXT[f] ?? ["subject"];
          return (
            <div key={f} className="card small stack" style={{ gap: 4 }}>
              <strong>{facetName(f)}</strong>
              <span className="muted">{s.subjects.toLocaleString()} {who === "address" ? "addresses" : `${who}s`}, {s.entries.toLocaleString()} entries</span>
              <ol className="mono" style={{ margin: 0, paddingLeft: 20 }}>
                {s.top.map((top) => (
                  <li key={top.value}>
                    {f === "hour" ? hourOfWeek(top.value, t.offset) : top.value}{" "}
                    <span className="muted">{top.subjects} {top.subjects === 1 ? who : who === "address" ? "addresses" : `${who}s`}</span>
                  </li>
                ))}
              </ol>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function Entries({ base, baseline }: { base: string; baseline: Baseline }) {
  const t = useTime();
  const facets = Object.entries(baseline.stats.entries ?? {}).filter(([, n]) => n > 0);
  const [facet, setFacet] = useState(facets[0]?.[0] ?? "");
  const [subject, setSubject] = useState("");
  const entries = useQuery({
    queryKey: ["baseline-entries", baseline.id, facet, subject],
    queryFn: () =>
      api<Page<BaselineEntry>>(`${base}/baselines/${baseline.id}/entries`, {
        query: { facet, subject: subject || undefined, limit: 200 },
      }),
    enabled: facet !== "",
  });
  if (facets.length === 0) return <p className="muted small">The training window had no records to learn from.</p>;
  return (
    <section className="stack" aria-label="What the baseline contains">
      <h3 style={{ marginBottom: 0 }}>What the baseline contains</h3>
      <div className="row">
        <label className="field">Kind
          <select value={facet} onChange={(e) => setFacet(e.target.value)}>
            {facets.map(([f, n]) => <option key={f} value={f}>{facetName(f)} ({n.toLocaleString()})</option>)}
          </select>
        </label>
        <label className="field">Subject
          <input value={subject} onChange={(e) => setSubject(e.target.value.trim())} maxLength={300} placeholder="10.0.0.1" />
        </label>
      </div>
      <table className="data small">
        <thead><tr><th>{FACET_TEXT[facet]?.[0] ?? "Subject"}</th><th>{FACET_TEXT[facet]?.[1] ?? "Value"}</th><th>{facet.endsWith("_group") ? "Hosts" : "Times"}</th><th>First</th><th>Last</th></tr></thead>
        <tbody>
          {entries.data?.items.map((e) => (
            <tr key={`${e.subject}|${e.value}`}>
              <td className="mono">{e.subject}</td>
              <td className="mono">{entryValue(e, t.offset)}</td>
              <td>{e.count.toLocaleString()}</td>
              <td><Time value={e.first_seen} /></td>
              <td><Time value={e.last_seen} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {entries.data && entries.data.total > entries.data.items.length && (
        <p className="small muted">Showing the {entries.data.items.length} most frequent of {entries.data.total.toLocaleString()}. Filter by subject to see more.</p>
      )}
    </section>
  );
}

function Compare({ base, baselines, current }: { base: string; baselines: Baseline[]; current: Baseline }) {
  const t = useTime();
  const others = baselines.filter((b) => b.id !== current.id && b.status === "ready");
  const [other, setOther] = useState("");
  const cmp = useQuery({
    queryKey: ["baseline-compare", other, current.id],
    queryFn: () => api<BaselineComparison>(`${base}/baselines/compare`, { query: { a: other, b: current.id } }),
    enabled: other !== "",
  });
  if (others.length === 0) return null;
  const c = cmp.data;
  return (
    <section className="stack" aria-label="Compare baselines">
      <h3 style={{ marginBottom: 0 }}>Compare with an earlier baseline</h3>
      <label className="field">Earlier baseline
        <select value={other} onChange={(e) => setOther(e.target.value)}>
          <option value="">choose…</option>
          {others.map((b) => <option key={b.id} value={b.id}>{b.name} ({t.date(b.train_start)} to {t.date(b.train_end)})</option>)}
        </select>
      </label>
      {cmp.error && <p className="error">{cmp.error.message}</p>}
      {c && (
        <div className="row" style={{ alignItems: "flex-start" }}>
          {([["New in this baseline", c.added, c.added_by_facet], ["Gone from this baseline", c.dropped, c.dropped_by_facet]] as const).map(([title, rows, counts]) => (
            <div key={title} className="grow stack small">
              <strong>{title}</strong>
              <span className="muted">
                {Object.keys(counts).length === 0 ? "nothing" : Object.entries(counts).map(([f, n]) => `${facetName(f)}: ${n}`).join(", ")}
              </span>
              <ul className="plain mono">
                {rows.slice(0, 100).map((e) => <li key={`${e.facet}|${e.subject}|${e.value}`}>{deviationText(e, t.offset)}</li>)}
              </ul>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function Suppressions({ base, wsId, canEdit }: { base: string; wsId: string; canEdit: boolean }) {
  const t = useTime();
  const qc = useQueryClient();
  const rows = useQuery({
    queryKey: ["suppressions", wsId],
    queryFn: () => api<Suppression[]>(`${base}/baseline-suppressions`),
    select: (items) => items.filter((s) => !isRuleFacet(s.facet)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`${base}/baseline-suppressions/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["suppressions", wsId] });
      void qc.invalidateQueries({ queryKey: ["deviations"] });
    },
  });
  return (
    <section className="stack" aria-label="Marked as expected">
      <h2 style={{ marginBottom: 0 }}>Marked as expected</h2>
      <p className="small muted" style={{ margin: 0 }}>
        Analyst decisions that a difference is expected. They apply to every baseline in this workspace and each change
        is in the audit log.
      </p>
      <table className="data small">
        <thead><tr><th>Kind</th><th>Subject</th><th>Value</th><th>Reason</th><th>By</th><th>Expires</th><th /></tr></thead>
        <tbody>
          {rows.data?.length === 0 && <tr><td colSpan={7} className="muted">Nothing has been marked as expected.</td></tr>}
          {rows.data?.map((s) => (
            <tr key={s.id}>
              <td>{facetName(s.facet)}</td>
              <td className="mono">{s.subject || <span className="muted">any</span>}</td>
              <td className="mono">{s.value ? entryValue(s, t.offset) : <span className="muted">any</span>}</td>
              <td>{s.reason}</td>
              <td>{s.created_by_name} <span className="muted"><Time value={s.created_at} /></span></td>
              <td>{s.expires_at ? <Time value={s.expires_at} /> : "never"}</td>
              <td>{canEdit && <button className="danger" onClick={() => remove.mutate(s.id)}>Remove</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** What a following baseline read after it was computed, newest first. */
function Updates({ base, baseline }: { base: string; baseline: Baseline }) {
  const updates = useQuery({
    queryKey: ["baseline-updates", baseline.id],
    queryFn: () => api<BaselineUpdate[]>(`${base}/baselines/${baseline.id}/updates`, { query: { limit: 20 } }),
    refetchInterval: 15000,
  });
  const n = baseline.stats.updates ?? 0;
  return (
    <section className="stack" aria-label="Learning from new data">
      <h3 style={{ marginBottom: 0 }}>Learning from new data</h3>
      <p className="small muted" style={{ margin: 0 }}>
        Each import that finishes is read into this baseline within about a minute: new values are added, known ones
        counted again. {n.toLocaleString()} imports read since it was computed
        {baseline.stats.last_update_at ? <>, the last at <Time value={baseline.stats.last_update_at} /></> : ""}.
        A Sysmon connection that turns out to be the same as a sensor record is taken back out, so each connection
        counts once.
      </p>
      {updates.data && updates.data.length > 0 && (
        <table className="data">
          <thead><tr><th>Read at</th><th>Import</th><th>New values</th><th>Counted again</th><th>Paired Sysmon records taken out</th></tr></thead>
          <tbody>
            {updates.data.map((u) => (
              <tr key={u.job_id}>
                <td className="small"><Time value={u.created_at} /></td>
                <td className="small">{u.live_source ? `${u.live_source} (live)` : u.filename}</td>
                <td>{u.added.toLocaleString()}</td>
                <td>{u.changed.toLocaleString()}</td>
                <td>{u.unpaired ? `${u.unpaired.toLocaleString()} (${u.removed.toLocaleString()} values dropped to zero)` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export default function BaselinesPage() {
  const t = useTime();
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ name: "", start: "", end: "", follow: false });
  const baselines = useQuery({
    queryKey: ["baselines", ws.id],
    queryFn: () => api<Baseline[]>(`${base}/baselines`),
    refetchInterval: (q) => (q.state.data?.some((b) => b.status === "queued" || b.status === "running") ? 3000 : false),
  });
  const done = () => qc.invalidateQueries({ queryKey: ["baselines", ws.id] });
  const create = useMutation({
    mutationFn: () =>
      api<Baseline>(`${base}/baselines`, {
        method: "POST",
        body: form.follow
          ? { name: form.name.trim(), train_start: t.toUtc(form.start), follows_new_data: true }
          : { name: form.name.trim(), train_start: t.toUtc(form.start), train_end: t.toUtc(form.end) },
      }),
    onSuccess: (b) => { setSelected(b.id); setForm({ name: "", start: "", end: "", follow: false }); setError(""); void done(); },
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`${base}/baselines/${id}`, { method: "DELETE" }),
    onSuccess: () => { setSelected(null); void done(); },
    onError: (e) => setError(e.message),
  });
  const retry = useMutation({
    mutationFn: (id: string) => api(`${base}/baselines/${id}/retry`, { method: "POST" }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const follow = useMutation({
    mutationFn: ({ id, on }: { id: string; on: boolean }) =>
      api(`${base}/baselines/${id}`, { method: "PATCH", body: { follows_new_data: on } }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const current = baselines.data?.find((b) => b.id === selected);

  return (
    <main className="pad stack">
      <h1 style={{ marginBottom: 0 }}>Baselines</h1>
      <p className="muted" style={{ margin: 0 }}>
        A baseline records what each address, account, computer and peer group did during a training window: who it
        talked to, which ports it used and answered on, when it was active, what it looked up, which TLS server names
        and Kerberos services it used, and which processes connected out. Compare any later window with it to list what
        is new. Peer groups come from the asset types recorded in the inventory.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      <table className="data">
        <thead><tr><th>Name</th><th>Training window</th><th>Status</th><th>Addresses</th><th>Created</th><th /></tr></thead>
        <tbody>
          {baselines.data?.length === 0 && <tr><td colSpan={6} className="muted">No baselines yet.</td></tr>}
          {baselines.data?.map((b) => (
            <tr key={b.id} className={selected === b.id ? "selected" : ""}>
              <td><button className="link" onClick={() => setSelected(b.id)}>{b.name}</button></td>
              <td className="small">
                <Time value={b.train_start} />{" "}
                {b.follows_new_data ? <>onward, through <Time value={b.train_end} /></> : <>to <Time value={b.train_end} /></>}
              </td>
              <td>
                {b.status}
                {b.follows_new_data && <span className="badge ok" title="Reads each new import as it finishes">following</span>}
                {b.error && <div className="error small">{b.error}</div>}
              </td>
              <td>{b.stats.addresses ?? ""}</td>
              <td className="small">{b.created_by_name} <Time value={b.created_at} /></td>
              <td className="row">
                {ws.canEdit && b.status === "failed" && <button onClick={() => retry.mutate(b.id)}>Retry</button>}
                {ws.canEdit && b.status !== "running" && (
                  <button
                    onClick={() => follow.mutate({ id: b.id, on: !b.follows_new_data })}
                    title={b.follows_new_data
                      ? "Keep what it has learned and stop reading new imports"
                      : "Recompute from its start and keep reading new imports"}
                  >
                    {b.follows_new_data ? "Stop following" : "Follow new data"}
                  </button>
                )}
                {ws.canEdit && <button className="danger" onClick={() => remove.mutate(b.id)}>Delete</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {ws.canEdit && (
        <form className="row" aria-label="New baseline" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <label className="field">Name
            <input required maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Normal week, November" />
          </label>
          <label className="field">Training from ({t.short})
            <input type="datetime-local" required value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} />
          </label>
          {!form.follow && (
            <label className="field">to ({t.short})
              <input type="datetime-local" required value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} />
            </label>
          )}
          <label className="row small" title="Read every import that finishes after it is built, batch by batch">
            <input type="checkbox" checked={form.follow} onChange={(e) => setForm({ ...form, follow: e.target.checked })} />
            Keep learning from new data
          </label>
          <button className="primary" disabled={create.isPending}>Build baseline</button>
        </form>
      )}

      {current && current.status === "ready" && (
        <section className="card stack" aria-label="Baseline detail">
          <h2 style={{ margin: 0 }}>{current.name}</h2>
          <p className="small muted" style={{ margin: 0 }}>
            Trained on {current.stats.training_days} days. {current.stats.addresses} addresses.
            {current.stats.peer_groups && current.stats.peer_groups.length > 0 && ` Peer groups: ${current.stats.peer_groups.join(", ")}.`}
            {current.stats.ip_reference && (current.stats.ip_reference.length > 0
              ? ` Networks and countries from: ${current.stats.ip_reference.map((r) => r.filename).join(", ")}.`
              : " No ASN or country data was loaded, so networks and countries are not part of this baseline.")}
            {current.stats.truncated_facets && current.stats.truncated_facets.length > 0 &&
              ` Too many values to keep all of: ${current.stats.truncated_facets.map(facetName).join(", ")}; rarer values were left out and may show up as new.`}
          </p>
          {current.follows_new_data && <Updates key={`u-${current.id}`} base={base} baseline={current} />}
          <NetworkSummary key={`s-${current.id}`} base={base} baseline={current} />
          <Deviations key={current.id} base={base} wsId={ws.id} baseline={current} canEdit={ws.canEdit} />
          <Entries key={`e-${current.id}`} base={base} baseline={current} />
          <Compare base={base} baselines={baselines.data ?? []} current={current} />
        </section>
      )}
      {current && current.status !== "ready" && (
        <p className="muted">This baseline is {current.status}. It is computed in the background from stored records.</p>
      )}
      <Suppressions base={base} wsId={ws.id} canEdit={ws.canEdit} />
    </main>
  );
}
