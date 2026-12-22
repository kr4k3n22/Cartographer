"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { ProcessChain } from "@/components/ProcessChain";
import {
  api,
  baseName,
  hitSuppression,
  isRuleFacet,
  RULE_FACET,
  type DetectionHit,
  type DetectionPage,
  type DetectionRule,
  type HitScope,
  type Level,
  type Suppression,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

const PAGE = 100;


/** Opens the Traffic view on the evidence the hit came from, narrowed to its process or address. */
function recordLink(wsId: string, h: DetectionHit): string {
  const q = new URLSearchParams({ evidence: h.evidence_id ?? "" });
  if (h.record_kind === "endpoint_event") {
    q.set("view", "endpoint");
    if (h.process_guid) q.set("process", h.process_guid);
  } else {
    q.set("view", "events");
    if (h.address || h.subject) q.set("host", h.address || h.subject);
  }
  return `/w/${wsId}/traffic?${q}`;
}

function hitKey(h: DetectionHit): string {
  return `${h.rule}|${h.record_id ?? ""}|${h.subject}|${h.ts}`;
}

function SuppressForm({ base, hit, onDone }: { base: string; hit: DetectionHit; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [scope, setScope] = useState<HitScope>(hit.image ? "exact" : "subject");
  const [error, setError] = useState("");
  const name = hit.image ? baseName(hit.image).toLowerCase() : "";
  const create = useMutation({
    mutationFn: () =>
      api<Suppression>(`${base}/baseline-suppressions`, { method: "POST", body: hitSuppression(hit, scope, reason) }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  return (
    <form
      className="stack small"
      style={{ marginTop: 6 }}
      aria-label="Mark as expected"
      onSubmit={(e) => { e.preventDefault(); create.mutate(); }}
    >
      {name && (
        <label className="field">Hide
          <select value={scope} onChange={(e) => setScope(e.target.value as HitScope)}>
            <option value="exact">{name} on {hit.subject}</option>
            <option value="subject">every match of this rule on {hit.subject}</option>
            <option value="process">{name} on any host</option>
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

function HitDetail({ base, wsId, hit }: { base: string; wsId: string; hit: DetectionHit }) {
  const [chain, setChain] = useState(false);
  return (
    <section className="card stack small" aria-label="Match detail" style={{ marginTop: 8 }}>
      <dl className="facts">
        <dt>Rule</dt><dd>{hit.title} ({hit.techniques.join(", ")})</dd>
        {hit.computer && (<><dt>Computer</dt><dd>{hit.computer}</dd></>)}
        {hit.address && (<><dt>Address</dt><dd className="mono">{hit.address}</dd></>)}
        {hit.image && (<><dt>Process</dt><dd className="mono">{hit.image}</dd></>)}
        {hit.command_line && (<><dt>Command line</dt><dd><code style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{hit.command_line}</code></dd></>)}
        {hit.parent_image && (<><dt>Parent</dt><dd className="mono">{hit.parent_image}</dd></>)}
        {hit.parent_command_line && (<><dt>Parent command line</dt><dd><code style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{hit.parent_command_line}</code></dd></>)}
        {hit.user_name && (<><dt>User</dt><dd>{hit.user_name}</dd></>)}
        {hit.count > 1 && (<><dt>Records</dt><dd>{hit.count.toLocaleString()} from <Time value={hit.ts} /> to <Time value={hit.last_ts} /></dd></>)}
        <dt>Evidence</dt>
        <dd>
          {hit.evidence_id ? (
            <Link href={recordLink(wsId, hit)}>{hit.evidence_id.slice(0, 8)}</Link>
          ) : <span className="muted">none recorded</span>}
          {hit.record_id && <span className="muted"> (record {hit.record_id.slice(0, 8)})</span>}
        </dd>
      </dl>
      {hit.process_guid && (
        <div className="row">
          <button type="button" onClick={() => setChain(!chain)}>{chain ? "Hide process chain" : "Show process chain"}</button>
        </div>
      )}
      {chain && <ProcessChain base={base} guid={hit.process_guid} onClose={() => setChain(false)} />}
      <p className="muted" style={{ margin: 0 }}>
        The match is read from the records. Whether the activity is malicious is for an analyst to decide. Command
        lines are text from the evidence and are never run.
      </p>
    </section>
  );
}

function RuleSuppressions({ base, wsId, rules, canEdit }: { base: string; wsId: string; rules: DetectionRule[]; canEdit: boolean }) {
  const qc = useQueryClient();
  const rows = useQuery({
    queryKey: ["suppressions", wsId],
    queryFn: () => api<Suppression[]>(`${base}/baseline-suppressions`),
    select: (items) => items.filter((s) => isRuleFacet(s.facet)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`${base}/baseline-suppressions/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["suppressions", wsId] });
      void qc.invalidateQueries({ queryKey: ["detections", wsId] });
    },
  });
  const title = (facet: string) => rules.find((r) => RULE_FACET + r.id === facet)?.title ?? facet;
  return (
    <section className="stack" aria-label="Matches marked as expected">
      <h2 style={{ marginBottom: 0 }}>Marked as expected</h2>
      <p className="small muted" style={{ margin: 0 }}>
        Analyst decisions that a match is expected, such as a backup agent reading LSASS. Each change is in the audit
        log.
      </p>
      <table className="data small">
        <thead><tr><th>Rule</th><th>Host</th><th>Process</th><th>Reason</th><th>By</th><th>Expires</th><th /></tr></thead>
        <tbody>
          {rows.data?.length === 0 && <tr><td colSpan={7} className="muted">Nothing has been marked as expected.</td></tr>}
          {rows.data?.map((s) => (
            <tr key={s.id}>
              <td>{title(s.facet)}</td>
              <td className="mono">{s.subject || <span className="muted">any</span>}</td>
              <td className="mono">{s.value || <span className="muted">any</span>}</td>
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

export default function DetectionsPage() {
  const t = useTime();
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [form, setForm] = useState({ start: "", end: "" });
  const [range, setRange] = useState<{ start: string; end: string } | null>(null);
  const [rule, setRule] = useState("");
  const [level, setLevel] = useState<Level | "">("");
  const [subject, setSubject] = useState("");
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const [suppressing, setSuppressing] = useState<string | null>(null);

  const rules = useQuery({ queryKey: ["detection-rules", ws.id], queryFn: () => api<DetectionRule[]>(`${base}/detections/rules`) });
  const hits = useQuery({
    queryKey: ["detections", ws.id, range, rule, level, subject, showSuppressed, offset],
    queryFn: () =>
      api<DetectionPage>(`${base}/detections`, {
        query: {
          start: range?.start,
          end: range?.end,
          rule: rule || undefined,
          level: level || undefined,
          subject: subject || undefined,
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
    setOpen(null);
  }
  const ruleTitle = (id: string) => rules.data?.find((r) => r.id === id)?.title ?? id;
  const d = hits.data;

  return (
    <main className="pad stack">
      <h1 style={{ marginBottom: 0 }}>Detections</h1>
      <p className="muted" style={{ margin: 0 }}>
        Fixed rules for living-off-the-land and credential access activity, plus this workspace&apos;s{" "}
        <Link href={`/w/${ws.id}/rules`}>Sigma rules</Link>, run over the endpoint and protocol records already stored in
        this workspace. Each match links to the record it came from. A match means the records fit
        the rule; it does not mean an attack happened.
      </p>

      <section className="stack" aria-label="Rules">
        <h2 style={{ marginBottom: 0 }}>Rules</h2>
        <table className="data small">
          <thead><tr><th>Rule</th><th>ATT&amp;CK</th><th>Level</th><th>Needs</th><th>Data in this workspace</th></tr></thead>
          <tbody>
            {rules.data?.map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.title}</strong>
                  {r.source === "sigma" && <> <span className="badge assert" title="Written by an analyst in Sigma format">Sigma</span></>}
                  {!r.enabled && <> <span className="badge">turned off</span></>}
                  <div className="muted">{r.description}</div>
                </td>
                <td className="mono">{r.techniques.join(", ")}</td>
                <td><span className={`badge level-${r.level}`}>{r.level}</span></td>
                <td>{r.needs}</td>
                <td>{r.data_present ? "yes" : <span className="muted">none collected yet, so this rule cannot match</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="stack" aria-label="Matches">
        <h2 style={{ marginBottom: 0 }}>Run the rules over a window</h2>
        <form className="row" onSubmit={submit} aria-label="Detection window">
          <label className="field">From ({t.short})
            <input type="datetime-local" required value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} />
          </label>
          <label className="field">To ({t.short})
            <input type="datetime-local" required value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} />
          </label>
          <button className="primary">Run</button>
          <label className="field">Rule
            <select value={rule} onChange={(e) => { setRule(e.target.value); setOffset(0); }}>
              <option value="">all</option>
              {rules.data?.map((r) => <option key={r.id} value={r.id}>{r.title}</option>)}
            </select>
          </label>
          <label className="field">Level
            <select value={level} onChange={(e) => { setLevel(e.target.value as Level | ""); setOffset(0); }}>
              <option value="">any</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option>
            </select>
          </label>
          <label className="field">Host
            <input value={subject} maxLength={300} onChange={(e) => { setSubject(e.target.value.trim()); setOffset(0); }} placeholder="ws-07 or 10.0.0.5" />
          </label>
          <label className="row small">
            <input type="checkbox" checked={showSuppressed} onChange={(e) => { setShowSuppressed(e.target.checked); setOffset(0); }} />
            Show matches marked as expected
          </label>
        </form>
        <p className="small muted" style={{ margin: 0 }}>A window can be up to 92 days.</p>
        {hits.error && <p className="error" role="alert">{hits.error.message}</p>}
        {d && (
          <p className="small">
            {d.total.toLocaleString()} matches
            {Object.keys(d.by_rule).length > 0 && ` (${Object.entries(d.by_rule).map(([r, n]) => `${ruleTitle(r)}: ${n}`).join("; ")})`}.
            {d.suppressed > 0 && ` ${d.suppressed} marked as expected${showSuppressed ? " are shown" : " are hidden"}.`}
            {Object.keys(d.failed_rules).length > 0 &&
              ` Could not run: ${Object.entries(d.failed_rules).map(([r, why]) => `${ruleTitle(r)} (${why})`).join("; ")}.`}
            {d.truncated_rules.length > 0 && ` Stopped early, so some matches are missing, for: ${d.truncated_rules.map(ruleTitle).join(", ")}. Use a shorter window.`}
          </p>
        )}
        {d && (
          <table className="data">
            <thead><tr><th>Level</th><th>Time</th><th>Host</th><th>Rule</th><th>What matched</th><th /></tr></thead>
            <tbody>
              {d.items.length === 0 && <tr><td colSpan={6} className="muted">No records in this window match the rules.</td></tr>}
              {d.items.map((h) => {
                const key = hitKey(h);
                return (
                  <tr key={key} className={h.suppressed_by ? "muted" : open === key ? "selected" : ""}>
                    <td>
                      <span className={`badge level-${h.level}`} title="Set by the rule, not a verdict">{h.level}</span>{" "}
                      <span className="badge" title="A rule match, not an observed fact about intent">inferred</span>
                    </td>
                    <td className="small">
                      <button className="link" onClick={() => setOpen(open === key ? null : key)}><Time value={h.ts} /></button>
                    </td>
                    <td className="mono small">{h.subject}</td>
                    <td className="small">
                      {h.title}
                      {h.rule_source === "sigma" && <> <span className="badge assert">Sigma</span></>}
                      <div className="mono muted">{h.techniques.join(", ")}</div>
                    </td>
                    <td>
                      <span className="mono small" style={{ wordBreak: "break-word" }}>{h.summary}</span>
                      {h.suppressed_by && <span className="badge">marked as expected</span>}
                      {open === key && <HitDetail base={base} wsId={ws.id} hit={h} />}
                      {suppressing === key && (
                        <SuppressForm
                          base={base}
                          hit={h}
                          onDone={() => {
                            setSuppressing(null);
                            void qc.invalidateQueries({ queryKey: ["detections", ws.id] });
                            void qc.invalidateQueries({ queryKey: ["suppressions", ws.id] });
                          }}
                        />
                      )}
                    </td>
                    <td>
                      {ws.canEdit && !h.suppressed_by && (
                        <button type="button" onClick={() => setSuppressing(suppressing === key ? null : key)}>
                          {suppressing === key ? "Cancel" : "Expected"}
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

      <RuleSuppressions base={base} wsId={ws.id} rules={rules.data ?? []} canEdit={ws.canEdit} />
    </main>
  );
}
