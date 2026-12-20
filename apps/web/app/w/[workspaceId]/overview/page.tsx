"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import { dayLevel, ofTotal, OVERVIEW_DAYS, ranked, words, type Overview } from "@/lib/overview";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

const ASSESSMENT_ORDER = ["confirmed_compromise", "suspected_compromise", "remediated", "assessed", "unassessed", "unknown"];
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];
const VERIFICATION_ORDER = ["confirmed", "suspected", "observed", "inferred", "unresolved", "disproven"];

function Tile({ label, value, note, href }: { label: string; value: ReactNode; note: ReactNode; href?: string }) {
  const body = (
    <>
      <div className="ov-label">{label}</div>
      <div className="ov-value">{value}</div>
      <div className="ov-note">{note}</div>
    </>
  );
  return href ? <Link className="ov-tile link-tile" href={href}>{body}</Link> : <div className="ov-tile">{body}</div>;
}

/** Rows of label, count and a bar scaled to the section total. Counts are always printed. */
function Breakdown({ rows, total, tone }: { rows: [string, number][]; total: number; tone?: (k: string) => string }) {
  if (!rows.length) return <p className="small muted m-0">Nothing recorded yet.</p>;
  return (
    <table className="ov-break">
      <tbody>
        {rows.map(([k, n]) => (
          <tr key={k}>
            <th scope="row">{words(k)}</th>
            <td className="mono num">{n.toLocaleString()}</td>
            <td className="bar-cell" aria-hidden>
              <span className={`ov-bar ${tone?.(k) ?? ""}`} style={{ width: `${Math.max(2, (100 * n) / Math.max(total, 1))}%` }} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Section({ title, denominator, children }: { title: string; denominator: ReactNode; children: ReactNode }) {
  return (
    <section className="ov-section">
      <header>
        <h2>{title}</h2>
        <p className="small muted">{denominator}</p>
      </header>
      {children}
    </section>
  );
}

function Collection({ o }: { o: Overview }) {
  const [asTable, setAsTable] = useState(false);
  const c = o.collection;
  // Days are UTC days, so they are labelled by their UTC date whatever the user's zone.
  const dayText = (iso: string) => iso.slice(0, 10);
  if (!c.sources.length) return <p className="small muted">No connection, protocol or Sysmon records in this workspace yet.</p>;
  return (
    <>
      <div className="row small" style={{ justifyContent: "space-between" }}>
        <span className="muted">Records per UTC day. Each row is shaded against its own busiest day.</span>
        <button className="link" onClick={() => setAsTable((v) => !v)}>{asTable ? "Show as strip" : "Show as table"}</button>
      </div>
      {asTable ? (
        <div className="ov-scroll">
          <table className="data">
            <thead><tr><th>Source</th>{c.day_starts.map((d) => <th key={d} className="num">{dayText(d).slice(5)}</th>)}<th>Last record</th></tr></thead>
            <tbody>
              {c.sources.map((s) => (
                <tr key={s.id}>
                  <td>{s.label}</td>
                  {s.days.map((n, i) => <td key={i} className="mono num">{n.toLocaleString()}</td>)}
                  <td className="small"><Time value={s.last} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="ov-strips" style={{ ["--days" as string]: c.day_starts.length }}>
          {c.sources.map((s) => {
            const max = Math.max(...s.days);
            return (
              <div key={s.id} className="ov-strip-row">
                <div className="ov-strip-label">{s.label}</div>
                <div className="ov-strip" role="img" aria-label={`${s.label}: ${s.days.filter((n) => n === 0).length} of ${s.days.length} days without records`}>
                  {s.days.map((n, i) => (
                    <span key={i} className={`ov-day l${dayLevel(n, max)}`} title={`${dayText(c.day_starts[i] ?? "")}: ${n.toLocaleString()} records`} />
                  ))}
                </div>
                <div className="ov-strip-last small muted">last <Time value={s.last} /></div>
              </div>
            );
          })}
          <div className="ov-strip-row ov-axis small muted">
            <div />
            <div className="ov-axis-ends"><span>{dayText(c.day_starts[0] ?? "")}</span><span>{dayText(c.day_starts[c.day_starts.length - 1] ?? "")}</span></div>
            <div />
          </div>
        </div>
      )}
      {c.gaps.length > 0 ? (
        <ul className="ov-gaps small">{c.gaps.map((g) => <li key={g}>{g}</li>)}</ul>
      ) : (
        <p className="small muted">No gaps: every source has records on every day of the window.</p>
      )}
    </>
  );
}

export default function OverviewPage() {
  const ws = useWorkspace();
  const base = `/w/${ws.id}`;
  const [url, setUrl] = useUrlState({ days: "7" }, { days: OVERVIEW_DAYS });
  const q = useQuery({
    queryKey: ["overview", ws.id, url.days],
    queryFn: () => api<Overview>(`/workspaces/${ws.id}/overview`, { query: { days: url.days } }),
  });
  const o = q.data;
  const compromised = o ? (o.assets.by_assessment.confirmed_compromise ?? 0) + (o.assets.by_assessment.suspected_compromise ?? 0) : 0;
  const openFindings = o ? Object.values(o.findings.open_by_severity).reduce((a, b) => a + b, 0) : 0;
  const jobsTotal = o ? Object.values(o.imports.jobs).reduce((a, b) => a + b, 0) : 0;

  return (
    <main className="pad ov">
      <div className="ov-head">
        <div>
          <h1 className="m-0">Overview</h1>
          {o && (
            <p className="small muted m-0">
              {o.days === 1 ? "One UTC day" : `${o.days} UTC days`} from <Time value={o.start} /> to <Time value={o.end} />, ending
              with the newest stored record. Every number is a count of stored rows.
            </p>
          )}
        </div>
        <select aria-label="Window" value={url.days} onChange={(e) => setUrl({ days: e.target.value })}>
          {OVERVIEW_DAYS.map((d) => <option key={d} value={d}>{d === "1" ? "Last day" : `Last ${d} days`}</option>)}
        </select>
      </div>
      {q.error && <p className="error" role="alert">{q.error.message}</p>}
      {!o && !q.error && <p className="muted">Loading…</p>}
      {o && (
        <>
          <div className="ov-tiles">
            <Tile label="Assets" value={o.assets.total.toLocaleString()} href={`${base}/assets`}
              note={`${ofTotal(o.assets.seen_in_window, o.assets.with_address)} with an address seen in connections`} />
            <Tile label="Suspected or confirmed compromise" value={compromised.toLocaleString()} href={`${base}/assets`}
              note={`of ${o.assets.total.toLocaleString()} assets, by analyst assessment`} />
            <Tile label="New communicating pairs" href={`${base}/traffic`}
              value={o.communications.new_pairs === null ? "n/a" : o.communications.new_pairs.toLocaleString()}
              note={o.communications.new_pairs === null
                ? "no records before the window to compare with"
                : `of ${o.communications.pairs.toLocaleString()} address pairs in the window, not seen before it`} />
            <Tile label="Open findings" value={openFindings.toLocaleString()} href={`${base}/findings`}
              note={`of ${o.findings.total.toLocaleString()} findings (not disproven); ${o.findings.in_review} in review`} />
            <Tile label="Detection matches" value={o.detections.matches.toLocaleString()} href={`${base}/detections`}
              note={`in the window, after ${o.detections.suppressed.toLocaleString()} suppressed`} />
            <Tile label="Observations to review" value={o.imports.pending_observations.toLocaleString()} href={`${base}/review`}
              note="host observations waiting for an analyst, all time" />
          </div>

          <div className="ov-grid">
            <Section title="Compromise assessment" denominator={`All ${o.assets.total.toLocaleString()} assets in the workspace. Set by analysts, not inferred.`}>
              <Breakdown rows={ranked(o.assets.by_assessment, ASSESSMENT_ORDER)} total={o.assets.total}
                tone={(k) => (k === "confirmed_compromise" ? "danger" : k === "suspected_compromise" ? "warn" : "")} />
              {o.assets.unseen_examples.length > 0 && (
                <p className="small muted">
                  With an address but no connection in the window:{" "}
                  {o.assets.unseen_examples.map((a, i) => (
                    <span key={a.id}>{i > 0 && ", "}<Link href={`${base}?sel=${encodeURIComponent(`asset:${a.id}`)}`}>{a.name}</Link></span>
                  ))}
                  {o.assets.with_address - o.assets.seen_in_window > o.assets.unseen_examples.length && " and more"}.
                </p>
              )}
            </Section>

            <Section title="Findings" denominator={`All ${o.findings.total.toLocaleString()} findings, by verification. Open means not disproven.`}>
              <Breakdown rows={ranked(o.findings.by_verification, VERIFICATION_ORDER)} total={o.findings.total} />
              <h3 className="ov-h3">Open, by severity</h3>
              <Breakdown rows={ranked(o.findings.open_by_severity, SEVERITY_ORDER)} total={openFindings}
                tone={(k) => (k === "critical" ? "danger" : k === "high" ? "warn" : "")} />
              <h3 className="ov-h3">Hypotheses</h3>
              <Breakdown rows={ranked(o.findings.hypotheses)} total={Object.values(o.findings.hypotheses).reduce((a, b) => a + b, 0)} />
            </Section>

            <Section title="Detections" denominator={`${o.detections.matches.toLocaleString()} matches from built-in rules in the window. Leads, not verdicts.`}>
              <Breakdown rows={o.detections.by_rule.map((r) => [r.title, r.count])} total={o.detections.matches} />
              <p className="small muted">{o.communications.records.toLocaleString()} connection records over {o.communications.pairs.toLocaleString()} address pairs in the window.</p>
            </Section>

            <Section title="Imports" denominator={`Evidence and import jobs created in the window.`}>
              <p className="small m-0">{o.imports.evidence_uploaded.toLocaleString()} evidence files stored, {jobsTotal.toLocaleString()} import jobs.</p>
              <Breakdown rows={ranked(o.imports.jobs)} total={jobsTotal} tone={(k) => (k === "failed" ? "danger" : "")} />
              {o.imports.recent_failures.length > 0 && (
                <>
                  <h3 className="ov-h3">Recent failures (any time)</h3>
                  <ul className="list small">
                    {o.imports.recent_failures.map((f) => (
                      <li key={`${f.evidence_id}-${f.at}`} style={{ alignItems: "flex-start", flexDirection: "column" }}>
                        <Link href={`${base}/evidence`}>{f.filename}</Link>
                        <span className="muted">{f.error || "no message"}</span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </Section>
          </div>

          <Section title="Collection" denominator="Which record types arrived on which days, and where there are gaps.">
            <Collection o={o} />
            {o.collection.live_sources.length > 0 && (
              <>
                <h3 className="ov-h3">Live sources</h3>
                <ul className="list small">
                  {o.collection.live_sources.map((s) => (
                    <li key={s.id}>
                      <Link className="grow" href={`${base}/sources`}>{s.name}</Link>
                      <span className="muted">{s.kind}</span>
                      <span className="muted">{s.revoked ? "revoked" : s.last_seen_at ? <>last batch <Time value={s.last_seen_at} /></> : "never sent"}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Section>
        </>
      )}
    </main>
  );
}
