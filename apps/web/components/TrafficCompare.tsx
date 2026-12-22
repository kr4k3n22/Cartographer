"use client";

import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import {
  api,
  FORMAT_LABEL,
  formatBytes,
  type PairChange,
  type TrafficComparison,
  type WindowSummary,
} from "@/lib/api";
import { useTime } from "@/lib/timezone";
import { Time } from "@/components/Time";

function hours(w: WindowSummary): number {
  return (new Date(w.end).getTime() - new Date(w.start).getTime()) / 3_600_000;
}

function Window({ label, w }: { label: string; w: WindowSummary }) {
  return (
    <section className="card stack small">
      <strong>
        Window {label}: <Time value={w.start} /> to <Time value={w.end} /> ({hours(w).toFixed(hours(w) < 10 ? 1 : 0)} h)
      </strong>
      <span>
        {w.records.toLocaleString()} records, {w.pairs.toLocaleString()} pairs, {formatBytes(w.bytes)}
      </span>
      {w.sources.length === 0 ? (
        <span className="muted">No source covers this window.</span>
      ) : (
        <ul className="plain">
          {w.sources.map((s) => (
            <li key={s.evidence_id ?? s.ingest_source_id ?? s.filename}>
              {s.filename} <span className="muted">({FORMAT_LABEL[s.format]}, {s.records.toLocaleString()} records,{s.ingest_source_id ? ` ${s.batches.toLocaleString()} batches,` : ""} <Time value={s.first_seen} /> to <Time value={s.last_seen} />)</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Pairs({ title, note, list, show }: {
  title: string;
  note: string;
  list: { total: number; items: PairChange[] };
  show: "a" | "b" | "both";
}) {
  return (
    <section style={{ marginTop: 12 }}>
      <h3>{title} <span className="muted small">({list.total.toLocaleString()}{list.total > list.items.length ? `, first ${list.items.length} shown` : ""})</span></h3>
      <p className="small muted">{note}</p>
      <table className="data">
        <thead>
          <tr>
            <th>From</th><th>To</th><th>Port</th><th>Service</th>
            {show !== "b" && <><th>Records in A</th><th>Bytes in A</th></>}
            {show !== "a" && <><th>Records in B</th><th>Bytes in B</th></>}
            <th>Seen</th>
          </tr>
        </thead>
        <tbody>
          {list.items.length === 0 && <tr><td colSpan={9} className="muted">No pairs fall in this group.</td></tr>}
          {list.items.map((p) => (
            <tr key={`${p.orig_h}>${p.resp_h}:${p.resp_p}/${p.proto}`}>
              <td className="mono">{p.orig_h}</td>
              <td className="mono">{p.resp_h}</td>
              <td className="mono">{p.resp_p}/{p.proto}</td>
              <td>{p.service || <span className="muted">unknown</span>}</td>
              {show !== "b" && <><td>{p.a_records.toLocaleString()}</td><td>{formatBytes(p.a_bytes)}</td></>}
              {show !== "a" && <><td>{p.b_records.toLocaleString()}</td><td>{formatBytes(p.b_bytes)}</td></>}
              <td className="small"><Time value={(show === "a" ? p.a_first : p.b_first) ?? p.a_first} /> to <Time value={(show === "a" ? p.a_last : p.b_last) ?? p.a_last} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

export function TrafficCompare({ base, evidenceId, ingestSourceId, host, includeDerived }: {
  base: string;
  evidenceId: string;
  ingestSourceId: string;
  host: string;
  includeDerived: boolean;
}) {
  const t = useTime();
  const [form, setForm] = useState({ a_start: "", a_end: "", b_start: "", b_end: "" });
  const [query, setQuery] = useState<Record<string, string> | null>(null);
  const result = useQuery({
    queryKey: ["traffic-compare", base, query, evidenceId, ingestSourceId, host, includeDerived],
    queryFn: () =>
      api<TrafficComparison>(`${base}/traffic/compare`, {
        query: {
          ...query,
          evidence_id: evidenceId,
          ingest_source_id: ingestSourceId,
          host,
          include_derived: includeDerived ? "true" : "",
        },
      }),
    enabled: query !== null,
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    setQuery(Object.fromEntries(Object.entries(form).map(([k, v]) => [k, t.toUtc(v)])));
  }
  const field = (key: keyof typeof form, text: string) => (
    <label className="field">{text}
      <input type="datetime-local" required value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />
    </label>
  );
  const c = result.data;
  const unequal = c && Math.abs(hours(c.a) - hours(c.b)) > 0.01;

  return (
    <div style={{ marginTop: 8 }}>
      <form className="row" onSubmit={submit} aria-label="Compare time windows">
        {field("a_start", `Window A from (${t.short})`)}
        {field("a_end", `Window A to (${t.short})`)}
        {field("b_start", `Window B from (${t.short})`)}
        {field("b_end", `Window B to (${t.short})`)}
        <button className="primary">Compare</button>
      </form>
      <p className="small muted">
        Pairs are originator, responder, protocol and responder port. A record counts in a window when its time range
        overlaps it, so an aggregated export row can count in both. A pair missing from one window was not recorded by
        the sources covering it; that does not show the communication stopped or had not started. Check which sources
        cover each window before drawing conclusions.
      </p>
      {result.error && <p className="error" role="alert">{result.error.message}</p>}
      {c && (
        <>
          <div className="cards">
            <Window label="A" w={c.a} />
            <Window label="B" w={c.b} />
          </div>
          {unequal && <p className="small">The windows have different lengths, so raw counts are not directly comparable.</p>}
          {c.truncated && <p className="error small">More than 200,000 pairs in a window; the comparison used the first 200,000.</p>}
          <Pairs title="New in B" note="Recorded in window B and not in window A." list={c.new_in_b} show="b" />
          <Pairs title="Not seen in B" note="Recorded in window A and not in window B." list={c.not_seen_in_b} show="a" />
          <Pairs
            title="Changed"
            note="Recorded in both, with records or bytes at least doubled or halved (differences under 5 records and 64 KiB ignored)."
            list={c.changed}
            show="both"
          />
          <p className="small muted">{c.unchanged.toLocaleString()} pairs recorded in both windows without a change of that size.</p>
        </>
      )}
    </div>
  );
}
