"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  api,
  CONN_STATE,
  formatBytes,
  type Baseline,
  type Conversation,
  type LivePair,
  type LiveTraffic,
} from "@/lib/api";
import { ago, arrived, bars } from "@/lib/live";
import { Time } from "@/components/Time";

const WINDOWS: [number, string][] = [
  [5, "5 minutes"],
  [15, "15 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  [1440, "24 hours"],
];
const REFRESH_MS = 5000;
/** A source that has sent nothing for this long is shown as quiet. */
const QUIET_MS = 5 * 60 * 1000;

function Spark({ activity, slice }: { activity: number[]; slice: number }) {
  const h = bars(activity);
  const total = activity.reduce((a, b) => a + b, 0);
  return (
    <span
      className="spark"
      role="img"
      aria-label={`${total} connections over the window, in ${activity.length} slices of ${Math.round(slice)} seconds`}
      title={`Each bar is ${Math.round(slice)} seconds`}
    >
      {h.map((v, i) => (
        <span key={i} className={v === 0 ? "zero" : ""} style={{ height: `${Math.round(v * 18)}px` }} />
      ))}
    </span>
  );
}

function End({ ip, name, id, workspaceId }: { ip: string; name: string; id: string | null; workspaceId: string }) {
  return (
    <span className="stack" style={{ gap: 0 }}>
      <span className="mono">{ip}</span>
      {id && (
        <Link className="small" href={`/w/${workspaceId}/assets?asset=${id}`}>
          {name}
        </Link>
      )}
    </span>
  );
}

function bytes(n: number | null): string {
  return n === null ? "" : formatBytes(n);
}

/** The newest connections between devices, refreshed every few seconds while it is open. */
export function LiveTrafficView({
  base,
  workspaceId,
  evidenceId,
  ingestSourceId,
  host,
  selected,
  onOpen,
}: {
  base: string;
  workspaceId: string;
  evidenceId: string;
  ingestSourceId: string;
  host: string;
  selected: string | null;
  onOpen: (id: string) => void;
}) {
  const [minutes, setMinutes] = useState(15);
  const [baselineId, setBaselineId] = useState<string | null>(null);
  const [pair, setPair] = useState<LivePair | null>(null);
  const [paused, setPaused] = useState(false);
  const seen = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());

  const baselines = useQuery({
    queryKey: ["baselines", workspaceId],
    queryFn: () => api<Baseline[]>(`${base}/baselines`),
    select: (items) => items.filter((b) => b.status === "ready"),
  });
  // Compare with the newest ready baseline that follows new data, until the analyst picks.
  const chosen =
    baselineId ?? baselines.data?.find((b) => b.follows_new_data)?.id ?? "";

  const scope = { evidence_id: evidenceId, ingest_source_id: ingestSourceId };
  const live = useQuery({
    queryKey: ["traffic-live", workspaceId, evidenceId, ingestSourceId, host, minutes, chosen, pair?.orig_h, pair?.resp_h],
    queryFn: () =>
      api<LiveTraffic>(`${base}/traffic/live`, {
        query: {
          ...scope,
          minutes,
          baseline_id: chosen,
          host: pair ? pair.orig_h : host,
          peer: pair ? pair.resp_h : "",
          limit: 200,
        },
      }),
    refetchInterval: paused ? false : REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  // Mark connections that arrived since the previous refresh. A new scope starts unmarked.
  const scopeKey = [evidenceId, ingestSourceId, host, minutes, pair?.orig_h, pair?.resp_h].join("|");
  const lastScope = useRef(scopeKey);
  const rows = live.data?.connections;
  useEffect(() => {
    if (!rows) return;
    if (lastScope.current !== scopeKey) {
      lastScope.current = scopeKey;
      seen.current = null;
    }
    setFresh(arrived(seen.current, rows));
    seen.current = new Set(rows.map((c) => c.id));
  }, [rows, scopeKey]);

  const d = live.data;
  const quiet = d?.newest_batch ? Date.parse(d.now) - Date.parse(d.newest_batch) > QUIET_MS : true;
  const lastBatch = d?.batches[0];

  return (
    <section className="stack" aria-label="Live traffic" style={{ marginTop: 8 }}>
      <div className="row">
        <label className="field">Window
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {WINDOWS.map(([m, text]) => <option key={m} value={m}>Last {text} recorded</option>)}
          </select>
        </label>
        <label className="field">Compare with baseline
          <select value={chosen} onChange={(e) => setBaselineId(e.target.value)}>
            <option value="">none</option>
            {baselines.data?.map((b) => (
              <option key={b.id} value={b.id}>{b.name}{b.follows_new_data ? " (following)" : ""}</option>
            ))}
          </select>
        </label>
        <button type="button" onClick={() => setPaused(!paused)} aria-pressed={paused}>
          {paused ? "Resume updates" : "Pause updates"}
        </button>
      </div>

      {live.error && <p className="error" role="alert">{live.error.message}</p>}
      {d && (
        <p className="small m-0" aria-live="polite">
          <span className={`live-dot ${quiet ? "stale" : ""}`} aria-hidden="true" />
          {d.newest_record ? (
            <>
              Newest record <Time value={d.newest_record} /> ({ago(d.newest_record, d.now)}).{" "}
              {lastBatch && (
                <>
                  Last batch {ago(lastBatch.finished_at, d.now)}, {lastBatch.records.toLocaleString()} records from{" "}
                  {lastBatch.live_source ? `live source ${lastBatch.live_source}` : lastBatch.folder ? `folder file ${lastBatch.filename}` : lastBatch.filename}.{" "}
                </>
              )}
              {paused ? "Updates paused." : "Updates every 5 seconds."}
            </>
          ) : (
            <>No connection records in scope yet. They appear here as live or folder sources deliver them.</>
          )}
        </p>
      )}
      {d?.newest_record && quiet && (
        <p className="small muted m-0">
          Nothing new has arrived for a while, so this shows the newest {minutes >= 60 ? `${minutes / 60} hour${minutes > 60 ? "s" : ""}` : `${minutes} minutes`} that were recorded, ending{" "}
          <Time value={d.newest_record} />. A quiet period can mean no traffic or no collection.
        </p>
      )}
      {d && d.matched_records > 0 && (
        <p className="small muted m-0">
          {d.matched_records.toLocaleString()} Sysmon records in this window are the same connections as sensor records and are
          counted once, from the sensor.
        </p>
      )}
      {d?.baseline_id && (
        <p className="small muted m-0">
          New or known compares each pair with {d.baseline_name}:{" "}
          {d.baseline_follows
            ? "known means the baseline had seen this source talk to this destination before the window began."
            : "known means the pair was in its training window."}
        </p>
      )}

      {pair ? (
        <div className="row">
          <h2 className="m-0 grow">
            Between <span className="mono">{pair.orig_h}</span> and <span className="mono">{pair.resp_h}</span>
          </h2>
          <button type="button" onClick={() => setPair(null)}>All pairs</button>
        </div>
      ) : (
        <h2 className="m-0">
          Device pairs{" "}
          {d && <span className="small muted">({d.pairs.length.toLocaleString()}{d.pairs_total > d.pairs.length ? ` of ${d.pairs_total.toLocaleString()}` : ""}, most recently active first)</span>}
        </h2>
      )}
      {!pair && (
        <table className="data">
          <thead>
            <tr>
              <th>From</th><th>To</th><th>Services</th><th>Connections</th><th>Answered</th><th>Bytes</th>
              <th>Activity</th><th>Last seen</th>{d?.baseline_id && <th>Baseline</th>}
            </tr>
          </thead>
          <tbody>
            {d?.pairs.length === 0 && <tr><td colSpan={9} className="muted">No connections in this window.</td></tr>}
            {d?.pairs.map((p) => (
              <tr key={`${p.orig_h}>${p.resp_h}`}>
                <td><End ip={p.orig_h} name={p.orig_asset_name} id={p.orig_asset_id} workspaceId={workspaceId} /></td>
                <td><End ip={p.resp_h} name={p.resp_asset_name} id={p.resp_asset_id} workspaceId={workspaceId} /></td>
                <td className="mono small">{p.services.join(", ")}</td>
                <td>
                  <button className="link" type="button" onClick={() => setPair(p)} title="Show each connection">
                    {p.connections.toLocaleString()}
                  </button>
                </td>
                <td>{p.answered.toLocaleString()}</td>
                <td>{formatBytes(p.bytes)}</td>
                <td><Spark activity={p.activity} slice={d.slice_seconds} /></td>
                <td className="small"><Time value={p.last_seen} /></td>
                {d.baseline_id && (
                  <td>{p.known === false ? <span className="badge level-medium">new</span> : <span className="badge">known</span>}</td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3 className="m-0">
        {pair ? "Each connection" : "Newest connections"}{" "}
        {d && <span className="small muted">({d.connections.length.toLocaleString()}{d.connections_total > d.connections.length ? ` newest of ${d.connections_total.toLocaleString()}` : ""})</span>}
      </h3>
      <table className="data">
        <thead>
          <tr><th>Started</th><th>Originator</th><th>Responder</th><th>Service</th><th>State</th><th>Sent</th><th>Returned</th><th>Duration</th></tr>
        </thead>
        <tbody>
          {d?.connections.length === 0 && <tr><td colSpan={8} className="muted">No connections in this window.</td></tr>}
          {d?.connections.map((c: Conversation) => (
            <tr key={c.id} className={[selected === c.id ? "selected" : "", fresh.has(c.id) ? "arrived" : ""].join(" ")}>
              <td className="small">
                <button className="link" type="button" onClick={() => onOpen(c.id)}><Time value={c.ts} /></button>
                {c.record_count > 1 && <span className="badge" title="Aggregated row: number of source records">×{c.record_count.toLocaleString()}</span>}
                {c.matched_conversation_id && <span className="badge" title="Sysmon record of a connection the sensor also recorded">endpoint</span>}
              </td>
              <td className="mono">{c.orig_h}:{c.orig_p}</td>
              <td className="mono">{c.resp_h}:{c.resp_p}/{c.proto}</td>
              <td>{c.service || <span className="muted">unknown</span>}</td>
              <td title={c.conn_state}>{CONN_STATE[c.conn_state] ?? c.conn_state}</td>
              <td>{bytes(c.orig_bytes)}</td>
              <td>{bytes(c.resp_bytes)}</td>
              <td>{c.duration === null ? "" : `${c.duration.toFixed(3)} s`}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {d && d.batches.length > 0 && (
        <details className="small">
          <summary>Recent batches ({d.batches.length})</summary>
          <ul className="plain">
            {d.batches.map((b) => (
              <li key={b.job_id}>
                <Time value={b.finished_at} />: {b.records.toLocaleString()} records,{" "}
                {b.live_source ? `live source ${b.live_source}` : b.folder ? "folder source" : "upload"}{" "}
                <span className="mono muted">{b.filename}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
