"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent, type ReactNode } from "react";
import {
  api,
  byTactic,
  COVERAGE_STATE,
  formatBytes,
  gapText,
  label,
  whoText,
  type AdminActivity,
  type Coverage,
  type EdgeExposure,
  type HuntCounts,
  type HuntWho,
  type HuntWindow,
  HUNT_VIEW,
  type Hunt,
  type HuntDetail,
  type HuntView,
  type Page,
  type RareAndSlow,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

type Tab = "admin" | "edge" | "rare" | "coverage";
const TABS: [Tab, string][] = [
  ["admin", "Admin protocols"],
  ["edge", "Edge exposure"],
  ["rare", "Rare and periodic"],
  ["coverage", "ATT&CK coverage"],
];
type Range = { start?: string; end?: string };


function Who({ w }: { w: HuntWho }) {
  return (
    <span className="mono" title={w.asset_type ? label(w.asset_type) : "No asset has this address"}>
      {whoText(w)}
    </span>
  );
}

/** Links to the sessions behind a row, in the evidence they came from. */
function Records({ counts, host }: { counts: HuntCounts; host: string }) {
  const ws = useWorkspace();
  return (
    <span className="row small" style={{ gap: 6 }}>
      {counts.evidence_ids.map((id, i) => (
        <Link key={id} href={`/w/${ws.id}/traffic?${new URLSearchParams({ evidence: id, view: "sessions", host })}`}>
          records{counts.evidence_ids.length > 1 ? ` ${i + 1}` : ""}
        </Link>
      ))}
    </span>
  );
}

function Seen({ c }: { c: HuntCounts }) {
  return (
    <span className="small">
      <Time value={c.first_seen} />
      {c.last_seen && c.last_seen !== c.first_seen ? <><br />to <Time value={c.last_seen} /></> : null}
    </span>
  );
}

function WindowNote({ w, children }: { w: HuntWindow; children?: ReactNode }) {
  return (
    <p className="muted small">
      <Time value={w.start} /> to <Time value={w.end} />, {w.records.toLocaleString()} connection records read.
      {w.truncated && <strong className="warn"> Only the first 200,000 records were read; narrow the window.</strong>}{" "}
      {children}
    </p>
  );
}

function useHunt<T>(view: Tab, range: Range) {
  const ws = useWorkspace();
  const query: Record<string, string> = {};
  if (range.start) query.start = range.start;
  if (range.end) query.end = range.end;
  return useQuery({
    queryKey: ["hunting", ws.id, view, range.start ?? "", range.end ?? ""],
    queryFn: () => api<T>(`/workspaces/${ws.id}/hunting/${view}`, { query }),
  });
}

function Admin({ range }: { range: Range }) {
  const q = useHunt<AdminActivity>("admin", range);
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data) return <p className="muted">Loading…</p>;
  const d = q.data;
  return (
    <section aria-label="Admin protocol activity">
      <WindowNote w={d}>
        Pairs are marked new when they did not occur from <Time value={d.earlier_start} /> to <Time value={d.start} />
        {d.earlier_records === 0 ? ", which holds no admin protocol records, so nothing is marked new" : ""}.
      </WindowNote>
      {d.fan_out.length > 0 && (
        <div className="card" style={{ marginBottom: 12 }}>
          <h3 style={{ marginTop: 0 }}>Sources that reached {d.fan_out_at} or more hosts</h3>
          <ul className="plain stack" style={{ gap: 4 }}>
            {d.fan_out.map((f) => (
              <li key={f.source.address}><Who w={f.source} /> reached {f.targets} hosts over admin protocols</li>
            ))}
          </ul>
        </div>
      )}
      {d.pairs.length === 0 ? (
        <p className="muted">No answered RDP, SSH, SMB, WinRM, RPC, VNC or Telnet connections in this window.</p>
      ) : (
        <table className="data">
          <thead>
            <tr><th>Source</th><th>Target</th><th>Protocol</th><th>Connections</th><th>Seen</th><th></th><th>Records</th></tr>
          </thead>
          <tbody>
            {d.pairs.map((p) => (
              <tr key={`${p.source.address}|${p.target.address}|${p.port}`}>
                <td>
                  <Who w={p.source} />
                  {p.source_external && <> <span className="badge level-high">outside address</span></>}
                </td>
                <td><Who w={p.target} /></td>
                <td>{p.protocol} <span className="muted small">{p.port}/tcp, {p.technique}</span></td>
                <td>{p.count.toLocaleString()}</td>
                <td><Seen c={p} /></td>
                <td>{p.new && <span className="badge level-medium" title="Not seen in the earlier window">new pair</span>}</td>
                <td><Records counts={p} host={p.source.address} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d.total > d.pairs.length && <p className="muted small">Showing {d.pairs.length} of {d.total} pairs.</p>}
    </section>
  );
}

function Edge({ range }: { range: Range }) {
  const ws = useWorkspace();
  const q = useHunt<EdgeExposure>("edge", range);
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data) return <p className="muted">Loading…</p>;
  const d = q.data;
  return (
    <section aria-label="Edge exposure">
      <WindowNote w={d}>
        Outside means outside private, shared and link-local address space.
      </WindowNote>
      <h2>Hosts that answered outside addresses</h2>
      {d.exposed.length === 0 ? (
        <p className="muted">No internal host answered a connection from outside in this window.</p>
      ) : (
        <table className="data">
          <thead><tr><th>Host</th><th>Port</th><th>Outside sources</th><th>Connections</th><th>Seen</th><th>Records</th></tr></thead>
          <tbody>
            {d.exposed.map((e) => (
              <tr key={`${e.host.address}|${e.port}`}>
                <td><Who w={e.host} />{e.edge_device && <> <span className="badge">edge device</span></>}</td>
                <td>{e.port}</td>
                <td>{e.external_sources.toLocaleString()}</td>
                <td>{e.count.toLocaleString()}</td>
                <td><Seen c={e} /></td>
                <td><Records counts={e} host={e.host.address} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>Edge devices</h2>
      {d.edge_devices === 0 ? (
        <p className="muted">
          No asset is recorded as a router, firewall, VPN concentrator, load balancer, proxy or security appliance.
          Set the type on the <Link href={`/w/${ws.id}/assets`}>Assets</Link> page to see what those devices do.
        </p>
      ) : (
        <>
          <p className="muted small">
            {d.edge_devices} asset{d.edge_devices === 1 ? " is" : "s are"} recorded as edge-type devices. These devices
            seldom start connections of their own, and their management interfaces are a common target.
          </p>
          <h3>Connections edge devices started to outside addresses</h3>
          {d.edge_outbound.length === 0 ? <p className="muted">None in this window.</p> : (
            <table className="data">
              <thead><tr><th>Device</th><th>Destination</th><th>Port</th><th>Connections</th><th>Seen</th><th>Records</th></tr></thead>
              <tbody>
                {d.edge_outbound.map((o) => (
                  <tr key={`${o.device.address}|${o.destination}|${o.port}`}>
                    <td><Who w={o.device} /></td><td className="mono">{o.destination}</td><td>{o.port}</td>
                    <td>{o.count.toLocaleString()}</td><td><Seen c={o} /></td>
                    <td><Records counts={o} host={o.device.address} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <h3>Internal hosts that reached edge device management ports</h3>
          {d.edge_management.length === 0 ? <p className="muted">None in this window.</p> : (
            <table className="data">
              <thead><tr><th>Source</th><th>Device</th><th>Port</th><th>Connections</th><th>Seen</th><th>Records</th></tr></thead>
              <tbody>
                {d.edge_management.map((m) => (
                  <tr key={`${m.source.address}|${m.device.address}|${m.port}`}>
                    <td><Who w={m.source} /></td><td><Who w={m.device} /></td><td>{m.port}</td>
                    <td>{m.count.toLocaleString()}</td><td><Seen c={m} /></td>
                    <td><Records counts={m} host={m.source.address} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}

function Rare({ range }: { range: Range }) {
  const q = useHunt<RareAndSlow>("rare", range);
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data) return <p className="muted">Loading…</p>;
  const d = q.data;
  return (
    <section aria-label="Rare and periodic connections">
      <WindowNote w={d}>{d.external_destinations.toLocaleString()} outside destinations in the window.</WindowNote>
      <h2>Connections on a steady clock</h2>
      <p className="muted small">
        One internal host to one outside address and port, at least {d.min_connections} times over at least{" "}
        {d.min_span_hours} hours, with gaps that vary by no more than {Math.round(d.max_gap_cv * 100)}% of their
        average. Regularity is 1 minus that variation. Update checks, monitoring and time sync look like this too.
      </p>
      {d.periodic.length === 0 ? <p className="muted">None in this window.</p> : (
        <table className="data">
          <thead>
            <tr><th>Source</th><th>Destination</th><th>Every</th><th>Regularity</th><th>Connections</th><th>Bytes each</th><th>Hosts using it</th><th>Seen</th><th>Records</th></tr>
          </thead>
          <tbody>
            {d.periodic.map((p) => (
              <tr key={`${p.source.address}|${p.destination}|${p.port}`}>
                <td><Who w={p.source} /></td>
                <td className="mono">{p.destination}:{p.port}</td>
                <td>{gapText(p.median_gap_seconds)}</td>
                <td title="Heuristic from the spread of the gaps, not a probability">{p.regularity.toFixed(2)}</td>
                <td>{p.count.toLocaleString()}</td>
                <td>{formatBytes(p.bytes_per_connection)}</td>
                <td>{p.destination_sources}</td>
                <td><Seen c={p} /></td>
                <td><Records counts={p} host={p.source.address} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>Outside destinations only one host contacted</h2>
      {d.rare.length === 0 ? <p className="muted">None in this window.</p> : (
        <table className="data">
          <thead><tr><th>Destination</th><th>Ports</th><th>Contacted by</th><th>Connections</th><th>Bytes</th><th>Seen</th><th>Records</th></tr></thead>
          <tbody>
            {d.rare.map((r) => (
              <tr key={r.destination}>
                <td className="mono">{r.destination}</td>
                <td>{r.ports.join(", ")}</td>
                <td>{r.sources.map((s) => <Who key={s.address} w={s} />)}</td>
                <td>{r.count.toLocaleString()}</td>
                <td>{formatBytes(r.bytes)}</td>
                <td><Seen c={r} /></td>
                <td><Records counts={r} host={r.sources[0]?.address ?? r.destination} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d.rare_total > d.rare.length && <p className="muted small">Showing {d.rare.length} of {d.rare_total}, fewest connections first.</p>}
    </section>
  );
}

function CoverageView({ range }: { range: Range }) {
  const ws = useWorkspace();
  const q = useHunt<Coverage>("coverage", range);
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data) return <p className="muted">Loading…</p>;
  const d = q.data;
  return (
    <section aria-label="ATT&CK coverage">
      <p className="muted small">
        Techniques the <Link href={`/w/${ws.id}/detections`}>detection rules</Link> and these hunting views look for,
        whether this workspace holds the records they read, and rule matches from <Time value={d.start} /> to <Time value={d.end} />.
        {" "}{d.attribution}
      </p>
      <p className="small">
        <Link href={`/w/${ws.id}/attack`}>Open the ATT&amp;CK matrix</Link> for the same coverage laid out by tactic, with
        findings, hunts and path hops, and a Navigator export.
      </p>
      {byTactic(d.techniques).map(([tactic, rows]) => (
        <div key={tactic}>
          <h2>{tactic}</h2>
          <table className="data">
            <thead><tr><th style={{ width: "28%" }}>Technique</th><th>Rules</th><th>Hunting views</th><th style={{ width: "20%" }}>State</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.technique}>
                  <td><span className="mono">{r.technique}</span> {r.name}</td>
                  <td>
                    {r.rules.length === 0 ? <span className="muted">none</span> : (
                      <ul className="plain">
                        {r.rules.map((x) => (
                          <li key={x.id} className={x.data_present ? "" : "muted"}>
                            {x.title}
                            {x.hits > 0 && <> <span className="badge level-medium">{x.hits} match{x.hits === 1 ? "" : "es"}</span></>}
                            {!x.data_present && " (no data)"}
                          </li>
                        ))}
                      </ul>
                    )}
                  </td>
                  <td>
                    {r.views.length === 0 ? <span className="muted">none</span> : r.views.map((v) => v.title).join(", ")}
                  </td>
                  <td className={r.state === "no_data" ? "warn" : r.state === "rule_with_data" ? "ok" : ""}>
                    {COVERAGE_STATE[r.state]}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </section>
  );
}

/** Saves the view as it stands for this window into an open hunt. The server recomputes the
 *  rows from stored records; nothing shown here is sent as data. */
function SaveToHunt({ tab, range }: { tab: Tab; range: Range }) {
  const ws = useWorkspace();
  const views: HuntView[] = tab === "rare" ? ["periodic", "rare"] : [tab];
  const [view, setView] = useState<HuntView>(views[0] ?? "admin");
  const [hunt, setHunt] = useState("");
  const [comment, setComment] = useState("");
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const hunts = useQuery({
    queryKey: ["hunts", ws.id, "open"],
    queryFn: () => api<Page<Hunt>>(`/workspaces/${ws.id}/hunts`, { query: { status: "open", limit: 200 } }),
    enabled: ws.role !== "reviewer",
  });
  const save = useMutation({
    mutationFn: (huntId: string) =>
      api<HuntDetail>(`/workspaces/${ws.id}/hunts/${huntId}/entries`, {
        method: "POST",
        body: { kind: "view", view: views.includes(view) ? view : views[0], body: comment, ...range },
      }),
    onSuccess: (d) => { setComment(""); setStatus({ ok: true, text: `Saved to "${d.hunt.title}".` }); },
    onError: (e) => setStatus({ ok: false, text: e.message }),
  });
  if (ws.role === "reviewer" || !hunts.data) return null;
  if (hunts.data.items.length === 0) {
    return (
      <p className="muted small">
        To keep what a view shows, <Link href={`/w/${ws.id}/hunts`}>start a hunt</Link> and save views to it.
      </p>
    );
  }
  const chosen = hunts.data.items.some((h) => h.id === hunt) ? hunt : (hunts.data.items[0]?.id ?? "");
  return (
    <form className="row card" style={{ padding: "8px 12px", marginBottom: 12 }} aria-label="Save to hunt"
      onSubmit={(e) => { e.preventDefault(); setStatus(null); save.mutate(chosen); }}>
      <strong className="small">Save to hunt</strong>
      {views.length > 1 && (
        <select value={views.includes(view) ? view : views[0]} onChange={(e) => setView(e.target.value as HuntView)} aria-label="Which part">
          {views.map((v) => <option key={v} value={v}>{HUNT_VIEW[v]}</option>)}
        </select>
      )}
      <select value={chosen} onChange={(e) => setHunt(e.target.value)} aria-label="Hunt">
        {hunts.data.items.map((h) => <option key={h.id} value={h.id}>{h.title}</option>)}
      </select>
      <input className="grow" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={20000}
        placeholder="Comment (optional)" aria-label="Comment" />
      <button className="primary" disabled={save.isPending}>Save view</button>
      {status && <span className={status.ok ? "ok small" : "error small"} role="status">{status.text}</span>}
    </form>
  );
}

export default function HuntingPage() {
  const t = useTime();
  const [tab, setTab] = useState<Tab>("admin");
  const [range, setRange] = useState<Range>({});
  const [error, setError] = useState("");

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const start = String(f.get("start") ?? "");
    const end = String(f.get("end") ?? "");
    if (!start || !end) {
      setError("Give both a start and an end, or use the latest week.");
      return;
    }
    setError("");
    setRange({ start: t.toUtc(start), end: t.toUtc(end) });
  }

  return (
    <main className="pad">
      <h1>Hunting</h1>
      <p className="muted" style={{ maxWidth: 900 }}>
        Views over stored connection records for behaviour no single record shows. Each row is a lead with record
        counts and links to the evidence. None of them says that something malicious happened.
      </p>
      <form className="row" onSubmit={apply} style={{ alignItems: "flex-end", marginBottom: 12 }}>
        <label className="field">From ({t.short})<input type="datetime-local" name="start" /></label>
        <label className="field">to ({t.short})<input type="datetime-local" name="end" /></label>
        <button className="primary">Use this window</button>
        <button type="button" onClick={() => { setRange({}); setError(""); }} disabled={!range.start}>
          Latest week
        </button>
        {error && <span className="error" role="alert">{error}</span>}
      </form>
      <nav className="tabs" aria-label="Hunting views" style={{ marginBottom: 12 }}>
        {TABS.map(([t, text]) => (
          <button key={t} type="button" className={tab === t ? "active" : ""} aria-pressed={tab === t} onClick={() => setTab(t)}>
            {text}
          </button>
        ))}
      </nav>
      <SaveToHunt key={tab} tab={tab} range={range} />
      {tab === "admin" && <Admin range={range} />}
      {tab === "edge" && <Edge range={range} />}
      {tab === "rare" && <Rare range={range} />}
      {tab === "coverage" && <CoverageView range={range} />}
    </main>
  );
}
