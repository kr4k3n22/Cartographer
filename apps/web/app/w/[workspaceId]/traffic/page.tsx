"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState, type FormEvent } from "react";
import { TrafficCompare } from "@/components/TrafficCompare";
import { TrafficGraph } from "@/components/TrafficGraph";
import { LiveTrafficView } from "@/components/LiveTraffic";
import {
  api,
  baseName,
  CONN_STATE,
  ENDPOINT_KIND_LABEL,
  endpointSummary,
  FORMAT_LABEL,
  formatBytes,
  TRAFFIC_FORMATS,
  type Communication,
  type Conversation,
  type ConversationDetail,
  type EndpointEvent,
  type EndpointKind,
  type Evidence,
  type IngestSource,
  type Page,
  type ProtocolEvent,
  type TrafficHost,
  type TrafficSummary,
} from "@/lib/api";
import { ProcessChain } from "@/components/ProcessChain";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

type View = "live" | "hosts" | "communications" | "sessions" | "events" | "endpoint" | "graph" | "compare";
const VIEWS: [View, string][] = [
  ["live", "Live"],
  ["hosts", "Hosts"],
  ["communications", "Communications"],
  ["sessions", "Sessions"],
  ["events", "Protocol events"],
  ["endpoint", "Endpoint events"],
  ["graph", "Graph"],
  ["compare", "Compare windows"],
];
const PAGE = 100;
const EVENT_PROTOCOLS = ["dns", "http", "tls", "dhcp", "smb", "kerberos", "dce_rpc", "rdp", "ssh"];
/** Select values for live sources carry this prefix so they cannot be mistaken for evidence ids. */
const LIVE = "live:";

function EndpointDetail({ base, e, onProcess }: { base: string; e: EndpointEvent; onProcess: (guid: string) => void }) {
  const [chain, setChain] = useState(false);
  const extra = Object.entries(e.extra).filter(([, v]) => v !== "" && v !== null && v !== undefined);
  return (
    <section className="card stack small" aria-label="Endpoint event detail" style={{ marginTop: 8 }}>
      <dl className="facts">
        <dt>Event</dt><dd>Sysmon event {e.event_id}, {ENDPOINT_KIND_LABEL[e.kind]}, logged by {e.computer || "an unnamed host"}</dd>
        {e.image && (<><dt>Process</dt><dd className="mono">{e.image}</dd></>)}
        {e.command_line && (<><dt>Command line</dt><dd><code style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{e.command_line}</code></dd></>)}
        {e.parent_image && (<><dt>Parent</dt><dd className="mono">{e.parent_image}</dd></>)}
        {e.parent_command_line && (<><dt>Parent command line</dt><dd><code style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{e.parent_command_line}</code></dd></>)}
        {e.user_name && (<><dt>User</dt><dd>{e.user_name}</dd></>)}
        {e.target && (<><dt>Target</dt><dd className="mono" style={{ wordBreak: "break-all" }}>{e.target}</dd></>)}
        {e.granted_access && (<><dt>Granted access</dt><dd className="mono">{e.granted_access}</dd></>)}
        {e.hashes && (<><dt>Hashes</dt><dd className="mono" style={{ wordBreak: "break-all" }}>{e.hashes}</dd></>)}
        {extra.map(([k, v]) => (
          <span key={k} style={{ display: "contents" }}>
            <dt>{k.replace(/_/g, " ")}</dt>
            <dd className="mono" style={{ wordBreak: "break-all" }}>{Array.isArray(v) ? v.map(String).join(", ") : String(v)}</dd>
          </span>
        ))}
      </dl>
      <div className="row">
        {e.process_guid && <button type="button" onClick={() => onProcess(e.process_guid)}>Everything this process did</button>}
        {e.parent_process_guid && <button type="button" onClick={() => onProcess(e.parent_process_guid)}>Everything its parent did</button>}
        {e.process_guid && (
          <button type="button" onClick={() => setChain(!chain)}>{chain ? "Hide process chain" : "Show process chain"}</button>
        )}
      </div>
      {chain && <ProcessChain base={base} guid={e.process_guid} onClose={() => setChain(false)} />}
      <p className="muted">
        Shown as the host logged it. Command lines and paths are text from the evidence and are never run.
      </p>
    </section>
  );
}


function bytes(n: number | null): string {
  return n === null ? "unknown" : formatBytes(n);
}

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => setDone(true));
      }}
    >
      {done ? "Copied" : "Copy"}
    </button>
  );
}

function SessionDetail({ base, id, onClose, onOpen }: { base: string; id: string; onClose: () => void; onOpen: (id: string) => void }) {
  const detail = useQuery({
    queryKey: ["conversation", id],
    queryFn: () => api<ConversationDetail>(`${base}/traffic/conversations/${id}`),
  });
  if (detail.error) return <p className="error">{detail.error.message}</p>;
  if (!detail.data) return <p className="muted">Loading session…</p>;
  const { conversation: c, events, packets, endpoints } = detail.data;
  const isEndpointRecord = c.matched_conversation_id !== null;
  return (
    <section className="card stack" aria-label="Session detail" style={{ marginTop: 12 }}>
      <div className="row">
        <h2 style={{ margin: 0 }}>
          {c.orig_h}:{c.orig_p} → {c.resp_h}:{c.resp_p}/{c.proto}
        </h2>
        <button type="button" onClick={onClose}>Close</button>
      </div>
      <dl className="facts">
        <dt>Started</dt><dd><Time value={c.ts} /></dd>
        <dt>Duration</dt><dd>{c.duration === null ? "unknown" : `${c.duration.toFixed(3)} s`}</dd>
        <dt>Service</dt><dd>{c.service || <span className="muted">not identified by the source</span>}</dd>
        <dt>State</dt><dd>{CONN_STATE[c.conn_state] ?? c.conn_state} <span className="muted mono small">{c.conn_state} {c.history}</span></dd>
        <dt>Sent by originator</dt><dd>{bytes(c.orig_bytes)} in {c.orig_pkts ?? "?"} packets</dd>
        <dt>Sent by responder</dt><dd>{bytes(c.resp_bytes)} in {c.resp_pkts ?? "?"} packets</dd>
        {(c.orig_l2 || c.resp_l2) && (<><dt>Link-layer</dt><dd className="mono">{c.orig_l2 || "?"} → {c.resp_l2 || "?"}</dd></>)}
        <dt>Zeek uid</dt><dd className="mono">{c.uid}</dd>
      </dl>
      {endpoints.length > 0 && (
        <>
          <h3>{isEndpointRecord ? "Process on the host" : "Process behind this connection"} <span className="badge">inferred</span></h3>
          <p className="small muted">
            {isEndpointRecord ? (
              <>
                This Sysmon record was matched to the network sensor&apos;s record of the same connection.{" "}
                <button className="link" type="button" onClick={() => onOpen(c.matched_conversation_id ?? "")}>Open the sensor&apos;s record</button>.
              </>
            ) : (
              "Sysmon on the host recorded a connection that matches this one."
            )}{" "}
            {endpoints[0]?.rule}
          </p>
          {endpoints.map((ep) => (
            <dl className="facts" key={ep.conversation_id}>
              <dt>Host</dt><dd className="mono">{ep.computer || <span className="muted">not recorded</span>}</dd>
              <dt>Process</dt><dd className="mono">{ep.image || <span className="muted">not recorded</span>}</dd>
              {ep.command_line && (<><dt>Command line</dt><dd className="mono small">{ep.command_line}</dd></>)}
              <dt>Account</dt><dd className="mono">{ep.user_name || <span className="muted">not recorded</span>}</dd>
              {ep.delta_ms !== null && (<><dt>Start time difference</dt><dd>{(ep.delta_ms / 1000).toFixed(3)} s</dd></>)}
              <dt>Sysmon evidence</dt>
              <dd><a href={`/api/v1${base}/evidence/${ep.evidence_id}/content`} download>Download</a></dd>
            </dl>
          ))}
        </>
      )}
      <h3>{packets.is_capture ? "Packets in the original capture" : "Original evidence"}</h3>
      {!packets.is_capture && (
        <p className="small muted">
          This record came from a log or export, not a packet capture. The filters below select the same traffic in a
          capture of it, if one exists. Mark the log as derived from its capture on the Evidence tab to link them.
        </p>
      )}
      {c.record_count > 1 && (
        <p className="small">
          This row stands for {c.record_count.toLocaleString()} records aggregated by the source, from <Time value={c.ts} /> to {c.last_ts ? <Time value={c.last_ts} /> : "?"}.
        </p>
      )}
      <dl className="facts">
        <dt>{packets.is_capture ? "Capture" : "File"}</dt>
        <dd>
          {packets.filename} <span className="mono small muted">{packets.sha256.slice(0, 16)}…</span>{" "}
          <a href={`/api/v1${base}/evidence/${packets.evidence_id}/content`} download>Download</a>
        </dd>
        <dt>Time window</dt><dd><Time value={packets.start} /> to <Time value={packets.end} /></dd>
        <dt>tcpdump filter</dt><dd className="row"><code>{packets.bpf_filter}</code><Copy text={packets.bpf_filter} /></dd>
        <dt>Wireshark filter</dt><dd className="row"><code>{packets.display_filter}</code><Copy text={packets.display_filter} /></dd>
      </dl>
      <h3>Protocol events in this session</h3>
      {events.length === 0 ? (
        <p className="muted">Zeek logged no DNS, HTTP, TLS, DHCP or SMB transactions for this session.</p>
      ) : (
        <ul className="plain">
          {events.map((e) => (
            <li key={e.id}>
              <span className="badge">{e.protocol}</span> {e.summary}{" "}
              <span className="small muted"><Time value={e.ts} /></span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Traffic() {
  const t = useTime();
  const ws = useWorkspace();
  const params = useSearchParams();
  const base = `/workspaces/${ws.id}`;
  const [sourceValue, setSourceValue] = useState(
    params.get("source") ? LIVE + (params.get("source") ?? "") : (params.get("evidence") ?? ""),
  );
  const ingestSourceId = sourceValue.startsWith(LIVE) ? sourceValue.slice(LIVE.length) : "";
  const evidenceId = ingestSourceId ? "" : sourceValue;
  const [endpointKind, setEndpointKind] = useState<EndpointKind | "">("");
  const [computer, setComputer] = useState("");
  const [processGuid, setProcessGuid] = useState(params.get("process") ?? "");
  const [openEvent, setOpenEvent] = useState<string | null>(null);
  const [host, setHost] = useState(params.get("host") ?? "");
  const [hostInput, setHostInput] = useState(params.get("host") ?? "");
  const [view, setView] = useState<View>(
    VIEWS.find(([v]) => v === params.get("view"))?.[0] ?? (params.get("host") ? "sessions" : "hosts"),
  );
  const [proto, setProto] = useState("");
  const [port, setPort] = useState("");
  const [eventProtocol, setEventProtocol] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(params.get("conversation"));
  const [range, setRange] = useState({ start: "", end: "" });
  const [rangeInput, setRangeInput] = useState({ start: "", end: "" });
  const [includeDerived, setIncludeDerived] = useState(false);

  const captures = useQuery({
    queryKey: ["evidence", ws.id],
    queryFn: () => api<Evidence[]>(`${base}/evidence`),
    select: (items) => items.filter((e) => TRAFFIC_FORMATS.includes(e.latest_job?.parser ?? e.detected_format)),
  });
  const liveSources = useQuery({
    queryKey: ["ingest-sources", ws.id],
    queryFn: () => api<IngestSource[]>(`${base}/ingest-sources`),
  });
  const scope = {
    evidence_id: evidenceId,
    ingest_source_id: ingestSourceId,
    start: t.toUtc(range.start),
    end: t.toUtc(range.end),
    include_derived: includeDerived ? "true" : "",
  };
  const scopeKey = [sourceValue, range.start, range.end, includeDerived];
  const summary = useQuery({
    queryKey: ["traffic-summary", ws.id, ...scopeKey],
    queryFn: () => api<TrafficSummary>(`${base}/traffic/summary`, { query: scope }),
  });
  const hosts = useQuery({
    queryKey: ["traffic-hosts", ws.id, ...scopeKey],
    queryFn: () => api<TrafficHost[]>(`${base}/traffic/hosts`, { query: { ...scope, limit: 1000 } }),
    enabled: view === "hosts" || view === "graph",
  });
  const comms = useQuery({
    queryKey: ["traffic-comms", ws.id, ...scopeKey, view === "graph" ? "" : host],
    queryFn: () =>
      api<Communication[]>(`${base}/traffic/communications`, {
        query: { ...scope, host: view === "graph" ? "" : host, limit: 1000 },
      }),
    enabled: view === "communications" || view === "graph",
  });
  const sessions = useQuery({
    queryKey: ["traffic-sessions", ws.id, ...scopeKey, host, proto, port, offset],
    queryFn: () =>
      api<Page<Conversation>>(`${base}/traffic/conversations`, {
        query: { ...scope, host, proto, port, offset, limit: PAGE },
      }),
    enabled: view === "sessions",
  });
  const events = useQuery({
    queryKey: ["traffic-events", ws.id, ...scopeKey, host, eventProtocol, search, offset],
    queryFn: () =>
      api<Page<ProtocolEvent>>(`${base}/traffic/events`, {
        query: { ...scope, host, protocol: eventProtocol, q: search, offset, limit: PAGE },
      }),
    enabled: view === "events",
  });
  const endpoint = useQuery({
    queryKey: ["traffic-endpoint", ws.id, ...scopeKey, host, endpointKind, computer, processGuid, search, offset],
    queryFn: () =>
      api<Page<EndpointEvent>>(`${base}/traffic/endpoint-events`, {
        query: {
          ...scope,
          host,
          kind: endpointKind,
          computer,
          process_guid: processGuid,
          q: search,
          offset,
          limit: PAGE,
        },
      }),
    enabled: view === "endpoint",
  });

  function show(next: View) {
    setView(next);
    setOffset(0);
    setSelected(null);
  }
  function focusHost(ip: string) {
    setHost(ip);
    setHostInput(ip);
    show("sessions");
  }
  function applyHost(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setHost(hostInput.trim());
    setOffset(0);
  }

  const s = summary.data;
  const noCaptures = captures.data?.length === 0 && liveSources.data?.length === 0;
  const page =
    view === "sessions" ? sessions.data : view === "events" ? events.data : view === "endpoint" ? endpoint.data : undefined;
  const error = [summary, hosts, comms, sessions, events, endpoint].find((q) => q.error)?.error;

  return (
    <main className="pad">
      <h1>Traffic</h1>
      <p className="muted">
        Conversations and protocol transactions from packet captures (reconstructed by Zeek), Zeek logs, flow
        exports and Sysmon events, uploaded or pushed by live sources. These are observations from the sources. Hosts reach the inventory only through the Review tab.
      </p>
      {noCaptures && (
        <p>
          No traffic sources in this workspace yet. Upload a capture, a Zeek log, a flow CSV or a Sysmon export on the{" "}
          <Link href={`/w/${ws.id}/evidence`}>Evidence</Link> tab, or add a forwarder on the{" "}
          <Link href={`/w/${ws.id}/sources`}>Live sources</Link> tab.
        </p>
      )}
      <div className="row">
        <label className="field">Source
          <select value={sourceValue} onChange={(e) => { setSourceValue(e.target.value); setOffset(0); setSelected(null); }}>
            <option value="">All sources</option>
            {liveSources.data?.filter((l) => l.batches > 0).map((l) => (
              <option key={l.id} value={LIVE + l.id}>
                {l.name} (live, {l.batches.toLocaleString()} batches){l.revoked_at ? " (revoked)" : ""}
              </option>
            ))}
            {captures.data?.map((c) => (
              <option key={c.id} value={c.id}>
                {c.filename} ({FORMAT_LABEL[c.latest_job?.parser ?? c.detected_format]}){c.latest_job?.status !== "succeeded" ? ` (${c.latest_job?.status ?? "not parsed"})` : ""}
              </option>
            ))}
          </select>
        </label>
        <form className="row" onSubmit={applyHost}>
          <label className="field">Host
            <input value={hostInput} onChange={(e) => setHostInput(e.target.value)} placeholder="IP address" maxLength={45} />
          </label>
          <button>Filter</button>
          {host && <button type="button" onClick={() => { setHost(""); setHostInput(""); setOffset(0); }}>Clear</button>}
        </form>
{view !== "live" && (
          <>
        <form
          className="row"
          onSubmit={(e) => { e.preventDefault(); setRange(rangeInput); setOffset(0); setSelected(null); }}
          aria-label="Time range"
        >
          <label className="field">From ({t.short})
            <input type="datetime-local" value={rangeInput.start} onChange={(e) => setRangeInput({ ...rangeInput, start: e.target.value })} />
          </label>
          <label className="field">To ({t.short})
            <input type="datetime-local" value={rangeInput.end} onChange={(e) => setRangeInput({ ...rangeInput, end: e.target.value })} />
          </label>
          <button>Apply</button>
          {(range.start || range.end) && (
            <button type="button" onClick={() => { setRange({ start: "", end: "" }); setRangeInput({ start: "", end: "" }); }}>All time</button>
          )}
        </form>
        <label className="row small">
          <input type="checkbox" checked={includeDerived} onChange={(e) => setIncludeDerived(e.target.checked)} />
          Include derived evidence
        </label>
          </>
        )}
      </div>

      {s && (
        <div className="row small" style={{ marginTop: 8 }} aria-label="Capture summary">
          <span className="card" title={`${s.rows.toLocaleString()} stored rows`}>{s.conversations.toLocaleString()} sessions</span>
          <span className="card">{s.hosts.toLocaleString()} addresses</span>
          <span className="card">{formatBytes(s.bytes)} payload</span>
          {Object.entries(s.events_by_protocol).map(([p, n]) => (
            <span key={p} className="card">{n.toLocaleString()} {p.toUpperCase()}</span>
          ))}
          {s.first_seen && <span className="muted"><Time value={s.first_seen} /> to <Time value={s.last_seen} /></span>}
        </div>
      )}
      {s && s.matched_records > 0 && (
        <p className="small">
          {s.matched_records.toLocaleString()} Sysmon connection records match the network sensor&apos;s record of the same
          connection and are counted once, from the sensor. The match is inferred from addresses, ports and time; select
          a single source to see all of its records.
        </p>
      )}
      {s && s.excluded_records > 0 && (
        <p className="small">
          {s.excluded_records.toLocaleString()} records from evidence derived from other imported evidence are left out so
          they are not counted twice. Tick Include derived evidence to see them.
        </p>
      )}
      {s && s.sources.length > 1 && (
        <p className="small muted">
          From{" "}
          {s.sources
            .map((x) => `${x.filename} (${x.records.toLocaleString()}${x.ingest_source_id ? ` in ${x.batches.toLocaleString()} batches` : ""})`)
            .join(", ")}
          .
        </p>
      )}

      <nav className="tabs" aria-label="Traffic views" style={{ marginTop: 12 }}>
        {VIEWS.map(([v, text]) => (
          <button key={v} type="button" className={view === v ? "active" : ""} aria-pressed={view === v} onClick={() => show(v)}>
            {text}
          </button>
        ))}
      </nav>
      {error && <p className="error" role="alert">{error.message}</p>}

      {view === "hosts" && (
        <table className="data" style={{ marginTop: 8 }}>
          <thead>
            <tr><th>Address</th><th>Asset</th><th>Sessions started</th><th>Sessions answered</th><th>Sent</th><th>Received</th><th>Peers</th><th>First seen</th><th>Last seen</th></tr>
          </thead>
          <tbody>
            {hosts.data?.length === 0 && <tr><td colSpan={9} className="muted">No traffic.</td></tr>}
            {hosts.data?.map((h) => (
              <tr key={h.ip}>
                <td><button className="link mono" onClick={() => focusHost(h.ip)}>{h.ip}</button></td>
                <td>{h.asset_id ? h.asset_name : <span className="muted">none</span>}</td>
                <td>{h.started}</td>
                <td>{h.answered}</td>
                <td>{formatBytes(h.bytes_sent)}</td>
                <td>{formatBytes(h.bytes_received)}</td>
                <td>{h.peers}</td>
                <td className="small"><Time value={h.first_seen} /></td>
                <td className="small"><Time value={h.last_seen} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {view === "communications" && (
        <table className="data" style={{ marginTop: 8 }}>
          <thead>
            <tr><th>From</th><th>To</th><th>Port</th><th>Service</th><th>Sessions</th><th>Answered</th><th>Sent</th><th>Returned</th><th>First</th><th>Last</th></tr>
          </thead>
          <tbody>
            {comms.data?.length === 0 && <tr><td colSpan={10} className="muted">No traffic.</td></tr>}
            {comms.data?.map((c) => (
              <tr key={`${c.orig_h}>${c.resp_h}:${c.resp_p}/${c.proto}`}>
                <td><button className="link mono" onClick={() => focusHost(c.orig_h)}>{c.orig_h}</button></td>
                <td><button className="link mono" onClick={() => focusHost(c.resp_h)}>{c.resp_h}</button></td>
                <td className="mono">{c.resp_p}/{c.proto}</td>
                <td>{c.service || <span className="muted">unknown</span>}</td>
                <td>{c.conversations}</td>
                <td>{c.answered}</td>
                <td>{formatBytes(c.orig_bytes)}</td>
                <td>{formatBytes(c.resp_bytes)}</td>
                <td className="small"><Time value={c.first_seen} /></td>
                <td className="small"><Time value={c.last_seen} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {view === "sessions" && (
        <>
          <div className="row" style={{ marginTop: 8 }}>
            <label className="field">Protocol
              <select value={proto} onChange={(e) => { setProto(e.target.value); setOffset(0); }}>
                <option value="">any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option>
              </select>
            </label>
            <label className="field">Responder port
              <input type="number" min={0} max={65535} value={port} onChange={(e) => { setPort(e.target.value); setOffset(0); }} style={{ width: 100 }} />
            </label>
          </div>
          <table className="data" style={{ marginTop: 8 }}>
            <thead>
              <tr><th>Started</th><th>Originator</th><th>Responder</th><th>Service</th><th>State</th><th>Sent</th><th>Returned</th><th>Duration</th></tr>
            </thead>
            <tbody>
              {sessions.data?.items.length === 0 && <tr><td colSpan={8} className="muted">No sessions match.</td></tr>}
              {sessions.data?.items.map((c) => (
                <tr key={c.id} className={selected === c.id ? "selected" : ""}>
                  <td className="small">
                    <button className="link" onClick={() => setSelected(c.id)}><Time value={c.ts} /></button>
                    {c.record_count > 1 && <span className="badge" title="Aggregated row: number of source records">×{c.record_count.toLocaleString()}</span>}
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
          {selected && <SessionDetail base={base} id={selected} onClose={() => setSelected(null)} onOpen={(id) => setSelected(id)} />}
        </>
      )}

      {view === "events" && (
        <>
          <div className="row" style={{ marginTop: 8 }}>
            <label className="field">Protocol
              <select value={eventProtocol} onChange={(e) => { setEventProtocol(e.target.value); setOffset(0); }}>
                <option value="">any</option>
                {EVENT_PROTOCOLS.map((p) => <option key={p} value={p}>{p.replace("_", "-").toUpperCase()}</option>)}
              </select>
            </label>
            <label className="field">Contains
              <input value={search} maxLength={200} onChange={(e) => { setSearch(e.target.value); setOffset(0); }} placeholder="example.test" />
            </label>
          </div>
          <table className="data" style={{ marginTop: 8 }}>
            <thead><tr><th>Time</th><th>Protocol</th><th>Client</th><th>Server</th><th>What happened</th></tr></thead>
            <tbody>
              {events.data?.items.length === 0 && <tr><td colSpan={5} className="muted">No events match.</td></tr>}
              {events.data?.items.map((e) => (
                <tr key={e.id}>
                  <td className="small"><Time value={e.ts} /></td>
                  <td><span className="badge">{e.protocol}</span></td>
                  <td className="mono">{e.orig_h}</td>
                  <td className="mono">{e.resp_h}{e.resp_p !== null ? `:${e.resp_p}` : ""}</td>
                  <td>{e.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {view === "endpoint" && (
        <>
          <div className="row" style={{ marginTop: 8 }}>
            <label className="field">Event
              <select value={endpointKind} onChange={(e) => { setEndpointKind(e.target.value as EndpointKind | ""); setOffset(0); }}>
                <option value="">any</option>
                {(Object.keys(ENDPOINT_KIND_LABEL) as EndpointKind[]).map((k) => (
                  <option key={k} value={k}>{ENDPOINT_KIND_LABEL[k]}</option>
                ))}
              </select>
            </label>
            <label className="field">Computer
              <input value={computer} maxLength={253} onChange={(e) => { setComputer(e.target.value); setOffset(0); }} placeholder="ws-07" />
            </label>
            <label className="field">Contains
              <input value={search} maxLength={200} onChange={(e) => { setSearch(e.target.value); setOffset(0); }} placeholder="certutil" />
            </label>
            {processGuid && (
              <span className="row small">
                One process tree: <code>{processGuid}</code>
                <button type="button" onClick={() => { setProcessGuid(""); setOffset(0); }}>Show all</button>
              </span>
            )}
          </div>
          <table className="data" style={{ marginTop: 8 }}>
            <thead><tr><th>Time</th><th>Computer</th><th>Event</th><th>Process</th><th>User</th><th>What happened</th></tr></thead>
            <tbody>
              {endpoint.data?.items.length === 0 && (
                <tr><td colSpan={6} className="muted">No endpoint events match. They come from Sysmon sources.</td></tr>
              )}
              {endpoint.data?.items.map((e) => (
                <tr key={e.id} className={openEvent === e.id ? "selected" : ""}>
                  <td className="small">
                    <button className="link" onClick={() => setOpenEvent(openEvent === e.id ? null : e.id)}><Time value={e.ts} /></button>
                  </td>
                  <td>{e.computer}</td>
                  <td><span className="badge">{ENDPOINT_KIND_LABEL[e.kind]}</span></td>
                  <td className="mono small" title={e.command_line || e.image}>{e.image ? baseName(e.image) : ""}</td>
                  <td className="small">{e.user_name}</td>
                  <td>
                    {endpointSummary(e)}
                    {openEvent === e.id && (
                      <EndpointDetail
                        base={base}
                        e={e}
                        onProcess={(guid) => { setProcessGuid(guid); setOffset(0); setOpenEvent(null); }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {page && page.total > PAGE && (
        <div className="row" style={{ marginTop: 8 }}>
          <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
          <span className="small muted">
            {offset + 1} to {Math.min(offset + PAGE, page.total)} of {page.total.toLocaleString()}
          </span>
          <button disabled={offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>
      )}

      {view === "live" && (
        <>
          <LiveTrafficView
            base={base}
            workspaceId={ws.id}
            evidenceId={evidenceId}
            ingestSourceId={ingestSourceId}
            host={host}
            selected={selected}
            onOpen={setSelected}
          />
          {selected && <SessionDetail base={base} id={selected} onClose={() => setSelected(null)} onOpen={(id) => setSelected(id)} />}
        </>
      )}

      {view === "compare" && (
        <TrafficCompare base={base} evidenceId={evidenceId} ingestSourceId={ingestSourceId} host={host} includeDerived={includeDerived} />
      )}

      {view === "graph" && hosts.data && comms.data && (
        <TrafficGraph hosts={hosts.data} communications={comms.data} onSelectHost={focusHost} />
      )}
    </main>
  );
}

export default function TrafficPage() {
  return (
    <Suspense fallback={<main className="pad muted">Loading…</main>}>
      <Traffic />
    </Suspense>
  );
}
