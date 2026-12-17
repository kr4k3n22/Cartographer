"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { Time } from "@/components/Time";
import { api } from "@/lib/api";
import {
  ACCESS_TEXT,
  counts,
  figure,
  filterIdentities,
  hostLabel,
  type Identity,
  type IdentityFilter,
  type IdentityView,
} from "@/lib/identity";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";

const SOURCE_TEXT: Record<string, string> = { sysmon: "Sysmon", kerberos: "Kerberos", bloodhound: "BloodHound" };

/** Account on the left, hosts on the right: solid lines for observed use, dashed for potential. */
function AccessFigure({ who, wsId }: { who: Identity; wsId: string }) {
  const f = figure(who.hosts);
  const width = 560;
  const ax = 150;
  const hx = 330;
  return (
    <figure className="id-figure" aria-label={`Hosts for ${who.key}`}>
      <svg width="100%" viewBox={`0 0 ${width} ${f.height}`} role="img">
        <title>{`${who.key}: ${counts(who).observed} hosts observed, ${counts(who).potential} with potential access`}</title>
        {f.rows.map(({ host, y }) => (
          <g key={host.host}>
            {host.observed && (
              <path className="id-line observed" d={`M${ax} ${f.accountY} C${(ax + hx) / 2} ${f.accountY}, ${(ax + hx) / 2} ${y}, ${hx} ${y}`} />
            )}
            {host.potential && (
              <path
                className="id-line potential"
                d={`M${ax} ${f.accountY + (host.observed ? 4 : 0)} C${(ax + hx) / 2} ${f.accountY + (host.observed ? 4 : 0)}, ${(ax + hx) / 2} ${y + (host.observed ? 4 : 0)}, ${hx} ${y + (host.observed ? 4 : 0)}`}
              />
            )}
          </g>
        ))}
        <g>
          <rect className="id-node account" x={8} y={f.accountY - 14} width={ax - 8} height={28} rx={5} />
          <text className="id-text" x={16} y={f.accountY + 4}>{who.key.length > 20 ? `${who.key.slice(0, 19)}…` : who.key}</text>
        </g>
        {f.rows.map(({ host, y }) => (
          <g key={host.host}>
            <rect className={`id-node host ${host.asset_id ? "" : "unresolved"}`} x={hx} y={y - 12} width={width - hx - 8} height={24} rx={5} />
            <text className="id-text" x={hx + 8} y={y + 4}>
              {hostLabel(host).length > 30 ? `${hostLabel(host).slice(0, 29)}…` : hostLabel(host)}
            </text>
          </g>
        ))}
      </svg>
      <figcaption className="row small muted" style={{ gap: 14 }}>
        <span className="row" style={{ gap: 6 }}><svg width="26" height="6" aria-hidden><line className="id-line observed" x1="0" y1="3" x2="26" y2="3" /></svg>observed use</span>
        <span className="row" style={{ gap: 6 }}><svg width="26" height="6" aria-hidden><line className="id-line potential" x1="0" y1="3" x2="26" y2="3" /></svg>potential access, not observed use</span>
        <span>Dashed host boxes are not matched to an asset.</span>
        <Link href={`/w/${wsId}/graph?${who.names.map((n) => `n=${encodeURIComponent(`account:${n.name.toLowerCase()}`)}`).join("&")}`}>
          Open names in the graph
        </Link>
      </figcaption>
    </figure>
  );
}

function Detail({ who, wsId }: { who: Identity; wsId: string }) {
  const c = counts(who);
  return (
    <section className="stack" aria-label="Identity detail" style={{ gap: 10 }}>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <h2 className="grow" style={{ margin: 0 }}>{who.key}</h2>
        {who.enabled === false && <span className="badge">disabled in the directory</span>}
        {who.admin_count && <span className="badge high" title="adminCount is set in the directory">protected account</span>}
      </div>
      <p className="small" style={{ margin: 0 }}>
        {c.observed} {c.observed === 1 ? "host" : "hosts"} with observed use, {c.potential} with potential access
        {c.potentialOnly > 0 && <>, of which <strong>{c.potentialOnly}</strong> never seen used</>}.
      </p>
      <div className="small">
        <span className="muted">Names: </span>
        {who.names.map((n, i) => (
          <span key={n.name}>
            {i > 0 && ", "}
            <span className="mono">{n.name}</span> <span className="muted">({n.sources.map((s) => SOURCE_TEXT[s] ?? s).join(", ")})</span>
          </span>
        ))}
        {who.join === "inferred" && <> <span className="badge" title={who.notes.join(" ")}>joined by inference</span></>}
      </div>
      {who.notes.map((n) => <p key={n} className="small muted" style={{ margin: 0 }}>{n}</p>)}
      {who.groups.length > 0 && (
        <p className="small" style={{ margin: 0 }}>
          <span className="muted">Groups (from BloodHound, including nested): </span>{who.groups.join(", ")}
        </p>
      )}
      <AccessFigure who={who} wsId={wsId} />
      <table className="data small">
        <thead><tr><th>Host</th><th>Access</th><th>Basis</th><th>Records</th><th>Evidence</th></tr></thead>
        <tbody>
          {who.hosts.flatMap((h) =>
            h.access.map((a, n) => (
              <tr key={`${h.host}-${n}`}>
                {n === 0 && (
                  <td rowSpan={h.access.length}>
                    {h.asset_id ? <Link href={`/w/${wsId}?sel=${encodeURIComponent(`asset:${h.asset_id}`)}`}>{hostLabel(h)}</Link> : hostLabel(h)}
                    {h.asset_name && <div className="mono muted">{h.host}</div>}
                    {!h.asset_id && <div className="muted">not matched to an asset</div>}
                  </td>
                )}
                <td>
                  {ACCESS_TEXT[a.kind] ?? a.detail}
                  {a.via && <div className="muted">through {a.via}</div>}
                  {a.kind.startsWith("kerberos") && <div className="muted">{a.detail}</div>}
                </td>
                <td>
                  <span className={`badge ${a.basis === "potential" ? "assert" : ""}`}>{a.basis}</span>{" "}
                  <span className="muted">{SOURCE_TEXT[a.source] ?? a.source}</span>
                </td>
                <td>
                  {a.count > 0 ? (
                    <>{a.count.toLocaleString()}, <Time value={a.first_seen} /> to <Time value={a.last_seen} /></>
                  ) : <span className="muted">at collection time</span>}
                </td>
                <td className="mono">
                  {a.evidence_ids.slice(0, 3).map((e) => (
                    <Link key={e} href={`/w/${wsId}/evidence#ev-${e}`} style={{ marginRight: 6 }}>{e.slice(0, 8)}</Link>
                  ))}
                </td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </section>
  );
}

export default function IdentityPage() {
  const ws = useWorkspace();
  const [state, setState] = useUrlState(
    { days: "30", q: "", show: "all", id: "" },
    { days: ["1", "7", "30", "92"], show: ["all", "potential_only", "observed"] },
  );
  const view = useQuery({
    queryKey: ["identities", ws.id, state.days],
    queryFn: () => api<IdentityView>(`/workspaces/${ws.id}/identities`, { query: { days: state.days } }),
  });
  const list = filterIdentities(view.data?.identities ?? [], state.q, state.show as IdentityFilter);
  const selected = view.data?.identities.find((i) => i.key === state.id) ?? list[0] ?? null;
  const d = view.data;

  return (
    <main className="pad stack">
      <h1 style={{ marginBottom: 0 }}>Identities</h1>
      <p className="muted" style={{ margin: 0, maxWidth: 860 }}>
        Accounts and the hosts they touched or could reach. Observed use comes from Sysmon process starts, Zeek Kerberos
        requests and sessions a BloodHound collector saw, over the chosen window. Potential access comes from BloodHound
        collector files (local admin, remote desktop, PowerShell remoting and DCOM rights, directly or through groups) and
        is never counted as use. Load BloodHound users, groups and computers JSON files on the{" "}
        <Link href={`/w/${ws.id}/evidence`}>Evidence</Link> page.
      </p>
      {d && (
        <p className="small" style={{ margin: 0 }}>
          {d.total.toLocaleString()} accounts from records between <Time value={d.start} /> and <Time value={d.end} />.
          Directory data: {d.directory.users} users, {d.directory.groups} groups, {d.directory.computers} computers,{" "}
          {d.directory.edges} relationships{d.directory.objects === 0 ? " (none loaded, so no potential access is shown)" : ""}.
        </p>
      )}
      {view.error && <p className="error" role="alert">{view.error.message}</p>}

      <div className="id-layout">
        <section className="stack" aria-label="Accounts" style={{ gap: 6 }}>
          <input value={state.q} onChange={(e) => setState({ q: e.target.value })} placeholder="Filter accounts" aria-label="Filter accounts" />
          <div className="row" style={{ gap: 6 }}>
            <select aria-label="Show" value={state.show} onChange={(e) => setState({ show: e.target.value })}>
              <option value="all">All accounts</option>
              <option value="potential_only">With access never seen used</option>
              <option value="observed">With observed use</option>
            </select>
            <select aria-label="Window" value={state.days} onChange={(e) => setState({ days: e.target.value })}>
              {["1", "7", "30", "92"].map((n) => <option key={n} value={n}>{n === "1" ? "1 day" : `${n} days`}</option>)}
            </select>
          </div>
          <ul className="plain id-list">
            {list.map((i) => {
              const c = counts(i);
              return (
                <li key={i.key} className={selected?.key === i.key ? "selected" : ""}>
                  <button
                    type="button"
                    className="sig-item"
                    onClick={() => setState({ id: i.key })}
                  >
                    <span className="mono">{i.key}</span>
                    <span className="small muted">
                      {c.observed} observed · {c.potential} potential
                      {c.potentialOnly > 0 && <> · <strong>{c.potentialOnly} not seen used</strong></>}
                    </span>
                  </button>
                </li>
              );
            })}
            {d && list.length === 0 && <li className="small muted">No accounts match.</li>}
          </ul>
        </section>
        {selected ? <Detail who={selected} wsId={ws.id} /> : d && <p className="muted">No accounts in this window.</p>}
      </div>
    </main>
  );
}
