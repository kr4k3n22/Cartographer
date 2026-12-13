"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { TopBar } from "@/components/TopBar";
import { api, formatBytes, referenceProvides, type IpReferenceOverview, type IpReferenceSet } from "@/lib/api";
import { RequireSession, useSession } from "@/lib/session";
import { Time } from "@/components/Time";

function Reference() {
  const me = useSession();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [attribution, setAttribution] = useState<Record<string, string>>({});
  const overview = useQuery({
    queryKey: ["ip-reference"],
    queryFn: () => api<IpReferenceOverview>("/admin/ip-reference"),
    enabled: me.user.is_system_admin,
    refetchInterval: (q) => (q.state.data?.sets.some((s) => s.status === "queued" || s.status === "loading") ? 2000 : false),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["ip-reference"] });
  const load = useMutation({
    mutationFn: (filename: string) =>
      api<IpReferenceSet>("/admin/ip-reference", { method: "POST", body: { filename, attribution: attribution[filename] ?? "" } }),
    onSuccess: () => { setError(""); void refresh(); },
    onError: (e) => setError(e.message),
  });
  const toggle = useMutation({
    mutationFn: (s: IpReferenceSet) => api(`/admin/ip-reference/${s.id}`, { method: "PATCH", body: { active: !s.active } }),
    onSuccess: () => void refresh(),
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/ip-reference/${id}`, { method: "DELETE" }),
    onSuccess: () => void refresh(),
    onError: (e) => setError(e.message),
  });

  if (!me.user.is_system_admin) {
    return (
      <>
        <TopBar />
        <main className="pad"><p>Only a system administrator can manage reference data.</p></main>
      </>
    );
  }
  const o = overview.data;
  return (
    <>
      <TopBar />
      <main className="pad stack">
        <h1 style={{ marginBottom: 0 }}>ASN and country data</h1>
        <p className="muted" style={{ margin: 0 }}>
          Baselines can record which networks (autonomous systems) and countries each host talks to. Cartographer ships no
          such database and never downloads one. Place a file in the reference folder on the server, then load it here.
          Supported: MaxMind DB files (for example GeoLite2-ASN or DB-IP Lite in MMDB format), the IPtoASN TSV, and DB-IP
          Lite CSV files. Check the licence of the file you use; DB-IP Lite needs attribution (CC BY 4.0) and GeoLite2
          needs a MaxMind account and its EULA.
        </p>
        <p className="small muted" style={{ margin: 0 }}>
          Lookups say who an address range is registered to, not who used it or where a host is.
        </p>
        {error && <p className="error" role="alert">{error}</p>}

        <section className="stack" aria-label="Files in the reference folder">
          <h2 style={{ marginBottom: 0 }}>Files in the reference folder</h2>
          {o && <p className="small muted" style={{ margin: 0 }}>Folder: <code>{o.folder}</code> (read-only for Cartographer)</p>}
          <table className="grid">
            <thead><tr><th>File</th><th>Size</th><th>Format</th><th>Attribution to show</th><th /></tr></thead>
            <tbody>
              {o?.files.length === 0 && <tr><td colSpan={5} className="muted">The folder is empty or not mounted.</td></tr>}
              {o?.files.map((f) => (
                <tr key={f.name}>
                  <td className="mono">{f.name}</td>
                  <td>{formatBytes(f.size)}</td>
                  <td className={f.file_format ? "" : "muted"}>{f.format_label}</td>
                  <td>
                    {f.file_format && (
                      <input aria-label={`Attribution for ${f.name}`} maxLength={2000} value={attribution[f.name] ?? ""}
                        onChange={(e) => setAttribution({ ...attribution, [f.name]: e.target.value })}
                        placeholder="IP Geolocation by DB-IP" />
                    )}
                  </td>
                  <td>
                    {f.file_format && (
                      <button className="primary" disabled={load.isPending} onClick={() => load.mutate(f.name)}>Load</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <section className="stack" aria-label="Loaded data">
          <h2 style={{ marginBottom: 0 }}>Loaded data</h2>
          <p className="small muted" style={{ margin: 0 }}>
            A new load replaces any active set whose data it fully covers. Baselines record which sets they used; comparing
            with a baseline after the data changed is flagged.
          </p>
          <table className="grid">
            <thead><tr><th>File</th><th>Provides</th><th>Networks</th><th>Status</th><th>Loaded</th><th>In use</th><th /></tr></thead>
            <tbody>
              {o?.sets.length === 0 && <tr><td colSpan={7} className="muted">Nothing loaded. Baselines leave out networks and countries.</td></tr>}
              {o?.sets.map((s) => (
                <tr key={s.id}>
                  <td>
                    <span className="mono">{s.filename}</span>
                    {s.attribution && <div className="small muted">{s.attribution}</div>}
                    <div className="small muted mono" title="SHA-256">{s.sha256.slice(0, 16)}…</div>
                  </td>
                  <td>{s.status === "ready" ? referenceProvides(s) : ""}</td>
                  <td>{s.networks.toLocaleString()}</td>
                  <td>{s.status}{s.error && <div className="error small">{s.error}</div>}</td>
                  <td className="small"><Time value={s.loaded_at} /></td>
                  <td>
                    {s.status === "ready" && (
                      <label className="row small">
                        <input type="checkbox" checked={s.active} onChange={() => toggle.mutate(s)} /> {s.active ? "yes" : "no"}
                      </label>
                    )}
                  </td>
                  <td>
                    {s.status !== "loading" && <button className="danger" onClick={() => remove.mutate(s.id)}>Delete</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </main>
    </>
  );
}

export default function ReferencePage() {
  return (
    <RequireSession>
      <Reference />
    </RequireSession>
  );
}
