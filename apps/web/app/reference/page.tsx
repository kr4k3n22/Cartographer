"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { TopBar } from "@/components/TopBar";
import {
  api, formatBytes, referenceProvides, type IpReferenceOverview, type IpReferenceSet, type VulnDataOverview, type VulnSetRow,
} from "@/lib/api";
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
          <table className="data">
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
          <table className="data">
            <thead><tr><th>File</th><th>Provides</th><th>Networks</th><th>Status</th><th>Loaded</th><th>In use</th><th /></tr></thead>
            <tbody>
              {o?.sets.length === 0 && <tr><td colSpan={7} className="muted">No ASN or country file is loaded, so baselines leave out networks and countries.</td></tr>}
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

        <AttackData />
        <VulnData />
      </main>
    </>
  );
}

interface AttackSetRow {
  id: string; domain: string; filename: string; sha256: string; name: string; version: string;
  tactic_count: number; technique_count: number; active: boolean; loaded_at: string;
}
interface AttackOverview { folder: string; files: { name: string; size: number }[]; sets: AttackSetRow[]; attribution: string }

/** MITRE ATT&CK bundles from the same folder. Loading is synchronous and keeps IDs and names only. */
function AttackData() {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const overview = useQuery({ queryKey: ["attack-admin"], queryFn: () => api<AttackOverview>("/admin/attack") });
  const refresh = () => qc.invalidateQueries({ queryKey: ["attack-admin"] });
  const load = useMutation({
    mutationFn: (filename: string) => api<AttackSetRow>("/admin/attack", { method: "POST", body: { filename } }),
    onSuccess: () => { setError(""); void refresh(); },
    onError: (e) => setError(e.message),
  });
  const toggle = useMutation({
    mutationFn: (s: AttackSetRow) => api(`/admin/attack/${s.id}`, { method: "PATCH", body: { active: !s.active } }),
    onSuccess: () => void refresh(),
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/attack/${id}`, { method: "DELETE" }),
    onSuccess: () => void refresh(),
    onError: (e) => setError(e.message),
  });
  const o = overview.data;
  return (
    <section className="stack" aria-label="ATT&CK data">
      <h2 style={{ marginBottom: 0 }}>ATT&amp;CK data</h2>
      <p className="small muted" style={{ margin: 0 }}>
        Put MITRE&apos;s STIX bundles (enterprise-attack.json, ics-attack.json) in the reference folder and load them here.
        Only tactic and technique IDs, names, sub-technique parents and platforms are kept. Without a bundle the matrix
        shows only the techniques Cartographer&apos;s rules refer to. Cartographer never downloads ATT&amp;CK data.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      <table className="data">
        <thead><tr><th>JSON file in the folder</th><th>Size</th><th /></tr></thead>
        <tbody>
          {o?.files.length === 0 && <tr><td colSpan={3} className="muted">No .json files in the folder.</td></tr>}
          {o?.files.map((f) => (
            <tr key={f.name}>
              <td className="mono">{f.name}</td>
              <td>{formatBytes(f.size)}</td>
              <td><button className="primary" disabled={load.isPending} onClick={() => load.mutate(f.name)}>{load.isPending && load.variables === f.name ? "Loading…" : "Load"}</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="data">
        <thead><tr><th>Loaded set</th><th>Domain</th><th>Tactics</th><th>Techniques</th><th>Loaded</th><th>In use</th><th /></tr></thead>
        <tbody>
          {o?.sets.length === 0 && <tr><td colSpan={7} className="muted">No ATT&amp;CK data is loaded yet.</td></tr>}
          {o?.sets.map((s) => (
            <tr key={s.id}>
              <td>
                {s.name}{s.version ? ` v${s.version}` : ""}
                <div className="small muted mono">{s.filename} · {s.sha256.slice(0, 16)}…</div>
              </td>
              <td>{s.domain}</td>
              <td>{s.tactic_count}</td>
              <td>{s.technique_count.toLocaleString()}</td>
              <td className="small"><Time value={s.loaded_at} /></td>
              <td>
                <label className="row small">
                  <input type="checkbox" checked={s.active} onChange={() => toggle.mutate(s)} /> {s.active ? "yes" : "no"}
                </label>
              </td>
              <td><button className="danger" onClick={() => remove.mutate(s.id)}>Delete</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      {o && <p className="small muted" style={{ margin: 0 }}>{o.attribution}</p>}
    </section>
  );
}

function VulnData() {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const overview = useQuery({
    queryKey: ["vuln-admin"],
    queryFn: () => api<VulnDataOverview>("/admin/vuln-data"),
    refetchInterval: (q) => (q.state.data?.sets.some((s) => s.status === "queued" || s.status === "loading") ? 2000 : false),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["vuln-admin"] });
  const load = useMutation({
    mutationFn: (filename: string) => api<VulnSetRow>("/admin/vuln-data", { method: "POST", body: { filename } }),
    onSuccess: () => { setError(""); void refresh(); },
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/vuln-data/${id}`, { method: "DELETE" }),
    onSuccess: () => void refresh(),
    onError: (e) => setError(e.message),
  });
  const o = overview.data;
  const files = o?.files.filter((f) => f.kind) ?? [];
  return (
    <section className="stack" aria-label="Vulnerability data">
      <h2 style={{ marginBottom: 0 }}>Vulnerability data</h2>
      <p className="small muted" style={{ margin: 0 }}>
        Put NVD CVE JSON 2.0 feeds (nvdcve-2.0-2025.json.gz and the other years, plus nvdcve-2.0-modified.json.gz) and the
        CISA Known Exploited Vulnerabilities catalog (known_exploited_vulnerabilities.json, CC0) in the reference folder and
        load them here. Only CVE ids, dates, descriptions, CVSS base scores and affected product versions are kept. When a CVE
        is in more than one file, the most recently loaded file wins, so load the modified feed last. Cartographer never
        downloads this data.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      <table className="data">
        <thead><tr><th>File in the folder</th><th>Size</th><th>Kind</th><th /></tr></thead>
        <tbody>
          {o && files.length === 0 && <tr><td colSpan={4} className="muted">No NVD feed or KEV catalog in the folder.</td></tr>}
          {files.map((f) => (
            <tr key={f.name}>
              <td className="mono">{f.name}</td>
              <td>{formatBytes(f.size)}</td>
              <td>{f.kind_label}</td>
              <td><button className="primary" disabled={load.isPending} onClick={() => load.mutate(f.name)}>{load.isPending && load.variables === f.name ? "Loading…" : "Load"}</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="data">
        <thead><tr><th>Loaded file</th><th>Kind</th><th>Entries</th><th>Status</th><th>Loaded</th><th /></tr></thead>
        <tbody>
          {o?.sets.length === 0 && <tr><td colSpan={6} className="muted">Nothing loaded.</td></tr>}
          {o?.sets.map((s) => (
            <tr key={s.id}>
              <td>
                <span className="mono">{s.filename}</span>
                <div className="small muted mono">{s.data_version ? `${s.data_version} · ` : ""}{s.sha256.slice(0, 16)}…</div>
              </td>
              <td>{s.kind === "nvd" ? "NVD" : "KEV"}</td>
              <td>{s.records.toLocaleString()}</td>
              <td className={s.status === "failed" ? "error" : ""}>{s.status}{s.error ? `: ${s.error}` : ""}</td>
              <td className="small"><Time value={s.loaded_at} /></td>
              <td><button className="danger" disabled={s.status === "loading"} onClick={() => remove.mutate(s.id)}>Delete</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      {o && <p className="small muted" style={{ margin: 0 }}>{o.notice}</p>}
    </section>
  );
}

export default function ReferencePage() {
  return (
    <RequireSession>
      <Reference />
    </RequireSession>
  );
}
