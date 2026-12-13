"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Time } from "@/components/Time";
import {
  api,
  scanStatusText,
  splitTargets,
  type DiscoveryScope,
  type DiscoveryStatus,
  type ScanJob,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

function ScannerPanel({ s }: { s: DiscoveryStatus }) {
  if (!s.enabled) {
    return (
      <section className="card stack" aria-label="Scanner">
        <strong>Active discovery is turned off on this server.</strong>
        <p className="small muted" style={{ margin: 0 }}>
          The operator turns it on with <code>CARTOGRAPHER_DISCOVERY_ENABLED=true</code>, builds the scanner image
          locally and starts it with the Compose profile <code>discovery</code>, naming the ranges it may reach in{" "}
          <code>CARTOGRAPHER_SCANNER_ALLOWED</code>. See docs/deployment.md. Until then nothing on this page can
          send a packet.
        </p>
      </section>
    );
  }
  if (!s.scanner.reachable) {
    return (
      <section className="card stack" aria-label="Scanner">
        <strong className="error">The scanner is not available.</strong>
        <p className="small muted" style={{ margin: 0 }}>{s.scanner.error} Start it with the Compose profile <code>discovery</code>.</p>
      </section>
    );
  }
  return (
    <section className="card" aria-label="Scanner">
      <dl className="facts small" style={{ margin: 0 }}>
        <dt>Scanner</dt><dd>Nmap {s.scanner.nmap_version || "(version unknown)"}, built by the operator</dd>
        <dt>Operator allows</dt><dd className="mono">{s.scanner.allowed.length ? s.scanner.allowed.join(", ") : "nothing"}</dd>
        <dt>Limits</dt>
        <dd>
          {Math.min(s.max_addresses, s.scanner.max_addresses || s.max_addresses).toLocaleString()} addresses and{" "}
          {Math.min(s.max_rate, s.scanner.max_rate || s.max_rate)} packets per second per scan
        </dd>
        <dt>Raw sockets</dt><dd>{s.scanner.raw ? "available" : "off (UDP and OS fingerprint profiles unavailable)"}</dd>
      </dl>
    </section>
  );
}

function Scopes({ base, scopes, canManage }: { base: string; scopes: DiscoveryScope[]; canManage: boolean }) {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const done = () => { setError(""); void qc.invalidateQueries({ queryKey: ["discovery-scopes", base] }); };
  const add = useMutation({
    mutationFn: (body: { cidr: string; kind: string; label: string }) => api(`${base}/discovery/scopes`, { method: "POST", body }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`${base}/discovery/scopes/${id}`, { method: "DELETE" }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    add.mutate({ cidr: String(f.get("cidr")), kind: String(f.get("kind")), label: String(f.get("label") ?? "") });
    event.currentTarget.reset();
  }
  return (
    <section>
      <h2>Authorized ranges</h2>
      <p className="small muted">
        Scan targets must fall inside an allowed range. Excluded addresses are left out of every scan. Workspace
        administrators keep this list; the operator&apos;s scanner settings still apply on top of it.
      </p>
      {scopes.length === 0 ? <p className="muted">No ranges yet, so no scan can be requested.</p> : (
        <table className="grid" style={{ maxWidth: 900 }}>
          <thead><tr><th>Range</th><th>Rule</th><th>Label</th><th>Added</th><th /></tr></thead>
          <tbody>
            {scopes.map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.cidr}</td>
                <td>{s.kind === "allow" ? "may be scanned" : <strong>never scan</strong>}</td>
                <td>{s.label}</td>
                <td className="small">{s.created_by_name}, <Time value={s.created_at} /></td>
                <td>{canManage && <button className="danger" onClick={() => remove.mutate(s.id)}>Remove</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canManage && (
        <form className="row" style={{ marginTop: 8 }} onSubmit={submit} aria-label="Add range">
          <label className="field">Range (CIDR or address)<input name="cidr" required maxLength={50} placeholder="10.20.0.0/24" /></label>
          <label className="field">Rule
            <select name="kind" defaultValue="allow">
              <option value="allow">may be scanned</option>
              <option value="exclude">never scan</option>
            </select>
          </label>
          <label className="field grow">Label<input name="label" maxLength={200} placeholder="Engineering VLAN, approved in CHG-1042" /></label>
          <button className="primary" disabled={add.isPending}>Add range</button>
        </form>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function NewScan({ base, status, onDone }: { base: string; status: DiscoveryStatus; onDone: () => void }) {
  const profiles = status.profiles;
  const [profile, setProfile] = useState(profiles.find((p) => p.available)?.id ?? "host_discovery");
  const [error, setError] = useState("");
  const chosen = profiles.find((p) => p.id === profile);
  const create = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<ScanJob>(`${base}/scan-jobs`, { method: "POST", body }),
    onSuccess: () => { setError(""); onDone(); },
    onError: (e) => setError(e.message),
  });
  const rateLimit = Math.min(status.max_rate, status.scanner.max_rate || status.max_rate);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    create.mutate({
      profile,
      targets: splitTargets(String(f.get("targets"))),
      exclusions: splitTargets(String(f.get("exclusions") ?? "")),
      ports: String(f.get("ports") ?? ""),
      max_rate: Number(f.get("max_rate")),
      host_timeout: Number(f.get("host_timeout")),
      authorization: String(f.get("authorization")),
      acknowledged: f.get("acknowledged") === "on",
    });
  }
  return (
    <form className="card stack" style={{ maxWidth: 900 }} onSubmit={submit} aria-label="Request a scan">
      <h2 style={{ margin: 0 }}>Request a scan</h2>
      <label className="field">Profile
        <select value={profile} onChange={(e) => setProfile(e.target.value)}>
          {profiles.map((p) => (
            <option key={p.id} value={p.id} disabled={!p.available}>
              {p.label}{p.available ? "" : " (needs raw sockets, unavailable)"}
            </option>
          ))}
        </select>
      </label>
      {chosen && <p className="small muted" style={{ margin: 0 }}>{chosen.description}</p>}
      <label className="field">Targets (IP addresses or CIDR ranges, separated by commas or new lines; no hostnames)
        <textarea name="targets" required rows={2} className="mono" placeholder="10.20.1.0/28, 10.20.1.40" />
      </label>
      <label className="field">Also leave out (optional; the workspace&apos;s never-scan ranges are always left out)
        <input name="exclusions" className="mono" placeholder="10.20.1.1" />
      </label>
      {chosen && chosen.ports !== "none" && (
        <label className="field">Ports{chosen.ports === "optional" ? " (optional; the 100 most common if empty)" : ""}
          <input name="ports" className="mono" required={chosen.ports === "required"} maxLength={600} placeholder="22,80,443,8000-8100" />
        </label>
      )}
      <div className="row">
        <label className="field">Packets per second (at most {rateLimit})
          <input name="max_rate" type="number" min={1} max={rateLimit} defaultValue={Math.min(100, rateLimit)} required />
        </label>
        <label className="field">Give up on a host after (seconds)
          <input name="host_timeout" type="number" min={10} max={3600} defaultValue={300} required />
        </label>
      </div>
      <label className="field">Authorization (change ticket, engagement letter or who approved it)
        <input name="authorization" required minLength={8} maxLength={2000} placeholder="CHG-1042, approved by plant IT on 12 Dec" />
      </label>
      <label className="row small">
        <input type="checkbox" name="acknowledged" required />
        I am authorized to scan these targets, and the owners of these systems know the scan will happen.
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div><button className="primary" disabled={create.isPending}>Request scan</button></div>
    </form>
  );
}

function Jobs({ base, wsId, jobs, canCancel }: { base: string; wsId: string; jobs: ScanJob[]; canCancel: boolean }) {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const cancel = useMutation({
    mutationFn: (id: string) => api(`${base}/scan-jobs/${id}/cancel`, { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["scan-jobs", base] }),
    onError: (e) => setError(e.message),
  });
  if (jobs.length === 0) return <p className="muted">No scans yet.</p>;
  return (
    <>
      {error && <p className="error" role="alert">{error}</p>}
      <table className="grid">
        <thead><tr><th>Requested</th><th>Profile</th><th>Targets</th><th>Authorization</th><th>State</th><th>Result</th><th /></tr></thead>
        <tbody>
          {jobs.map((j) => (
            <tr key={j.id}>
              <td className="small">{j.requested_by_name}<br /><Time value={j.requested_at} /></td>
              <td>{j.profile.replaceAll("_", " ")}{j.ports ? <><br /><span className="mono small">{j.ports}</span></> : null}</td>
              <td className="mono small">
                {j.targets.join(", ")}
                <br /><span className="muted">{j.address_count.toLocaleString()} addresses{j.exclusions.length ? `, leaving out ${j.exclusions.join(", ")}` : ""}</span>
              </td>
              <td className="small">{j.authorization}</td>
              <td className="small">
                <span className={j.status === "failed" ? "error" : ""}>{scanStatusText(j)}</span>
                {j.finished_at && <><br /><Time value={j.finished_at} /></>}
                {j.error && <><br /><span className="error">{j.error}</span></>}
              </td>
              <td className="small">
                {j.evidence_id ? (
                  <>
                    <Link href={`/w/${wsId}/evidence`}>evidence</Link>
                    {j.observations > 0 && <>, <Link href={`/w/${wsId}/review`}>{j.observations} host{j.observations === 1 ? "" : "s"} to review</Link></>}
                    {j.scanner_version && <><br /><span className="muted">Nmap {j.scanner_version}</span></>}
                  </>
                ) : null}
              </td>
              <td>
                {canCancel && (j.status === "queued" || j.status === "running") && !j.cancel_requested && (
                  <button className="danger" onClick={() => cancel.mutate(j.id)}>Cancel</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export default function DiscoveryPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const status = useQuery({ queryKey: ["discovery-status", base], queryFn: () => api<DiscoveryStatus>(`${base}/discovery/status`) });
  const scopes = useQuery({ queryKey: ["discovery-scopes", base], queryFn: () => api<DiscoveryScope[]>(`${base}/discovery/scopes`) });
  const jobs = useQuery({
    queryKey: ["scan-jobs", base],
    queryFn: () => api<ScanJob[]>(`${base}/scan-jobs`),
    refetchInterval: (q) =>
      q.state.data?.some((j) => j.status === "queued" || j.status === "running" || j.import_status === "queued" || j.import_status === "running")
        ? 3000
        : false,
  });
  const s = status.data;
  const ready = s && s.enabled && s.scanner.reachable && s.can_scan && (scopes.data?.some((x) => x.kind === "allow") ?? false);
  return (
    <main className="pad stack">
      <h1>Discovery</h1>
      <p className="muted" style={{ marginTop: 0 }}>
        Authorized active scanning with Nmap. Each scan needs a range a workspace administrator has authorized, a
        person granted scanning, and an authorization reference. The results are stored as evidence and parsed like an
        uploaded Nmap file, so hosts go to Review and nothing changes the inventory until an analyst accepts it.
      </p>
      {status.error && <p className="error">{status.error.message}</p>}
      {s && <ScannerPanel s={s} />}
      {scopes.data && <Scopes base={base} scopes={scopes.data} canManage={ws.canManage} />}
      {s && s.enabled && !s.can_scan && (
        <p className="muted">You have not been granted scanning in this workspace. A workspace administrator can grant it on the Members page.</p>
      )}
      {s && ready && <NewScan base={base} status={s} onDone={() => void qc.invalidateQueries({ queryKey: ["scan-jobs", base] })} />}
      <section>
        <h2>Scans</h2>
        {jobs.data && <Jobs base={base} wsId={ws.id} jobs={jobs.data} canCancel={ws.canEdit} />}
      </section>
    </main>
  );
}
