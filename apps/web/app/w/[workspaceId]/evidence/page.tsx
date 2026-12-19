"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { Fragment, useRef, useState, type FormEvent } from "react";
import { FlowImport } from "@/components/FlowImport";
import { AutoMapSetting } from "@/components/AutoMapSetting";
import { MapFromEvidence } from "@/components/MapFromEvidence";
import {
  api,
  CSV_FORMATS,
  FORMAT_LABEL,
  formatBytes,
  TRAFFIC_FORMATS,
  uploadEvidence,
  type Evidence,
  type ImportJob,
  type ImportTemplate,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

// Formats whose import proposes hosts. BloodHound data describes directory objects instead.
const MAPPABLE: string[] = ["pcap", "zeek_log", "flow_csv", "sysmon", "nmap_xml", "inventory_csv"];

function JobStatus({ job }: { job: ImportJob | null }) {
  if (!job) return <span className="muted">not parsed</span>;
  const text = {
    queued: "waiting for worker",
    running: "parsing",
    succeeded: "imported",
    failed: "failed",
  }[job.status];
  return (
    <span className={job.status === "failed" ? "error" : ""} title={job.error || job.parser_version}>
      {text}
    </span>
  );
}

function Templates({ workspaceId }: { workspaceId: string }) {
  const list = useQuery({
    queryKey: ["import-templates", workspaceId],
    queryFn: () => api<ImportTemplate[]>(`/workspaces/${workspaceId}/import-templates`),
  });
  const [copied, setCopied] = useState("");
  return (
    <details className="card" style={{ marginTop: 16 }}>
      <summary><strong>Export templates for Splunk</strong></summary>
      <p className="small muted">
        Run one of these in your own Splunk with your own access, export the results as CSV and
        upload the file here. Cartographer reads it with the matching profile. Adjust index
        names, sourcetypes and time ranges for your environment. Cartographer never connects to
        Splunk.
      </p>
      <div className="stack">
        {list.data?.map((t) => (
          <section key={t.id} className="stack small">
            <div className="row">
              <strong>{t.title}</strong>
              <button
                type="button"
                onClick={() => void navigator.clipboard?.writeText(t.query).then(() => setCopied(t.id))}
              >
                {copied === t.id ? "Copied" : "Copy query"}
              </button>
            </div>
            <span>{t.purpose}</span>
            <pre className="mono small query">{t.query}</pre>
            <span className="muted">{t.notes}</span>
          </section>
        ))}
      </div>
    </details>
  );
}

function Lineage({ item, all, canEdit, base, onSaved }: {
  item: Evidence;
  all: Evidence[];
  canEdit: boolean;
  base: string;
  onSaved: () => void;
}) {
  const [value, setValue] = useState(item.derived_from_id ?? "");
  const [error, setError] = useState("");
  const save = useMutation({
    mutationFn: () => api<Evidence>(`${base}/${item.id}`, { method: "PATCH", body: { derived_from_id: value || null } }),
    onSuccess: () => { setError(""); onSaved(); },
    onError: (e) => setError(e.message),
  });
  const parent = all.find((e) => e.id === item.derived_from_id);
  if (!canEdit) return <>{parent ? parent.filename : <span className="muted">not derived from other evidence</span>}</>;
  return (
    <span className="row">
      <select value={value} onChange={(e) => setValue(e.target.value)} aria-label="Derived from">
        <option value="">not derived from other evidence</option>
        {all.filter((e) => e.id !== item.id).map((e) => <option key={e.id} value={e.id}>{e.filename}</option>)}
      </select>
      <button type="button" onClick={() => save.mutate()} disabled={save.isPending || value === (item.derived_from_id ?? "")}>Save</button>
      {error && <span className="error">{error}</span>}
    </span>
  );
}

export default function EvidencePage() {
  const ws = useWorkspace();
  const t = useTime();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}/evidence`;
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [mapping, setMapping] = useState<string | null>(null);
  const [mapFrom, setMapFrom] = useState<string | null>(null);
  const [derivedFrom, setDerivedFrom] = useState("");
  const [progress, setProgress] = useState<{ sent: number; total: number } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const list = useQuery({
    queryKey: ["evidence", ws.id],
    queryFn: () => api<Evidence[]>(base),
    // Poll while a job is waiting or running so status updates without a reload.
    refetchInterval: (q) =>
      q.state.data?.some((e) => e.latest_job && ["queued", "running"].includes(e.latest_job.status))
        ? 2000
        : false,
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["evidence", ws.id] });
    void qc.invalidateQueries({ queryKey: ["observations", ws.id] });
  };
  const upload = useMutation({
    mutationFn: ({ file, meta }: { file: File; meta: Record<string, string> }) =>
      uploadEvidence<{ evidence: Evidence; duplicate: boolean; queued: boolean }>(ws.id, file, meta, (sent, total) =>
        setProgress({ sent, total }),
      ),
    onSettled: () => setProgress(null),
    onSuccess: async (r) => {
      if (derivedFrom && !r.duplicate) {
        await api(`${base}/${r.evidence.id}`, { method: "PATCH", body: { derived_from_id: derivedFrom } }).catch(
          (e: Error) => setError(`Stored, but the lineage was not saved: ${e.message}`),
        );
      }
      setDerivedFrom("");
      setNotice(
        r.duplicate
          ? `${r.evidence.filename} is already stored here (same SHA-256). Nothing was added.`
          : r.evidence.detected_format === "unknown"
            ? `Stored ${r.evidence.filename}. Cartographer did not recognize the format, so it is kept as evidence only. If it is a CSV of connections, use Import as flows.`
            : r.queued
              ? `Stored ${r.evidence.filename} and queued it for parsing.`
              : `Stored ${r.evidence.filename}, but the job queue did not answer. Use Parse to try again.`,
      );
      refresh();
    },
    onError: (e) => setError(e.message),
  });
  const parse = useMutation({
    mutationFn: (id: string) => api<ImportJob>(`${base}/${id}/parse`, { method: "POST" }),
    onSuccess: refresh,
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    const form = new FormData(event.currentTarget);
    const file = fileInput.current?.files?.[0];
    if (!file) return;
    if (file.size === 0) {
      setError("The file is empty.");
      return;
    }
    const collected = String(form.get("collected_at") ?? "");
    upload.mutate({
      file,
      meta: {
        description: String(form.get("description") ?? ""),
        source_description: String(form.get("source_description") ?? ""),
        collected_at: collected ? t.toUtc(collected) : "",
      },
    });
    event.currentTarget.reset();
  }

  return (
    <main className="pad">
      <h1>Evidence</h1>
      <AutoMapSetting />
      <p className="muted">
        Files are stored unchanged and identified by SHA-256. Parsed results are recorded as
        observations with their source. With automatic map building on, new hosts and strong
        identifier matches are added to the inventory and the map; anything uncertain goes to
        Review.
      </p>
      {ws.canEdit && (
        <form className="card stack" style={{ maxWidth: 640 }} onSubmit={submit}>
          <label className="field">File (Nmap XML, inventory CSV, packet captures, Zeek logs and flow CSV exports are parsed; any other file is stored only)
            <input ref={fileInput} type="file" name="file" required />
          </label>
          <label className="field">What it is<input name="description" maxLength={2000} placeholder="Perimeter scan of the plant network" /></label>
          <label className="field">Where it came from
            <input name="source_description" maxLength={2000} placeholder="Run by the site team from the jump host, handed over on USB" />
          </label>
          <label className="field">Collected at, {t.short} (optional)<input name="collected_at" type="datetime-local" /></label>
          <label className="field">Derived from (optional: set when this file was produced from evidence already here, so its records are not counted twice)
            <select value={derivedFrom} onChange={(e) => setDerivedFrom(e.target.value)}>
              <option value="">not derived from other evidence</option>
              {list.data?.map((e) => <option key={e.id} value={e.id}>{e.filename}</option>)}
            </select>
          </label>
          <div className="row">
            <button className="primary" disabled={upload.isPending}>{upload.isPending ? "Uploading…" : "Upload"}</button>
            {progress && (
              <>
                <progress value={progress.sent} max={progress.total} />
                <span className="small muted">{formatBytes(progress.sent)} of {formatBytes(progress.total)}</span>
              </>
            )}
          </div>
        </form>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}

      <table className="data" style={{ marginTop: 16 }}>
        <thead>
          <tr><th>File</th><th>Format</th><th>Size</th><th>SHA-256</th><th>Uploaded</th><th>Import</th><th>To review</th><th></th></tr>
        </thead>
        <tbody>
          {list.data?.length === 0 && (
            <tr><td colSpan={8} className="muted">No evidence yet.</td></tr>
          )}
          {list.data?.map((e) => (
            <Fragment key={e.id}>
              <tr id={`ev-${e.id}`} className="ev-row">
                <td>
                  <button className="link" onClick={() => setOpen(open === e.id ? null : e.id)} aria-expanded={open === e.id}>
                    {e.filename}
                  </button>
                </td>
                <td>{FORMAT_LABEL[e.detected_format]}</td>
                <td>{formatBytes(e.size_bytes)}</td>
                <td className="mono small" title={e.sha256}>{e.sha256.slice(0, 12)}…</td>
                <td className="small"><Time value={e.uploaded_at} /><br />{e.uploaded_by_name}</td>
                <td><JobStatus job={e.latest_job} /></td>
                <td>
                  {e.pending_observations > 0 ? (
                    <Link href={`/w/${ws.id}/review?evidence=${e.id}`}>{e.pending_observations}</Link>
                  ) : (
                    <span className="muted">0</span>
                  )}
                </td>
                <td className="row">
                  <a href={`/api/v1${base}/${e.id}/content`} download>Download</a>
                  {TRAFFIC_FORMATS.includes(e.latest_job?.parser ?? e.detected_format) && e.latest_job?.status === "succeeded" && (
                    <Link href={`/w/${ws.id}/traffic?evidence=${e.id}`}>Traffic</Link>
                  )}
                  {ws.canEdit && e.latest_job?.status === "succeeded" && MAPPABLE.includes(e.latest_job.parser) && (
                    <button onClick={() => setMapFrom(mapFrom === e.id ? null : e.id)}>Map it</button>
                  )}
                  {ws.canEdit && CSV_FORMATS.includes(e.detected_format) &&
                    (e.detected_format !== "unknown" || /\.(csv|txt)$/i.test(e.filename)) &&
                    e.latest_job?.status !== "succeeded" &&
                    e.latest_job?.status !== "running" && (
                      <button onClick={() => setMapping(mapping === e.id ? null : e.id)}>Import as flows</button>
                    )}
                  {ws.canEdit && e.detected_format !== "unknown" &&
                    (!e.latest_job || e.latest_job.status === "failed" || e.latest_job.status === "queued") && (
                      <button onClick={() => parse.mutate(e.id)} disabled={parse.isPending}>
                        {e.latest_job?.status === "failed" ? "Retry" : "Parse"}
                      </button>
                    )}
                </td>
              </tr>
              {mapping === e.id && (
                <tr>
                  <td colSpan={8}>
                    <FlowImport workspaceId={ws.id} item={e} onDone={() => { setMapping(null); refresh(); }} />
                  </td>
                </tr>
              )}
              {mapFrom === e.id && (
                <tr>
                  <td colSpan={8}>
                    <MapFromEvidence
                      workspaceId={ws.id}
                      evidenceIds={[e.id]}
                      defaultName={e.filename}
                      onCancel={() => setMapFrom(null)}
                    />
                  </td>
                </tr>
              )}
              {open === e.id && (
                <tr>
                  <td colSpan={8}>
                    <dl className="facts">
                      <dt>SHA-256</dt><dd className="mono">{e.sha256}</dd>
                      <dt>Bytes</dt><dd>{e.size_bytes.toLocaleString()}</dd>
                      <dt>Description</dt><dd>{e.description || <span className="muted">none</span>}</dd>
                      <dt>Source</dt><dd>{e.source_description || <span className="muted">not recorded</span>}</dd>
                      <dt>Derived from</dt>
                      <dd><Lineage item={e} all={list.data ?? []} canEdit={ws.canEdit} base={base} onSaved={refresh} /></dd>
                      <dt>Collected</dt><dd>{e.collected_at ? <Time value={e.collected_at} /> : <span className="muted">not recorded</span>}</dd>
                      {e.latest_job && (
                        <>
                          <dt>Parser</dt><dd>{e.latest_job.parser_version}</dd>
                          {e.latest_job.options.profile_name && (<><dt>Mapping</dt><dd>{e.latest_job.options.profile_name}</dd></>)}
                          {e.latest_job.error && (<><dt>Error</dt><dd className="error">{e.latest_job.error}</dd></>)}
                          <dt>Results</dt>
                          <dd className="mono small">
                            {Object.entries(e.latest_job.stats).map(([k, v]) => `${k}: ${String(v)}`).join(" · ") || "none"}
                          </dd>
                          {e.latest_job.warnings.length > 0 && (
                            <>
                              <dt>Warnings</dt>
                              <dd><ul className="small">{e.latest_job.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul></dd>
                            </>
                          )}
                        </>
                      )}
                    </dl>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      <Templates workspaceId={ws.id} />
    </main>
  );
}
