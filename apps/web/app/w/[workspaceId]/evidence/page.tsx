"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { Fragment, useRef, useState, type FormEvent } from "react";
import {
  api,
  FORMAT_LABEL,
  formatBytes,
  uploadEvidence,
  type Evidence,
  type ImportJob,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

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

export default function EvidencePage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}/evidence`;
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [open, setOpen] = useState<string | null>(null);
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
    onSuccess: (r) => {
      setNotice(
        r.duplicate
          ? `${r.evidence.filename} is already stored here (same SHA-256). Nothing was added.`
          : r.evidence.detected_format === "unknown"
            ? `Stored ${r.evidence.filename}. Cartographer has no parser for this format yet, so it is kept as evidence only.`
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
        collected_at: collected ? new Date(collected).toISOString() : "",
      },
    });
    event.currentTarget.reset();
  }

  return (
    <main className="pad">
      <h1>Evidence</h1>
      <p className="muted">
        Files are stored unchanged and identified by SHA-256. Parsed results go to the Review tab as
        observations; nothing changes the asset inventory until an analyst accepts it.
      </p>
      {ws.canEdit && (
        <form className="card stack" style={{ maxWidth: 640 }} onSubmit={submit}>
          <label className="field">File (Nmap XML, inventory CSV and packet captures are parsed; any other file is stored only)
            <input ref={fileInput} type="file" name="file" required />
          </label>
          <label className="field">What it is<input name="description" maxLength={2000} placeholder="Perimeter scan of the plant network" /></label>
          <label className="field">Where it came from
            <input name="source_description" maxLength={2000} placeholder="Run by the site team from the jump host, handed over on USB" />
          </label>
          <label className="field">Collected at (optional)<input name="collected_at" type="datetime-local" /></label>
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

      <table className="grid" style={{ marginTop: 16 }}>
        <thead>
          <tr><th>File</th><th>Format</th><th>Size</th><th>SHA-256</th><th>Uploaded</th><th>Import</th><th>To review</th><th></th></tr>
        </thead>
        <tbody>
          {list.data?.length === 0 && (
            <tr><td colSpan={8} className="muted">No evidence yet.</td></tr>
          )}
          {list.data?.map((e) => (
            <Fragment key={e.id}>
              <tr>
                <td>
                  <button className="link" onClick={() => setOpen(open === e.id ? null : e.id)} aria-expanded={open === e.id}>
                    {e.filename}
                  </button>
                </td>
                <td>{FORMAT_LABEL[e.detected_format]}</td>
                <td>{formatBytes(e.size_bytes)}</td>
                <td className="mono small" title={e.sha256}>{e.sha256.slice(0, 12)}…</td>
                <td className="small">{new Date(e.uploaded_at).toLocaleString()}<br />{e.uploaded_by_name}</td>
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
                  {e.detected_format === "pcap" && e.latest_job?.status === "succeeded" && (
                    <Link href={`/w/${ws.id}/traffic?evidence=${e.id}`}>Traffic</Link>
                  )}
                  {ws.canEdit && e.detected_format !== "unknown" &&
                    (!e.latest_job || e.latest_job.status === "failed" || e.latest_job.status === "queued") && (
                      <button onClick={() => parse.mutate(e.id)} disabled={parse.isPending}>
                        {e.latest_job?.status === "failed" ? "Retry" : "Parse"}
                      </button>
                    )}
                </td>
              </tr>
              {open === e.id && (
                <tr>
                  <td colSpan={8}>
                    <dl className="facts">
                      <dt>SHA-256</dt><dd className="mono">{e.sha256}</dd>
                      <dt>Bytes</dt><dd>{e.size_bytes.toLocaleString()}</dd>
                      <dt>Description</dt><dd>{e.description || <span className="muted">none</span>}</dd>
                      <dt>Source</dt><dd>{e.source_description || <span className="muted">not recorded</span>}</dd>
                      <dt>Collected</dt><dd>{e.collected_at ? new Date(e.collected_at).toLocaleString() : <span className="muted">not recorded</span>}</dd>
                      {e.latest_job && (
                        <>
                          <dt>Parser</dt><dd>{e.latest_job.parser_version}</dd>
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
    </main>
  );
}
