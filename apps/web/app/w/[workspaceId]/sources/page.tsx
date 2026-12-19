"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import {
  api,
  formatBytes,
  forwarderExamples,
  INGEST_KIND_LABEL,
  type Evidence,
  type IngestKind,
  type IngestSource,
  type IngestSourceToken,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { MapFromEvidence } from "@/components/MapFromEvidence";

const BATCH_COUNTS: [string, string][] = [
  ["conversations", "connections"],
  ["protocol_events", "protocol events"],
  ["endpoint_events", "endpoint events"],
  ["observations", "host proposals"],
];


function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" onClick={() => void navigator.clipboard?.writeText(text).then(() => setDone(true))}>
      {done ? "Copied" : "Copy"}
    </button>
  );
}

function TokenPanel({ issued, onClose }: { issued: IngestSourceToken; onClose: () => void }) {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const examples = forwarderExamples(issued.source.kind, origin, issued.token);
  return (
    <section className="card stack" aria-label="New token" style={{ marginTop: 12 }}>
      <h2 style={{ margin: 0 }}>Token for {issued.source.name}</h2>
      <p>
        This is the only time the token is shown. Cartographer keeps a hash of it, so it cannot be shown again. If it
        is lost, replace it.
      </p>
      <div className="row">
        <code className="mono" style={{ wordBreak: "break-all" }}>{issued.token}</code>
        <CopyButton text={issued.token} />
      </div>
      <p className="small muted">
        Forwarders send batches with <code>POST /api/v1/ingest</code> and <code>Authorization: Bearer</code> this
        token. A batch is newline-delimited JSON or a JSON array, optionally gzip-compressed, up to 8 MiB. Each batch
        is kept as evidence and parsed like an uploaded file. The examples below use this page&apos;s address; change
        it if forwarders reach Cartographer by another name.
      </p>
      {examples.map((x) => (
        <div key={x.title} className="stack">
          <div className="row">
            <strong>{x.title}</strong> <span className="small muted">{x.file}</span>
            <CopyButton text={x.text} />
          </div>
          <pre className="mono small" style={{ overflowX: "auto", margin: 0 }}>{x.text}</pre>
        </div>
      ))}
      <div><button type="button" onClick={onClose}>Done</button></div>
    </section>
  );
}

function Batches({ base, source }: { base: string; source: IngestSource }) {
  const batches = useQuery({
    queryKey: ["evidence", base, "live", source.id],
    queryFn: () => api<Evidence[]>(`${base}/evidence`, { query: { ingest_source_id: source.id, limit: 20 } }),
  });
  if (batches.error) return <p className="error">{batches.error.message}</p>;
  if (!batches.data) return <p className="muted small">Loading batches…</p>;
  if (batches.data.length === 0) return <p className="muted small">No batches received yet.</p>;
  return (
    <table className="data small" style={{ marginTop: 4 }}>
      <thead><tr><th>Received</th><th>Size</th><th>Parse</th><th>Records</th><th>Notes</th></tr></thead>
      <tbody>
        {batches.data.map((b) => {
          const job = b.latest_job;
          const stats = job?.stats ?? {};
          const counted = BATCH_COUNTS.map(([k, text]) => {
            const n = stats[k];
            return typeof n === "number" && n > 0 ? `${n.toLocaleString()} ${text}` : "";
          })
            .filter(Boolean)
            .join(", ");
          return (
            <tr key={b.id}>
              <td><Time value={b.uploaded_at} /></td>
              <td>{formatBytes(b.size_bytes)}</td>
              <td>{job?.status ?? "not parsed"}</td>
              <td>{counted}</td>
              <td>{job?.error || job?.warnings.join(" ")}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export default function LiveSourcesPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [error, setError] = useState("");
  const [issued, setIssued] = useState<IngestSourceToken | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [mapFrom, setMapFrom] = useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = useState<string | null>(null);
  const sources = useQuery({
    queryKey: ["ingest-sources", ws.id],
    queryFn: () => api<IngestSource[]>(`${base}/ingest-sources`),
    refetchInterval: 15000,
  });
  const done = () => qc.invalidateQueries({ queryKey: ["ingest-sources", ws.id] });
  const create = useMutation({
    mutationFn: (body: { name: string; kind: IngestKind; description: string }) =>
      api<IngestSourceToken>(`${base}/ingest-sources`, { method: "POST", body }),
    onSuccess: (r) => { setIssued(r); setError(""); void done(); },
    onError: (e) => setError(e.message),
  });
  const replaceToken = useMutation({
    mutationFn: (id: string) => api<IngestSourceToken>(`${base}/ingest-sources/${id}/token`, { method: "POST" }),
    onSuccess: (r) => { setIssued(r); setError(""); void done(); },
    onError: (e) => setError(e.message),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api<IngestSource>(`${base}/ingest-sources/${id}/revoke`, { method: "POST" }),
    onSuccess: () => { setConfirmRevoke(null); setError(""); void done(); },
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    create.mutate({
      name: String(f.get("name")).trim(),
      kind: f.get("kind") as IngestKind,
      description: String(f.get("description") ?? "").trim(),
    });
    event.currentTarget.reset();
  }

  return (
    <main className="pad">
      <h1>Live sources</h1>
      <p className="muted">
        Zeek sensors and Windows hosts running Sysmon can push their logs here as they are written. Each source has
        its own token and its own service account, and every batch it sends is stored as evidence with a hash.
        Connections and DNS lookups appear on the Traffic tab; hosts they reveal go to the Review tab like any other
        import, and a host already proposed by the same source is not proposed again.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      {issued && <TokenPanel issued={issued} onClose={() => setIssued(null)} />}

      <table className="data" style={{ marginTop: 12 }}>
        <thead>
          <tr>
            <th>Name</th><th>Sends</th><th>Token</th><th>Status</th><th>Last batch</th><th>Batches</th><th>Received</th>
            <th>Parsing</th><th />
          </tr>
        </thead>
        <tbody>
          {sources.data?.length === 0 && (
            <tr><td colSpan={9} className="muted">No live sources yet.{ws.canManage ? " Add one below." : ""}</td></tr>
          )}
          {sources.data?.map((s) => (
            <tr key={s.id}>
              <td>
                <button className="link" onClick={() => setOpen(open === s.id ? null : s.id)} aria-expanded={open === s.id}>
                  {s.name}
                </button>
                {s.description && <div className="small muted">{s.description}</div>}
                {open === s.id && <Batches base={base} source={s} />}
                {mapFrom === s.id && (
                  <div className="card" style={{ marginTop: 8 }}>
                    <MapFromEvidence
                      workspaceId={ws.id}
                      sourceId={s.id}
                      defaultName={s.name}
                      onCancel={() => setMapFrom(null)}
                    />
                  </div>
                )}
              </td>
              <td>{INGEST_KIND_LABEL[s.kind]}</td>
              <td className="mono small">{s.token_prefix}…</td>
              <td>{s.revoked_at ? <span className="badge">revoked <Time value={s.revoked_at} /></span> : "active"}</td>
              <td className="small">{s.last_seen_at ? <Time value={s.last_seen_at} /> : <span className="muted">never</span>}</td>
              <td>{s.batches.toLocaleString()}</td>
              <td>{formatBytes(s.bytes_received)}</td>
              <td className="small">
                {s.pending_jobs > 0 && <div>{s.pending_jobs} waiting</div>}
                {s.failed_jobs > 0 ? (
                  <div className="error">{s.failed_jobs} failed{s.last_error ? `: ${s.last_error}` : ""}</div>
                ) : (
                  s.pending_jobs === 0 && <span className="muted">up to date</span>
                )}
              </td>
              <td className="small">
                <div className="row">
                  {s.batches > 0 && <Link href={`/w/${ws.id}/traffic?source=${s.id}`}>Traffic</Link>}
                  {s.batches > 0 && ws.canEdit && (
                    <button type="button" onClick={() => setMapFrom(mapFrom === s.id ? null : s.id)}>Map it</button>
                  )}
                  {ws.canManage && !s.revoked_at && (
                    <>
                      <button type="button" onClick={() => replaceToken.mutate(s.id)} disabled={replaceToken.isPending}>
                        Replace token
                      </button>
                      {confirmRevoke === s.id ? (
                        <>
                          <button type="button" className="danger" onClick={() => revoke.mutate(s.id)}>Confirm revoke</button>
                          <button type="button" onClick={() => setConfirmRevoke(null)}>Cancel</button>
                        </>
                      ) : (
                        <button type="button" className="danger" onClick={() => setConfirmRevoke(s.id)}>Revoke</button>
                      )}
                    </>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {ws.canManage ? (
        <>
          <h2>Add a live source</h2>
          <form className="row" onSubmit={submit} aria-label="Add a live source">
            <label className="field">Name
              <input name="name" required maxLength={200} placeholder="Plant Zeek sensor" />
            </label>
            <label className="field">Sends
              <select name="kind" defaultValue="zeek">
                <option value="zeek">{INGEST_KIND_LABEL.zeek}</option>
                <option value="sysmon">{INGEST_KIND_LABEL.sysmon}</option>
              </select>
            </label>
            <label className="field">Description
              <input name="description" maxLength={2000} placeholder="Where it runs, who looks after it" />
            </label>
            <button className="primary" disabled={create.isPending}>Create and show token</button>
          </form>
          <p className="small muted">
            Revoking a source rejects its token straight away and deactivates its service account. Batches already
            received stay as evidence.
          </p>
        </>
      ) : (
        <p className="small muted">Workspace administrators add, re-key and revoke live sources.</p>
      )}
    </main>
  );
}
