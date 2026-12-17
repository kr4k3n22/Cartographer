"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, type Report, type ReportTemplate } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

export default function ReportsPage() {
  const ws = useWorkspace();
  const router = useRouter();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const list = useQuery({ queryKey: ["reports", ws.id], queryFn: () => api<Report[]>(`/workspaces/${ws.id}/reports`) });
  const create = useMutation({
    mutationFn: (body: { title: string; template: ReportTemplate }) =>
      api<Report>(`/workspaces/${ws.id}/reports`, { method: "POST", body }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["reports", ws.id] });
      router.push(`/w/${ws.id}/reports/${r.id}`);
    },
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    setError("");
    create.mutate({ title: String(f.get("title") ?? ""), template: String(f.get("template")) as ReportTemplate });
  }

  return (
    <main className="pad">
      <h1>Reports</h1>
      <p className="muted" style={{ maxWidth: 900 }}>
        A report is a saved selection: which findings, which map, which template. Its content is read from the
        workspace each time you open or export it, so it always shows the current verification and review state of
        each finding. Exports are Markdown, STIX 2.1, and PDF through the browser&apos;s print dialog. Every export is
        recorded in the audit log.
      </p>
      {list.error && <p className="error">{list.error.message}</p>}
      {list.data?.length === 0 && <p className="muted">No reports yet.</p>}
      {!!list.data?.length && (
        <table className="data">
          <thead><tr><th>Report</th><th>Template</th><th>Findings</th><th>Created</th><th>Updated</th></tr></thead>
          <tbody>
            {list.data.map((r) => (
              <tr key={r.id}>
                <td><Link href={`/w/${ws.id}/reports/${r.id}`}>{r.title}</Link></td>
                <td>{r.template}</td>
                <td className="small">{r.finding_ids.length ? `${r.finding_ids.length} selected` : "All not disproven"}</td>
                <td className="small">{r.created_by_name}, <Time value={r.created_at} /></td>
                <td className="small">{r.updated_at ? <Time value={r.updated_at} /> : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>New report</h2>
      <form className="card stack" style={{ maxWidth: 640 }} onSubmit={submit}>
        <label className="field">Title<input name="title" required maxLength={300} placeholder="Incident summary, week 51" /></label>
        <label className="field">Template
          <select name="template" defaultValue="executive">
            <option value="executive">Executive: summary, counts, findings and affected assets</option>
            <option value="technical">Technical: adds indicators, evidence, adversary paths, hypotheses and detections</option>
          </select>
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <div><button className="primary" disabled={create.isPending}>Create report</button></div>
      </form>
    </main>
  );
}
