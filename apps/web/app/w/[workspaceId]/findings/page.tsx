"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  api, CONFIDENCE_LEVELS, linkCount, parseTechniques, SEVERITIES,
  type ConfidenceLevel, type Finding, type ReviewStatus, type Severity,
} from "@/lib/api";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { ReviewBadge, SeverityBadge, VerificationBadge } from "@/components/investigate/parts";

const REVIEW_TABS: [ReviewStatus | "", string][] = [
  ["", "All"],
  ["draft", "Draft"],
  ["in_review", "In review"],
  ["changes_requested", "Changes requested"],
  ["approved", "Approved"],
];

export default function FindingsPage() {
  const ws = useWorkspace();
  const router = useRouter();
  const qc = useQueryClient();
  const [url, setUrl] = useUrlState(
    { review: "", severity: "", q: "" },
    { review: ["draft", "in_review", "changes_requested", "approved"], severity: SEVERITIES },
  );
  const review = url.review as ReviewStatus | "";
  const severity = url.severity as Severity | "";
  const q = url.q;
  const setReview = (v: ReviewStatus | "") => setUrl({ review: v });
  const setSeverity = (v: Severity | "") => setUrl({ severity: v });
  const setQ = (v: string) => setUrl({ q: v });
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState("");

  const list = useQuery({
    queryKey: ["findings", ws.id, review, severity, q],
    queryFn: () => api<Finding[]>(`/workspaces/${ws.id}/findings`, { query: { review_status: review, severity, q } }),
  });

  const create = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Finding>(`/workspaces/${ws.id}/findings`, { method: "POST", body }),
    onSuccess: (f) => {
      void qc.invalidateQueries({ queryKey: ["findings", ws.id] });
      router.push(`/w/${ws.id}/findings/${f.id}`);
    },
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const techniques = parseTechniques(String(f.get("techniques") ?? ""));
    if (techniques.bad.length) {
      setError(`Not ATT&CK technique IDs: ${techniques.bad.join(", ")}. Use the form T1021 or T1021.001.`);
      return;
    }
    setError("");
    create.mutate({
      title: String(f.get("title") ?? ""),
      summary: String(f.get("summary") ?? ""),
      severity: String(f.get("severity")) as Severity,
      confidence: String(f.get("confidence")) as ConfidenceLevel,
      verification: String(f.get("verification")),
      techniques: techniques.ok,
    });
  }

  return (
    <main className="pad">
      <div className="row" style={{ alignItems: "baseline" }}>
        <h1 className="grow">Findings</h1>
        {ws.canEdit && !creating && <button className="primary" onClick={() => setCreating(true)}>New finding</button>}
      </div>
      <p className="muted" style={{ maxWidth: 900 }}>
        A finding is a written conclusion with the records that back it. It starts as suspected or inferred, and can be
        marked confirmed only after someone other than the author approves it and supporting evidence is linked (or the
        reason there is none is written down).
      </p>

      {creating && (
        <form className="card stack" style={{ maxWidth: 720, marginBottom: 16 }} onSubmit={submit}>
          <label className="field">Title<input name="title" required maxLength={300} autoFocus placeholder="SMB sessions from ws-05 to the file server outside working hours" /></label>
          <label className="field">Summary<textarea name="summary" rows={3} maxLength={20000} placeholder="What you saw and what you think it means." /></label>
          <div className="row">
            <label className="field">Severity
              <select name="severity" defaultValue="medium">{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
            </label>
            <label className="field">Confidence
              <select name="confidence" defaultValue="unknown">{CONFIDENCE_LEVELS.map((c) => <option key={c}>{c}</option>)}</select>
            </label>
            <label className="field">Verification
              <select name="verification" defaultValue="suspected">
                <option>suspected</option><option>inferred</option><option>observed</option><option>unresolved</option>
              </select>
            </label>
            <label className="field grow">ATT&CK techniques<input name="techniques" placeholder="T1021.002" /></label>
          </div>
          {error && <p className="error" role="alert">{error}</p>}
          <div className="row">
            <button className="primary" disabled={create.isPending}>Create finding</button>
            <button type="button" onClick={() => { setCreating(false); setError(""); }}>Cancel</button>
          </div>
        </form>
      )}

      <div className="row" style={{ marginBottom: 10 }}>
        <nav className="tabs" aria-label="Review state" style={{ width: "auto" }}>
          {REVIEW_TABS.map(([v, text]) => (
            <button key={v} type="button" className={review === v ? "active" : ""} aria-pressed={review === v} onClick={() => setReview(v)}>
              {text}
            </button>
          ))}
        </nav>
        <span className="grow" />
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")}>
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input type="search" placeholder="Search titles" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 220 }} />
      </div>

      {list.error && <p className="error">{list.error.message}</p>}
      {list.data?.length === 0 && (
        <p className="muted">{review || severity || q ? "No findings match." : "No findings yet."}</p>
      )}
      {!!list.data?.length && (
        <table className="data">
          <thead>
            <tr>
              <th>Severity</th><th>Finding</th><th>Verification</th><th>Review</th><th>Techniques</th>
              <th title="Supporting evidence links">Evidence</th><th title="Affected assets">Assets</th><th>Owner</th><th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {list.data.map((f) => (
              <tr key={f.id}>
                <td><SeverityBadge value={f.severity} /></td>
                <td style={{ maxWidth: 480 }}><Link href={`/w/${ws.id}/findings/${f.id}`}>{f.title}</Link></td>
                <td><VerificationBadge value={f.verification} /></td>
                <td><ReviewBadge value={f.review_status} /></td>
                <td className="mono small">{f.techniques.join(", ")}</td>
                <td className="mono">{linkCount(f.counts, "evidence", "supporting")}</td>
                <td className="mono">{linkCount(f.counts, "asset")}</td>
                <td className="small">{f.assigned_to_name || <span className="muted">Unassigned</span>}</td>
                <td className="small"><Time value={f.updated_at ?? f.created_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
