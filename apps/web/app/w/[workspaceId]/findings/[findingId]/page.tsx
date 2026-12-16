"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import {
  api, CONFIDENCE_LEVELS, confirmBlockers, FINDING_VERIFICATIONS, parseTechniques, SEVERITIES,
  type Finding, type FindingVerification, type Member,
} from "@/lib/api";
import { useSession } from "@/lib/session";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import {
  History, LinkList, LinkPicker, ReviewBadge, SeverityBadge, useInvalidate, useRemoveLink, VerificationBadge,
} from "@/components/investigate/parts";

const TEXT_FIELDS = [
  ["summary", "Summary"],
  ["description", "Details"],
  ["impact", "Impact"],
  ["remediation", "Remediation"],
] as const;

function Editor({ f, onSaved, onCancel }: { f: Finding; onSaved: (f: Finding) => void; onCancel: () => void }) {
  const ws = useWorkspace();
  const [error, setError] = useState("");
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<Finding>(`/workspaces/${ws.id}/findings/${f.id}`, { method: "PATCH", body: { version: f.version, ...body } }),
    onSuccess: onSaved,
    onError: (e) => setError(e.message),
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    const techniques = parseTechniques(String(d.get("techniques") ?? ""));
    if (techniques.bad.length) return setError(`Not ATT&CK technique IDs: ${techniques.bad.join(", ")}.`);
    save.mutate({
      title: String(d.get("title")),
      severity: String(d.get("severity")),
      confidence: String(d.get("confidence")),
      techniques: techniques.ok,
      ...Object.fromEntries(TEXT_FIELDS.map(([k]) => [k, String(d.get(k) ?? "")])),
    });
  }
  return (
    <form className="stack" onSubmit={submit}>
      <label className="field">Title<input name="title" required maxLength={300} defaultValue={f.title} /></label>
      <div className="row">
        <label className="field">Severity
          <select name="severity" defaultValue={f.severity}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
        </label>
        <label className="field">Confidence
          <select name="confidence" defaultValue={f.confidence}>{CONFIDENCE_LEVELS.map((c) => <option key={c}>{c}</option>)}</select>
        </label>
        <label className="field grow">ATT&CK techniques<input name="techniques" defaultValue={f.techniques.join(", ")} /></label>
      </div>
      {TEXT_FIELDS.map(([k, label]) => (
        <label key={k} className="field">{label}
          <textarea name={k} rows={k === "description" ? 6 : 3} maxLength={20000} defaultValue={f[k]} />
        </label>
      ))}
      {f.review_status === "approved" && (
        <p className="muted small">Saving changes to what this finding says sends it back for review.</p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={save.isPending}>Save</button>
        <button type="button" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

function VerificationBox({ f, onSaved }: { f: Finding; onSaved: (f: Finding) => void }) {
  const ws = useWorkspace();
  const [target, setTarget] = useState<FindingVerification>(f.verification);
  const [exception, setException] = useState(f.evidence_exception);
  const [error, setError] = useState("");
  const blockers = target === "confirmed" && f.verification !== "confirmed"
    ? confirmBlockers({ ...f, evidence_exception: exception })
    : [];
  const needsException = target === "confirmed" && confirmBlockers({ ...f, evidence_exception: "" }).some((b) => b.startsWith("supporting"));
  const save = useMutation({
    mutationFn: () =>
      api<Finding>(`/workspaces/${ws.id}/findings/${f.id}`, {
        method: "PATCH",
        body: { version: f.version, verification: target, ...(needsException ? { evidence_exception: exception } : {}) },
      }),
    onSuccess: (n) => { setError(""); onSaved(n); },
    onError: (e) => setError(e.message),
  });
  return (
    <div className="stack">
      <label className="field">Verification
        <select value={target} disabled={!ws.canEdit} onChange={(e) => setTarget(e.target.value as FindingVerification)}>
          {FINDING_VERIFICATIONS.map((v) => <option key={v}>{v}</option>)}
        </select>
      </label>
      {needsException && (
        <label className="field">Why there is no supporting evidence
          <textarea rows={2} maxLength={5000} value={exception} onChange={(e) => setException(e.target.value)}
            placeholder="For example: verbal report from the site engineer, logged in ticket 4411." />
        </label>
      )}
      {!!blockers.length && (
        <p className="muted small">Before it can be confirmed this finding needs {blockers.join(" and ")}.</p>
      )}
      {f.verification === "confirmed" && target !== "confirmed" && (
        <p className="muted small">Moving off confirmed unlocks editing and sends the finding back for review.</p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      {ws.canEdit && target !== f.verification && (
        <div><button disabled={save.isPending || blockers.length > 0} onClick={() => save.mutate()}>Set to {target}</button></div>
      )}
    </div>
  );
}

function ReviewBox({ f, onSaved }: { f: Finding; onSaved: (f: Finding) => void }) {
  const ws = useWorkspace();
  const me = useSession();
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const moderator = ws.role === "workspace_admin" || ws.role === "lead_analyst";
  const author = f.created_by === me.user.id;
  const act = useMutation({
    mutationFn: (decision: "submit" | "approve" | "request_changes") =>
      api<Finding>(`/workspaces/${ws.id}/findings/${f.id}/review`, { method: "POST", body: { version: f.version, decision, note } }),
    onSuccess: (n) => { setNote(""); setError(""); onSaved(n); },
    onError: (e) => setError(e.message),
  });
  const canSubmit = ws.canEdit && (f.review_status === "draft" || f.review_status === "changes_requested");
  const canDecide = moderator && !author && f.review_status === "in_review";
  return (
    <div className="stack">
      <div className="row small"><ReviewBadge value={f.review_status} />
        {f.reviewed_by_name && f.reviewed_at && <span className="muted">{f.reviewed_by_name}, <Time value={f.reviewed_at} /></span>}
      </div>
      {f.review_note && <p className="small inv-quote">{f.review_note}</p>}
      {canSubmit && <div><button onClick={() => act.mutate("submit")} disabled={act.isPending}>Submit for review</button></div>}
      {canDecide && (
        <>
          <textarea rows={2} maxLength={5000} placeholder="Review note (optional)" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Review note" />
          <div className="row">
            <button className="primary" disabled={act.isPending} onClick={() => act.mutate("approve")}>Approve</button>
            <button disabled={act.isPending || f.verification === "confirmed"} onClick={() => act.mutate("request_changes")}>Request changes</button>
          </div>
        </>
      )}
      {f.review_status === "in_review" && !canDecide && (
        <p className="muted small">
          {author && moderator ? "Another lead analyst or admin must review your own finding." : "Waiting for a lead analyst or admin."}
        </p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  );
}

function Assignee({ f, onSaved }: { f: Finding; onSaved: (f: Finding) => void }) {
  const ws = useWorkspace();
  const members = useQuery({ queryKey: ["members", ws.id], queryFn: () => api<Member[]>(`/workspaces/${ws.id}/members`) });
  const save = useMutation({
    mutationFn: (id: string) =>
      api<Finding>(`/workspaces/${ws.id}/findings/${f.id}`, {
        method: "PATCH",
        body: id ? { version: f.version, assigned_to: id } : { version: f.version, unassign: true },
      }),
    onSuccess: onSaved,
  });
  return (
    <label className="field">Owner
      <select value={f.assigned_to ?? ""} disabled={!ws.canEdit || save.isPending} onChange={(e) => save.mutate(e.target.value)}>
        <option value="">Unassigned</option>
        {(members.data ?? []).filter((m) => !m.is_service && m.role !== "reviewer").map((m) => (
          <option key={m.user_id} value={m.user_id}>{m.display_name || m.username}</option>
        ))}
      </select>
    </label>
  );
}

export default function FindingPage() {
  const ws = useWorkspace();
  const me = useSession();
  const router = useRouter();
  const { findingId } = useParams<{ findingId: string }>();
  const invalidate = useInvalidate();
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const q = useQuery({
    queryKey: ["finding", ws.id, findingId],
    queryFn: () => api<Finding>(`/workspaces/${ws.id}/findings/${findingId}`),
  });
  const refresh = () => { void q.refetch(); invalidate("findings"); };
  const saved = () => { setEditing(false); refresh(); };
  const unlink = useRemoveLink(refresh);
  const del = useMutation({
    mutationFn: () => api(`/workspaces/${ws.id}/findings/${findingId}`, { method: "DELETE" }),
    onSuccess: () => { invalidate("-findings"); router.push(`/w/${ws.id}/findings`); },
    onError: (e) => setError(e.message),
  });

  if (q.error) return <main className="pad"><p className="error">{q.error.message}</p></main>;
  const f = q.data;
  if (!f) return <main className="pad"><p className="muted">Loading…</p></main>;
  const moderator = ws.role === "workspace_admin" || ws.role === "lead_analyst";
  const locked = f.verification === "confirmed";

  return (
    <main className="pad inv-detail">
      <div className="inv-main">
        <p className="small muted"><Link href={`/w/${ws.id}/findings`}>Findings</Link></p>
        {editing ? (
          <Editor f={f} onSaved={saved} onCancel={() => setEditing(false)} />
        ) : (
          <>
            <div className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}>
              <h1 className="grow" style={{ marginTop: 0 }}>{f.title}</h1>
              {ws.canEdit && (
                <button disabled={locked} title={locked ? "Change the verification of a confirmed finding before editing it." : undefined}
                  onClick={() => setEditing(true)}>Edit</button>
              )}
            </div>
            <div className="row small" style={{ marginBottom: 14 }}>
              <SeverityBadge value={f.severity} /><VerificationBadge value={f.verification} />
              <span className="badge">confidence {f.confidence}</span>
              {f.techniques.map((t) => <span key={t} className="badge mono">{t}</span>)}
              <span className="muted">by {f.created_by_name}, <Time value={f.created_at} /></span>
              <Link href={`/w/${ws.id}/graph?n=${encodeURIComponent(`finding:${f.id}`)}`}>Open in graph</Link>
            </div>
            {TEXT_FIELDS.map(([k, label]) => f[k] && (
              <section key={k} className="inv-text">
                <h3>{label}</h3>
                <p>{f[k]}</p>
              </section>
            ))}
            {!f.summary && !f.description && <p className="muted">No write-up yet.</p>}
            {f.evidence_exception && (
              <section className="inv-text"><h3>No supporting evidence, because</h3><p>{f.evidence_exception}</p></section>
            )}
          </>
        )}

        <div className="row" style={{ marginTop: 24, alignItems: "baseline" }}>
          <h2 className="grow" style={{ margin: 0 }}>Linked records</h2>
          {ws.canEdit && <LinkPicker sourceType="finding" sourceId={f.id} onLinked={refresh} />}
        </div>
        <LinkList links={f.links} canEdit={ws.canEdit} onRemove={unlink.remove} removing={unlink.pending} />
        {unlink.error && <p className="error" role="alert">{unlink.error}</p>}
      </div>

      <aside className="inv-side">
        <section><h4>Status</h4><VerificationBox key={`${f.id}-${f.version}`} f={f} onSaved={saved} /></section>
        <section><h4>Review</h4><ReviewBox f={f} onSaved={saved} /></section>
        <section><Assignee f={f} onSaved={saved} /></section>
        <section><h4>History</h4><History objectId={f.id} /></section>
        {ws.canEdit && (f.created_by === me.user.id || moderator) && (
          <section>
            {confirmDelete ? (
              <div className="row">
                <button className="danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete for good</button>
                <button onClick={() => setConfirmDelete(false)}>Keep</button>
              </div>
            ) : (
              <button className="danger" disabled={locked}
                title={locked ? "A confirmed finding cannot be deleted." : undefined}
                onClick={() => setConfirmDelete(true)}>Delete finding</button>
            )}
            {error && <p className="error" role="alert">{error}</p>}
          </section>
        )}
      </aside>
    </main>
  );
}
