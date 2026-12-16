"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, CONFIDENCE_LEVELS, parseTechniques, type Finding, type Hypothesis } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import {
  History, HypothesisStatusBadge, LinkList, LinkPicker, useInvalidate, useRemoveLink,
} from "@/components/investigate/parts";

const OUTCOMES = ["open", "supported", "refuted", "inconclusive"] as const;

export default function HypothesisPage() {
  const ws = useWorkspace();
  const router = useRouter();
  const { hypothesisId } = useParams<{ hypothesisId: string }>();
  const invalidate = useInvalidate();
  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState("");
  const base = `/workspaces/${ws.id}/hypotheses/${hypothesisId}`;
  const q = useQuery({ queryKey: ["hypothesis", ws.id, hypothesisId], queryFn: () => api<Hypothesis>(base) });
  const refresh = () => { void q.refetch(); invalidate("hypotheses"); };
  const unlink = useRemoveLink(refresh);
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Hypothesis>(base, { method: "PATCH", body: { version: q.data?.version, ...body } }),
    onSuccess: () => { setEditing(false); setError(""); refresh(); },
    onError: (e) => setError(e.message),
  });
  const convert = useMutation({
    mutationFn: () => api<Finding>(`${base}/convert`, { method: "POST" }),
    onSuccess: (f) => { invalidate("hypotheses", "findings"); router.push(`/w/${ws.id}/findings/${f.id}`); },
    onError: (e) => setError(e.message),
  });
  const del = useMutation({
    mutationFn: () => api(base, { method: "DELETE" }),
    onSuccess: () => { invalidate("-hypotheses"); router.push(`/w/${ws.id}/hypotheses`); },
    onError: (e) => setError(e.message),
  });

  if (q.error) return <main className="pad"><p className="error">{q.error.message}</p></main>;
  const h = q.data;
  if (!h) return <main className="pad"><p className="muted">Loading…</p></main>;
  const moderator = ws.role === "workspace_admin" || ws.role === "lead_analyst";
  const closed = h.status === "converted";

  function submitEdit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    const techniques = parseTechniques(String(d.get("techniques") ?? ""));
    if (techniques.bad.length) return setError(`Not ATT&CK technique IDs: ${techniques.bad.join(", ")}.`);
    save.mutate({
      statement: String(d.get("statement")),
      confidence: String(d.get("confidence")),
      needed_collection: String(d.get("needed_collection") ?? ""),
      techniques: techniques.ok,
    });
  }

  function submitOutcome(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    save.mutate({ status: String(d.get("status")), conclusion: String(d.get("conclusion") ?? "") });
  }

  return (
    <main className="pad inv-detail">
      <div className="inv-main">
        <p className="small muted"><Link href={`/w/${ws.id}/hypotheses`}>Hypotheses</Link></p>
        {editing ? (
          <form className="stack" onSubmit={submitEdit}>
            <label className="field">Statement<textarea name="statement" required rows={3} maxLength={5000} defaultValue={h.statement} /></label>
            <div className="row">
              <label className="field">Confidence
                <select name="confidence" defaultValue={h.confidence}>{CONFIDENCE_LEVELS.map((c) => <option key={c}>{c}</option>)}</select>
              </label>
              <label className="field grow">ATT&CK techniques<input name="techniques" defaultValue={h.techniques.join(", ")} /></label>
            </div>
            <label className="field">Collection still needed<textarea name="needed_collection" rows={3} maxLength={5000} defaultValue={h.needed_collection} /></label>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row">
              <button className="primary" disabled={save.isPending}>Save</button>
              <button type="button" onClick={() => setEditing(false)}>Cancel</button>
            </div>
          </form>
        ) : (
          <>
            <div className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}>
              <h1 className="grow" style={{ marginTop: 0 }}>{h.statement}</h1>
              {ws.canEdit && !closed && <button onClick={() => setEditing(true)}>Edit</button>}
            </div>
            <div className="row small" style={{ marginBottom: 14 }}>
              <HypothesisStatusBadge value={h.status} />
              <span className="badge">confidence {h.confidence}</span>
              {h.techniques.map((t) => <span key={t} className="badge mono">{t}</span>)}
              <span className="muted">by {h.created_by_name}, <Time value={h.created_at} /></span>
            </div>
            {h.converted_finding_id && (
              <p className="small">Became <Link href={`/w/${ws.id}/findings/${h.converted_finding_id}`}>a finding</Link>.</p>
            )}
            {h.needed_collection && (
              <section className="inv-text"><h3>Collection still needed</h3><p>{h.needed_collection}</p></section>
            )}
            {h.conclusion && <section className="inv-text"><h3>Conclusion</h3><p>{h.conclusion}</p></section>}
          </>
        )}

        <div className="row" style={{ marginTop: 24, alignItems: "baseline" }}>
          <h2 className="grow" style={{ margin: 0 }}>For and against</h2>
          {ws.canEdit && !closed && <LinkPicker sourceType="hypothesis" sourceId={h.id} onLinked={refresh} />}
        </div>
        <LinkList links={h.links} canEdit={ws.canEdit && !closed} onRemove={unlink.remove} removing={unlink.pending} />
        {unlink.error && <p className="error" role="alert">{unlink.error}</p>}
      </div>

      <aside className="inv-side">
        {!closed && ws.canEdit && (
          <section>
            <h4>Outcome</h4>
            <form className="stack" onSubmit={submitOutcome} key={h.version}>
              <select name="status" defaultValue={h.status} aria-label="Outcome">
                {OUTCOMES.map((o) => <option key={o}>{o}</option>)}
              </select>
              <textarea name="conclusion" rows={3} maxLength={5000} defaultValue={h.conclusion} placeholder="What the evidence showed" aria-label="Conclusion" />
              <div><button disabled={save.isPending}>Save outcome</button></div>
            </form>
          </section>
        )}
        {!closed && moderator && (
          <section>
            <h4>Finding</h4>
            <p className="muted small">Creates a draft finding marked inferred, with these links. It still goes through review.</p>
            <button disabled={convert.isPending} onClick={() => convert.mutate()}>Turn into a finding</button>
          </section>
        )}
        {error && !editing && <p className="error" role="alert">{error}</p>}
        <section><h4>History</h4><History objectId={h.id} /></section>
        {ws.canEdit && !closed && (
          <section>
            {confirmDelete ? (
              <div className="row">
                <button className="danger" disabled={del.isPending} onClick={() => del.mutate()}>Delete for good</button>
                <button onClick={() => setConfirmDelete(false)}>Keep</button>
              </div>
            ) : (
              <button className="danger" onClick={() => setConfirmDelete(true)}>Delete hypothesis</button>
            )}
          </section>
        )}
      </aside>
    </main>
  );
}
