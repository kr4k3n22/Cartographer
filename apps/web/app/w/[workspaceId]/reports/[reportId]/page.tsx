"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileDown, Printer } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useMemo, useRef, useState } from "react";
import {
  api,
  type AdversaryPath, type Annotation, type Finding, type MapDetail, type MapInfo, type Report,
  type ReportContent, type ReportTemplate,
} from "@/lib/api";
import { buildFigure } from "@/lib/mapFigure";
import { ESTABLISHED, fileStem, leadCount, paragraphs, severityLine } from "@/lib/reports";
import { useWorkspace } from "@/lib/workspace";
import { download, MapFigure, pngBlob, svgText } from "@/components/MapFigure";
import { ReviewBadge, SeverityBadge, VerificationBadge } from "@/components/investigate/parts";
import { Time } from "@/components/Time";

type Draft = {
  title: string;
  template: ReportTemplate;
  summary: string;
  recommendations: string;
  days: number;
  map_id: string;
  finding_ids: string[];
};

function draftOf(r: Report): Draft {
  return {
    title: r.title,
    template: r.template,
    summary: r.summary,
    recommendations: r.recommendations,
    days: r.days,
    map_id: r.map_id ?? "",
    finding_ids: r.finding_ids,
  };
}

function Paras({ text }: { text: string }) {
  return <>{paragraphs(text).map((p, i) => <p key={i} className="rep-para">{p}</p>)}</>;
}

export default function ReportPage() {
  const ws = useWorkspace();
  const { reportId } = useParams<{ reportId: string }>();
  const router = useRouter();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const one = `${base}/reports/${reportId}`;
  const report = useQuery({ queryKey: ["report", reportId], queryFn: () => api<Report>(one) });
  const content = useQuery({ queryKey: ["report-content", reportId], queryFn: () => api<ReportContent>(`${one}/content`) });
  const findings = useQuery({ queryKey: ["findings", ws.id, "all"], queryFn: () => api<Finding[]>(`${base}/findings`) });
  const maps = useQuery({ queryKey: ["maps", ws.id], queryFn: () => api<MapInfo[]>(`${base}/maps`) });
  const mapId = content.data?.report.map_id ?? null;
  const detail = useQuery({
    queryKey: ["map", ws.id, mapId],
    queryFn: () => api<MapDetail>(`${base}/maps/${mapId}`),
    enabled: !!mapId,
  });
  const annotations = useQuery({
    queryKey: ["annotations", ws.id, mapId],
    queryFn: () => api<Annotation[]>(`${base}/maps/${mapId}/annotations`),
    enabled: !!mapId,
  });
  const paths = useQuery({
    queryKey: ["paths", ws.id],
    queryFn: () => api<AdversaryPath[]>(`${base}/paths`),
    enabled: !!mapId,
  });

  // Unsaved edits; null means the form shows the saved report.
  const [edits, setDraft] = useState<Draft | null>(null);
  const draft = edits ?? (report.data ? draftOf(report.data) : null);
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [figureError, setFigureError] = useState("");

  const save = useMutation({
    mutationFn: (d: Draft) =>
      api<Report>(one, {
        method: "PATCH",
        body: {
          version: report.data?.version,
          title: d.title,
          template: d.template,
          summary: d.summary,
          recommendations: d.recommendations,
          days: d.days,
          finding_ids: d.finding_ids,
          ...(d.map_id ? { map_id: d.map_id } : { clear_map: true }),
        },
      }),
    onSuccess: (r) => {
      setError("");
      qc.setQueryData(["report", reportId], r);
      setDraft(null);
      void qc.invalidateQueries({ queryKey: ["report-content", reportId] });
      void qc.invalidateQueries({ queryKey: ["reports", ws.id] });
    },
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api<void>(one, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["reports", ws.id] });
      router.push(`/w/${ws.id}/reports`);
    },
    onError: (e) => setError(e.message),
  });

  const c = content.data;
  const figure = useMemo(() => {
    if (!detail.data || !c) return null;
    return buildFigure(detail.data, annotations.data ?? [], paths.data ?? [], new Set(c.assets.map((a) => a.id)));
  }, [detail.data, annotations.data, paths.data, c]);
  const svgRef = useRef<SVGSVGElement>(null);
  const dirty = !!draft && !!report.data && JSON.stringify(draft) !== JSON.stringify(draftOf(report.data));
  const technical = c?.report.template === "technical";
  const exportUrl = (format: string) => `/api/v1${one}/export?format=${format}`;
  const stem = fileStem(report.data?.title ?? "report");

  async function savePng() {
    if (!svgRef.current) return;
    try {
      setFigureError("");
      download(await pngBlob(svgRef.current), `${stem}-map.png`);
    } catch (e) {
      setFigureError(e instanceof Error ? e.message : "PNG export failed.");
    }
  }

  if (report.error) return <main className="pad"><p className="error">{report.error.message}</p></main>;
  if (!report.data || !draft) return <main className="pad"><p className="muted">Loading…</p></main>;
  const set = (patch: Partial<Draft>) => setDraft({ ...draft, ...patch });
  const picked = new Set(draft.finding_ids);

  return (
    <main className="pad rep-layout">
      <aside className="rep-editor no-print">
        <p className="small"><Link href={`/w/${ws.id}/reports`}>Reports</Link></p>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(draft);
          }}
        >
          <label className="field">Title
            <input value={draft.title} maxLength={300} required disabled={!ws.canEdit} onChange={(e) => set({ title: e.target.value })} />
          </label>
          <div className="rep-pair">
            <label className="field">Template
              <select value={draft.template} disabled={!ws.canEdit} onChange={(e) => set({ template: e.target.value as ReportTemplate })}>
                <option value="executive">Executive</option>
                <option value="technical">Technical</option>
              </select>
            </label>
            <label className="field">Detections window (days)
              <input type="number" min={1} max={92} value={draft.days} disabled={!ws.canEdit}
                onChange={(e) => set({ days: Math.min(92, Math.max(1, Number(e.target.value) || 1)) })} />
            </label>
          </div>
          <label className="field">Map figure
            <select value={draft.map_id} disabled={!ws.canEdit} onChange={(e) => set({ map_id: e.target.value })}>
              <option value="">No map</option>
              {maps.data?.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
            </select>
          </label>
          <label className="field">Summary
            <textarea rows={5} maxLength={20000} value={draft.summary} disabled={!ws.canEdit} onChange={(e) => set({ summary: e.target.value })} />
          </label>
          <label className="field">Recommendations
            <textarea rows={4} maxLength={20000} value={draft.recommendations} disabled={!ws.canEdit}
              onChange={(e) => set({ recommendations: e.target.value })} />
          </label>
          <fieldset className="rep-findings">
            <legend>Findings {draft.finding_ids.length ? `(${draft.finding_ids.length} selected)` : "(none selected: all not disproven)"}</legend>
            {findings.data?.length === 0 && <p className="muted small">No findings in this workspace.</p>}
            {findings.data?.map((f) => (
              <label key={f.id} className="rep-pick">
                <input
                  type="checkbox"
                  checked={picked.has(f.id)}
                  disabled={!ws.canEdit}
                  onChange={(e) =>
                    set({ finding_ids: e.target.checked ? [...draft.finding_ids, f.id] : draft.finding_ids.filter((id) => id !== f.id) })
                  }
                />
                <span className="rep-pick-title">{f.title}</span>
                <span className="rep-pick-meta"><SeverityBadge value={f.severity} /> <VerificationBadge value={f.verification} /></span>
              </label>
            ))}
          </fieldset>
          {error && <p className="error" role="alert">{error}</p>}
          {ws.canEdit && (
            <div className="row">
              <button className="primary" disabled={!dirty || save.isPending}>{save.isPending ? "Saving…" : "Save"}</button>
              {dirty && <button type="button" className="ghost" onClick={() => setDraft(null)}>Discard changes</button>}
              <span style={{ flex: 1 }} />
              {confirmDelete ? (
                <>
                  <button type="button" className="danger" onClick={() => remove.mutate()}>Delete report</button>
                  <button type="button" className="ghost" onClick={() => setConfirmDelete(false)}>Keep</button>
                </>
              ) : (
                <button type="button" className="ghost" onClick={() => setConfirmDelete(true)}>Delete</button>
              )}
            </div>
          )}
          {dirty && <p className="muted small">The preview and exports show the saved report. Save to update them.</p>}
        </form>
      </aside>

      <section className="rep-main">
        <div className="rep-toolbar no-print">
          <button type="button" onClick={() => window.print()} disabled={!c}><Printer size={14} /> Print or save as PDF</button>
          <a className="button-link" href={exportUrl("markdown")} download={`${stem}.md`}><FileDown size={14} /> Markdown</a>
          <a className="button-link" href={exportUrl("stix")} download={`${stem}.json`}><FileDown size={14} /> STIX 2.1</a>
          {figure && (
            <>
              <button type="button" onClick={() => svgRef.current && download(new Blob([svgText(svgRef.current)], { type: "image/svg+xml" }), `${stem}-map.svg`)}>
                <Download size={14} /> Map SVG
              </button>
              <button type="button" onClick={() => void savePng()}><Download size={14} /> Map PNG</button>
            </>
          )}
          {figureError && <span className="error small" role="alert">{figureError}</span>}
        </div>
        {content.error && <p className="error">{content.error.message}</p>}
        {c && (
          <article className="rep-doc" aria-label="Report preview">
            {c.workspace.handling_marking && <p className="rep-marking">{c.workspace.handling_marking}</p>}
            <h1 className="rep-title">{c.report.title}</h1>
            <p className="rep-sub">
              {c.workspace.name}{c.workspace.organization ? `, ${c.workspace.organization}` : ""}. {c.report.template === "technical" ? "Technical" : "Executive"} report,{" "}
              {c.report.scope}. Generated <Time value={c.generated_at} />.
            </p>
            <p className="rep-note">
              Findings keep their verification state. Only confirmed or observed findings are established; suspected,
              inferred and unresolved findings are leads that need more work.
            </p>

            <dl className="rep-glance">
              <div><dt>Findings</dt><dd>{c.counts.findings}</dd></div>
              <div><dt>Approved in review</dt><dd>{c.counts.approved}</dd></div>
              <div><dt>Still leads</dt><dd>{leadCount(c.counts.by_verification)}</dd></div>
              <div><dt>Assets named</dt><dd>{c.counts.assets}</dd></div>
              <div className="wide"><dt>By severity</dt><dd className="small">{severityLine(c.counts.by_severity)}</dd></div>
            </dl>

            {c.report.summary.trim() && (<><h2>Summary</h2><Paras text={c.report.summary} /></>)}

            {mapId && (
              <figure className="rep-figure">
                {figure ? (
                  <MapFigure
                    ref={svgRef}
                    figure={figure}
                    title={`Map: ${detail.data?.map.name ?? ""}`}
                    caption={`${detail.data?.map.name ?? ""}${figure.offMap ? `. ${figure.offMap} path hop${figure.offMap === 1 ? "" : "s"} involve assets not on this map.` : ""}`}
                  />
                ) : (
                  <p className="muted">{detail.error ? detail.error.message : "Loading map…"}</p>
                )}
                {figure && <figcaption className="small muted">Map {detail.data?.map.name}. Red outlines mark assets named in this report&apos;s findings. Drawings and paths are analyst assertions.</figcaption>}
              </figure>
            )}

            <h2>Findings</h2>
            {c.findings.length === 0 && <p className="muted">No findings in scope.</p>}
            {c.findings.map((f, n) => (
              <section key={f.id} className={`rep-finding ${ESTABLISHED.has(f.verification) ? "" : "lead"}`}>
                <h3>{n + 1}. {f.title}</h3>
                <p className="rep-badges">
                  <SeverityBadge value={f.severity} /> <VerificationBadge value={f.verification} /> <ReviewBadge value={f.review_status} />
                  <span className="small muted">
                    Confidence {f.confidence}
                    {f.reviewed_by && <>. Reviewed by {f.reviewed_by}{f.reviewed_at && <>, <Time value={f.reviewed_at} /></>}</>}
                  </span>
                </p>
                {f.summary && <Paras text={f.summary} />}
                {technical && f.description && <Paras text={f.description} />}
                {f.impact && <p className="rep-para"><b>Impact.</b> {f.impact}</p>}
                {f.remediation && <p className="rep-para"><b>Remediation.</b> {f.remediation}</p>}
                {(f.techniques.length > 0 || f.assets.length > 0) && (
                  <dl className="rep-facts">
                    {f.techniques.length > 0 && (
                      <><dt>ATT&CK</dt><dd>{f.techniques.map((t) => `${t.id}${t.name ? ` ${t.name}` : ""}`).join(", ")}</dd></>
                    )}
                    {f.assets.length > 0 && <><dt>Assets</dt><dd>{f.assets.map((a) => `${a.name} (${a.role})`).join(", ")}</dd></>}
                    {technical && f.indicators.length > 0 && (
                      <><dt>Indicators</dt><dd className="mono">{f.indicators.map((i) => `${i.type} ${i.value}`).join(", ")}</dd></>
                    )}
                    {technical && f.evidence.length > 0 && (
                      <><dt>Evidence</dt><dd>{f.evidence.map((e) => <div key={e.id}>{e.filename} <span className="mono muted">{e.sha256.slice(0, 16)}…</span></div>)}</dd></>
                    )}
                    {technical && !f.evidence.length && f.evidence_exception && <><dt>No evidence</dt><dd>{f.evidence_exception}</dd></>}
                  </dl>
                )}
              </section>
            ))}

            {c.techniques.length > 0 && (
              <>
                <h2>ATT&CK techniques</h2>
                <table className="data rep-table">
                  <thead><tr><th>ID</th><th>Name</th><th>Findings</th></tr></thead>
                  <tbody>
                    {c.techniques.map((t) => (
                      <tr key={t.id}>
                        <td className="mono">{t.id}</td>
                        <td>{t.name || <span className="muted">Name not loaded</span>}</td>
                        <td>{c.findings.filter((f) => f.techniques.some((x) => x.id === t.id)).length}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}

            {technical && c.indicators.length > 0 && (
              <>
                <h2>Indicators</h2>
                <table className="data rep-table">
                  <thead><tr><th>Type</th><th>Value</th><th>Disposition</th><th>Source</th></tr></thead>
                  <tbody>
                    {c.indicators.map((i) => (
                      <tr key={i.id}><td>{i.type}</td><td className="mono rep-break">{i.value}</td><td>{i.disposition}</td><td className="small">{i.source}</td></tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}

            {technical && c.paths.length > 0 && (
              <>
                <h2>Adversary paths</h2>
                <p className="small muted">Paths are analyst assertions. Each hop keeps its own verification.</p>
                {c.paths.map((p) => (
                  <div key={p.id} className="rep-path">
                    <h3>{p.name} <span className="badge assert">{p.status}</span></h3>
                    <ol>
                      {p.hops.map((h) => (
                        <li key={h.seq}>
                          {h.source} to {h.target}
                          {h.technique && <span className="mono">, {h.technique}</span>}, {h.verification}
                          {h.occurred_at && <>, <Time value={h.occurred_at} /></>}
                        </li>
                      ))}
                    </ol>
                  </div>
                ))}
              </>
            )}

            {technical && c.hypotheses.length > 0 && (
              <>
                <h2>Open hypotheses</h2>
                <ul className="rep-list">
                  {c.hypotheses.map((h) => (
                    <li key={h.id}>{h.statement} <span className="small muted">({h.status}{h.needed_collection ? `; needs ${h.needed_collection}` : ""})</span></li>
                  ))}
                </ul>
              </>
            )}

            {technical && c.detections.length > 0 && (
              <>
                <h2>Detection matches</h2>
                <p className="small muted">
                  Rule matches between <Time value={c.window.start} /> and <Time value={c.window.end} />. Matches are leads, not verdicts.
                </p>
                <table className="data rep-table">
                  <thead><tr><th>Rule</th><th>Matches</th></tr></thead>
                  <tbody>{c.detections.map((d) => <tr key={d.rule}><td>{d.title}</td><td>{d.matches}</td></tr>)}</tbody>
                </table>
              </>
            )}

            {c.report.recommendations.trim() && (<><h2>Recommendations</h2><Paras text={c.report.recommendations} /></>)}
            <p className="rep-foot">Produced with Cartographer. MITRE ATT&CK is a registered trademark of The MITRE Corporation.</p>
          </article>
        )}
      </section>
    </main>
  );
}
