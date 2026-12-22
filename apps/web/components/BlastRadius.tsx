"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { BlastPathsSection } from "@/components/BlastPaths";
import { Time } from "@/components/Time";
import { aiHost, aiPending, api, label, type AiRequest, type AiStatus } from "@/lib/api";
import {
  BLAST_KINDS,
  byHop,
  edgesInto,
  parseFacts,
  splitCitations,
  unknownCitations,
  type BlastKind,
  type BlastRadius,
} from "@/lib/blast";
import { useWorkspace } from "@/lib/workspace";

const BASIS_TEXT = { observed: "observed", asserted: "analyst assertion", inferred: "inferred" } as const;

/**
 * Where an attacker on these assets could go next, from the records this workspace holds:
 * answered admin connections, recorded relationships and accounts seen on more than one host.
 * It is potential reach, not observed movement, and the panel says so.
 */
export function BlastSection({
  workspaceId,
  assetIds,
  shown,
  onShow,
}: {
  workspaceId: string;
  assetIds: string[];
  shown: boolean;
  onShow: (r: BlastRadius | null) => void;
}) {
  const [depth, setDepth] = useState(2);
  const [days, setDays] = useState(7);
  const [kinds, setKinds] = useState<Set<BlastKind>>(new Set(BLAST_KINDS.map((k) => k.kind)));
  const [open, setOpen] = useState(false);
  const q = useQuery({
    queryKey: ["blast", workspaceId, assetIds, depth, days, [...kinds].sort()],
    queryFn: () =>
      api<BlastRadius>(`/workspaces/${workspaceId}/blast-radius`, {
        query: { asset: assetIds, depth, days, kind: [...kinds] },
      }),
    enabled: open && kinds.size > 0 && assetIds.length > 0,
  });
  const r = q.data;
  const names = new Map((r?.assets ?? []).map((a) => [a.id, a.name]));

  if (!open) {
    return (
      <div className="row">
        <button type="button" onClick={() => setOpen(true)}>Work out blast radius</button>
        <span className="small muted">Potential reach from connections, relationships and accounts on record.</span>
      </div>
    );
  }

  return (
    <div className="stack blast" style={{ gap: 8 }}>
      <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
        <label className="field inline">
          Hops
          <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
            {[1, 2, 3].map((d) => <option key={d} value={d}>{d}</option>)}
          </select>
        </label>
        <label className="field inline">
          Records from the last
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[1, 7, 30, 92].map((d) => <option key={d} value={d}>{d === 1 ? "day" : `${d} days`}</option>)}
          </select>
        </label>
      </div>
      <fieldset className="row small" style={{ border: 0, padding: 0, margin: 0, gap: 10, flexWrap: "wrap" }}>
        <legend className="sr-only">Paths to follow</legend>
        {BLAST_KINDS.map((k) => (
          <label key={k.kind} className="row" style={{ gap: 4 }}>
            <input
              type="checkbox"
              checked={kinds.has(k.kind)}
              onChange={() => setKinds((s) => {
                const next = new Set(s);
                if (next.has(k.kind)) next.delete(k.kind);
                else next.add(k.kind);
                return next;
              })}
            />
            {k.text}
          </label>
        ))}
      </fieldset>
      {kinds.size === 0 && <p className="small muted">Choose at least one kind of path.</p>}
      {q.isLoading && <p className="small muted">Working out what these assets could reach…</p>}
      {q.error && <p className="error small" role="alert">{q.error.message}</p>}
      {r && (
        <>
          <div className="row" style={{ gap: 8 }}>
            <span className="small grow">
              <strong>{r.assets.length - r.seeds.length}</strong> assets within {r.depth} {r.depth === 1 ? "hop" : "hops"},
              records from <Time value={r.start} /> to <Time value={r.end} />.
            </span>
            <button type="button" onClick={() => onShow(shown ? null : r)}>{shown ? "Hide on map" : "Show on map"}</button>
          </div>
          <p className="small muted" style={{ margin: 0 }}>
            This is potential reach worked out from records, not movement anyone observed. Admin connections are
            observed; shared accounts are inferred from Sysmon process starts; directory rights come from BloodHound
            collector files and say what an account may do, not what it did.
          </p>
          {byHop(r).map(([hop, list]) => (
            <div key={hop} className="stack" style={{ gap: 4 }}>
              <h4 className="blast-hop"><span className={`swatch-dot tone-${hop === 1 ? "warn" : "accent"}`} /> Hop {hop}</h4>
              <ul className="plain small stack" style={{ gap: 6 }}>
                {list.map((a) => (
                  <li key={a.id}>
                    <div className="row" style={{ gap: 6 }}>
                      <strong>{a.name}</strong>
                      <span className="muted">{label(a.asset_type)}</span>
                      {(a.criticality === "high" || a.criticality === "critical") && (
                        <span className={`badge ${a.criticality}`}>{a.criticality}</span>
                      )}
                    </div>
                    {edgesInto(r, a.id).slice(0, 3).map((e, i) => (
                      <div key={i} className="muted blast-edge">
                        from {names.get(e.source) ?? "another asset"}: {e.detail}
                        {e.technique && <> · <span className="mono">{e.technique}</span></>}
                        {" "}<span className={`badge ${e.basis === "asserted" ? "assert" : ""}`}>{BASIS_TEXT[e.basis]}</span>
                      </div>
                    ))}
                  </li>
                ))}
              </ul>
            </div>
          ))}
          {r.assets.length === r.seeds.length && (
            <p className="small muted">No other asset is reachable from the records in this window.</p>
          )}
          {r.notes.map((n, i) => <p key={i} className="small muted" style={{ margin: 0 }}>{n}</p>)}
          <BlastPathsSection workspaceId={workspaceId} assetIds={assetIds} depth={depth} days={days} kinds={[...kinds]} />
          <p className="small" style={{ margin: 0 }}>
            <Link href={`/w/${workspaceId}/graph?${assetIds.map((id) => `n=${encodeURIComponent(`asset:${id}`)}`).join("&")}`}>
              Open in investigation graph
            </Link>
          </p>
        </>
      )}
    </div>
  );
}

/** An explanation with its citations linked to the numbered facts that were sent. */
function CitedAnswer({ r, idPrefix }: { r: AiRequest; idPrefix: string }) {
  const facts = parseFacts(r.input_text);
  const known = new Set(facts.map((f) => f.id));
  const pieces = splitCitations(r.output_text, known);
  const unknown = unknownCitations(pieces);
  const cited = new Set(pieces.flatMap((p) => ("cite" in p && p.known ? [p.cite] : [])));
  return (
    <div className="stack small" style={{ gap: 4 }}>
      <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
        <span className="badge warn">AI suggestion, not verified</span>
        <span className="muted">
          {r.model} on {aiHost(r.base_url)} ({r.location === "remote" ? "outside the network" : "in the network"}), asked by{" "}
          {r.requested_by_name || "unknown"} <Time value={r.requested_at} />
        </span>
      </div>
      {aiPending(r) && <p className="muted" style={{ margin: 0 }}>Waiting for the model…</p>}
      {r.status === "failed" && <p className="error" style={{ margin: 0 }}>{r.error}</p>}
      {r.status === "succeeded" && (
        <p className="cited" style={{ margin: 0, whiteSpace: "pre-wrap" }}>
          {r.output_text
            ? pieces.map((p, i) =>
                "text" in p ? (
                  <span key={i}>{p.text}</span>
                ) : p.known ? (
                  <a key={i} className="cite" href={`#${idPrefix}-${p.cite}`}>{p.cite}</a>
                ) : (
                  <span key={i} className="cite unknown" title="This fact was not sent to the model">{p.cite}?</span>
                ),
              )
            : "(The model returned no text.)"}
        </p>
      )}
      {unknown.length > 0 && (
        <p className="error" style={{ margin: 0 }}>
          The answer cites {unknown.join(", ")}, which {unknown.length === 1 ? "was" : "were"} not among the facts
          sent. Treat those statements as unsupported.
        </p>
      )}
      {r.finish_reason === "length" && <p className="muted" style={{ margin: 0 }}>The answer was cut at the length limit.</p>}
      {facts.length > 0 && (
        <details>
          <summary className="muted">Facts sent ({facts.length}, {cited.size} cited)</summary>
          <ol className="plain facts">
            {facts.map((f) => (
              <li key={f.id} id={`${idPrefix}-${f.id}`} className={cited.has(f.id) ? "" : "muted"}>
                <span className="mono">{f.id}</span> {f.text}
              </li>
            ))}
          </ol>
        </details>
      )}
    </div>
  );
}

/**
 * "Explain with AI" for a selection on the map: one asset, a relationship, or a set of assets
 * such as a segment. The server builds the numbered facts; the model may only use those.
 */
export function ExplainSelection({
  workspaceId,
  assetIds = [],
  relationshipIds = [],
  subjectId,
  what,
  segmentId,
  pathId,
}: {
  workspaceId: string;
  assetIds?: string[];
  relationshipIds?: string[];
  subjectId: string;
  what: string;
  segmentId?: string;
  pathId?: string;
}) {
  const base = `/workspaces/${workspaceId}`;
  const { canEdit } = useWorkspace();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [withBlast, setWithBlast] = useState(assetIds.length > 0);
  const status = useQuery({ queryKey: ["ai-status", base], queryFn: () => api<AiStatus>(`${base}/ai/status`) });
  const history = useQuery({
    queryKey: ["ai-requests", base, subjectId],
    queryFn: () => api<AiRequest[]>(`${base}/ai/requests`, { query: { subject_id: subjectId, limit: 20 } }),
    refetchInterval: (q) => (q.state.data?.some(aiPending) ? 2000 : false),
  });
  const ask = useMutation({
    mutationFn: () =>
      api<AiRequest>(`${base}/ai/explain-selection`, {
        method: "POST",
        body: {
          asset_ids: assetIds.slice(0, 40),
          relationship_ids: relationshipIds.slice(0, 40),
          include_blast: withBlast && assetIds.length > 0,
          segment_id: segmentId ?? null,
          path_id: pathId ?? null,
        },
      }),
    onSuccess: () => { setError(""); void qc.invalidateQueries({ queryKey: ["ai-requests", base, subjectId] }); },
    onError: (e) => setError(e.message),
  });
  const s = status.data;
  const rows = (history.data ?? []).filter((r) => r.feature === "explain_selection");
  if (assetIds.length + relationshipIds.length === 0) {
    return <p className="small muted">Nothing to explain: {what} has no assets on this map.</p>;
  }
  if (!s?.available && rows.length === 0) {
    return <p className="small muted">AI is not available in this workspace. {s?.reason ?? ""}</p>;
  }
  const busy = ask.isPending || rows.some(aiPending);
  return (
    <section className="stack" aria-label="AI explanation" style={{ gap: 6 }}>
      {s?.available && canEdit && (
        <>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <button type="button" disabled={busy} onClick={() => ask.mutate()}>
              {busy ? "Asking the model…" : "Explain with AI"}
            </button>
            {assetIds.length > 0 && (
              <label className="row small" style={{ gap: 4 }}>
                <input type="checkbox" checked={withBlast} onChange={(e) => setWithBlast(e.target.checked)} />
                Include blast radius (2 hops)
              </label>
            )}
          </div>
          <span className="small muted">
            Sends numbered facts about {what} (names, addresses, connections, detections, findings) to {s.model} on{" "}
            {s.provider_host}{s.location === "remote" ? ", outside your network" : ""}. You can read them under each answer.
          </span>
        </>
      )}
      {error && <p className="error small" role="alert">{error}</p>}
      {rows.map((r) => <CitedAnswer key={r.id} r={r} idPrefix={`fact-${r.id.slice(0, 8)}`} />)}
    </section>
  );
}

/** Blast radius and explanation for the assets of a segment that are on the current map. */
export function SegmentInsight({
  workspaceId,
  segmentId,
  memberIds,
  shown,
  onShow,
}: {
  workspaceId: string;
  segmentId: string;
  memberIds: string[];
  shown: boolean;
  onShow: (r: BlastRadius | null) => void;
}) {
  const seeds = memberIds.slice(0, 40);
  return (
    <div className="stack" style={{ gap: 8, marginTop: 8 }}>
      <h3>Blast radius</h3>
      {seeds.length === 0 ? (
        <p className="small muted">None of this segment&apos;s assets are on this map.</p>
      ) : (
        <>
          {memberIds.length > seeds.length && (
            <p className="small muted" style={{ margin: 0 }}>Uses the first 40 of its {memberIds.length} assets on this map.</p>
          )}
          <BlastSection workspaceId={workspaceId} assetIds={seeds} shown={shown} onShow={onShow} />
        </>
      )}
      <h3>Explain with AI</h3>
      <ExplainSelection
        workspaceId={workspaceId}
        assetIds={seeds}
        subjectId={segmentId}
        segmentId={segmentId}
        what="this segment's assets on the map"
      />
    </div>
  );
}
