"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import { Eye, EyeOff, Plus, Trash2, X } from "lucide-react";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { Time } from "@/components/Time";
import {
  api,
  CONFIDENCE,
  CONN_STATE,
  HOP_VERIFICATION,
  label,
  OVERLAY_COLORS,
  PATH_STATUSES,
  type ActivityEdge,
  type AdversaryPath,
  type Annotation,
  type Conversation,
  type OverlayColor,
  type Page,
  type PathHop,
} from "@/lib/api";
import { useTime } from "@/lib/timezone";
import { bytesText, colorVar } from "./overlays";

/** A collapsible group in the map's left panel. */
export function Section({
  title,
  children,
  open = true,
  action,
}: {
  title: string;
  children: ReactNode;
  open?: boolean;
  action?: ReactNode;
}) {
  return (
    <details className="map-section" open={open}>
      <summary>
        <span>{title}</span>
        {action && <span className="ml-auto" onClick={(e) => e.preventDefault()}>{action}</span>}
      </summary>
      <div className="map-section-body">{children}</div>
    </details>
  );
}

export function VisibilityRow({
  visible,
  onToggle,
  children,
  onClick,
  active,
}: {
  visible: boolean;
  onToggle: () => void;
  children: ReactNode;
  onClick?: () => void;
  active?: boolean;
}) {
  return (
    <li className={clsx("vis-row", active && "active", !visible && "hidden-layer")}>
      <button type="button" className="ghost icon !size-6" onClick={onToggle} aria-label={visible ? "Hide" : "Show"} aria-pressed={visible}>
        {visible ? <Eye size={14} /> : <EyeOff size={14} />}
      </button>
      {onClick ? (
        <button type="button" className="vis-label" onClick={onClick}>{children}</button>
      ) : (
        <span className="vis-label">{children}</span>
      )}
    </li>
  );
}

export function ColorPicker({ value, onChange, disabled }: { value: OverlayColor; onChange: (c: OverlayColor) => void; disabled?: boolean }) {
  return (
    <div className="swatch-row" role="radiogroup" aria-label="Color">
      {OVERLAY_COLORS.map((c) => (
        <button
          key={c}
          type="button"
          role="radio"
          aria-checked={value === c}
          aria-label={c}
          disabled={disabled}
          className={clsx("dot", value === c && "on")}
          style={{ background: colorVar(c) }}
          onClick={() => onChange(c)}
        />
      ))}
    </div>
  );
}

const KIND_TEXT: Record<string, string> = {
  rect: "Rectangle",
  ellipse: "Ellipse",
  text: "Text",
  note: "Note",
  arrow: "Arrow",
  freehand: "Freehand drawing",
};

/** Details of one drawing. Drawings are analyst assertions, shown with their author. */
export function AnnotationPanel({
  workspaceId,
  annotation,
  layers,
  onChanged,
  onDeleted,
  onEdit,
}: {
  workspaceId: string;
  annotation: Annotation;
  layers: string[];
  onChanged: () => void;
  onDeleted: () => void;
  onEdit: () => void;
}) {
  const [error, setError] = useState("");
  const [newLayer, setNewLayer] = useState("");
  const url = `/workspaces/${workspaceId}/annotations/${annotation.id}`;
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Annotation>(url, { method: "PATCH", body: { ...body, version: annotation.version } }),
    onSuccess: onChanged,
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api(url, { method: "DELETE" }),
    onSuccess: onDeleted,
    onError: (e) => setError(e.message),
  });
  const a = annotation;
  return (
    <div className="stack">
      <div className="row">
        <h2 className="m-0 grow">{KIND_TEXT[a.kind]}</h2>
        <span className="badge assert">analyst assertion</span>
      </div>
      <p className="muted small m-0">
        Drawn by {a.created_by_name || "unknown"} on <Time value={a.created_at} />. A drawing marks what an analyst wants
        to point out; it is not evidence.
      </p>
      {a.kind !== "freehand" && (
        <label className="field">
          Text
          <textarea
            key={`${a.id}:${a.version}`}
            defaultValue={a.body}
            maxLength={2000}
            rows={3}
            disabled={!a.can_edit}
            onBlur={(e) => e.target.value !== a.body && patch.mutate({ body: e.target.value })}
          />
        </label>
      )}
      <div className="field">
        <span>Color</span>
        <ColorPicker value={a.color} onChange={(color) => patch.mutate({ color })} disabled={!a.can_edit} />
      </div>
      <label className="field">
        Layer
        <select value={a.layer} disabled={!a.can_edit} onChange={(e) => patch.mutate({ layer: e.target.value })}>
          {layers.map((l) => <option key={l} value={l}>{l}</option>)}
        </select>
      </label>
      {a.can_edit && (
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            if (newLayer.trim()) patch.mutate({ layer: newLayer.trim() });
            setNewLayer("");
          }}
        >
          <input className="grow" placeholder="Move to a new layer" value={newLayer} maxLength={64} onChange={(e) => setNewLayer(e.target.value)} />
          <button disabled={!newLayer.trim()}>Move</button>
        </form>
      )}
      {error && <p className="error small">{error}</p>}
      {a.can_edit && (
        <div className="row">
          {a.kind !== "freehand" && <button onClick={onEdit}>Edit text on the map</button>}
          <button className="danger" onClick={() => remove.mutate()}><Trash2 size={14} />Delete</button>
        </div>
      )}
      {!a.can_edit && <p className="muted small">Only its author or a lead analyst can change this drawing.</p>}
    </div>
  );
}

/** One adversary path: its framing, and each hop with technique, time and verification. */
export function PathPanel({
  workspaceId,
  path,
  canEdit,
  picking,
  onPick,
  highlightedHop,
  onHighlightHop,
  onChanged,
  onDeleted,
}: {
  workspaceId: string;
  path: AdversaryPath;
  canEdit: boolean;
  picking: boolean;
  onPick: () => void;
  highlightedHop: string | null;
  onHighlightHop: (id: string | null) => void;
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const base = `/workspaces/${workspaceId}`;
  const done = () => {
    setError("");
    onChanged();
    void qc.invalidateQueries({ queryKey: ["paths", workspaceId] });
  };
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<AdversaryPath>(`${base}/paths/${path.id}`, { method: "PATCH", body: { ...body, version: path.version } }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api(`${base}/paths/${path.id}`, { method: "DELETE" }),
    onSuccess: () => {
      onDeleted();
      void qc.invalidateQueries({ queryKey: ["paths", workspaceId] });
    },
    onError: (e) => setError(e.message),
  });
  return (
    <div className="stack">
      <div className="row">
        <span className="dot static" style={{ background: colorVar(path.color) }} aria-hidden="true" />
        <input
          key={`${path.id}:${path.version}:name`}
          className="grow path-name"
          defaultValue={path.name}
          maxLength={200}
          disabled={!canEdit}
          aria-label="Path name"
          onBlur={(e) => e.target.value.trim() && e.target.value !== path.name && patch.mutate({ name: e.target.value })}
        />
      </div>
      <p className="muted small m-0">
        <span className="badge assert">analyst assertion</span> A path is an analyst&apos;s account of how an adversary
        may have moved. It is not proof; the status and each hop&apos;s verification say how far it is backed.
      </p>
      <div className="row">
        <label className="field grow">
          Status
          <select value={path.status} disabled={!canEdit} onChange={(e) => patch.mutate({ status: e.target.value })}>
            {PATH_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        </label>
        <label className="field grow">
          Confidence
          <select value={path.confidence} disabled={!canEdit} onChange={(e) => patch.mutate({ confidence: e.target.value })}>
            {CONFIDENCE.map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        </label>
      </div>
      <div className="field">
        <span>Color</span>
        <ColorPicker value={path.color} onChange={(color) => patch.mutate({ color })} disabled={!canEdit} />
      </div>
      <label className="field">
        Description
        <textarea
          key={`${path.id}:${path.version}:desc`}
          rows={2}
          maxLength={5000}
          defaultValue={path.description}
          disabled={!canEdit}
          onBlur={(e) => e.target.value !== path.description && patch.mutate({ description: e.target.value })}
        />
      </label>

      <div className="row mt-2">
        <h3 className="m-0 grow">Hops</h3>
        {canEdit && (
          <button className={picking ? "primary" : ""} onClick={onPick}>
            <Plus size={14} />{picking ? "Click assets on the map to add them" : "Add hops"}
          </button>
        )}
      </div>
      {picking && (
        <p className="small m-0 pick-hint">
          Click assets on the map in the order the adversary reached them. Each click adds a hop from the previous asset.
          Press Esc when done.
        </p>
      )}
      {path.hops.length === 0 && !picking && <p className="muted small m-0">No hops yet.</p>}
      <ol className="hops">
        {path.hops.map((h) => (
          <HopItem
            key={h.id}
            base={base}
            hop={h}
            canEdit={canEdit}
            open={highlightedHop === h.id}
            onToggle={() => onHighlightHop(highlightedHop === h.id ? null : h.id)}
            onChanged={done}
            onError={setError}
          />
        ))}
      </ol>
      {error && <p className="error small">{error}</p>}
      <p className="muted small m-0">Started by {path.created_by_name} on <Time value={path.created_at} />.</p>
      {canEdit && (
        <div>
          <button className="danger" onClick={() => remove.mutate()}><Trash2 size={14} />Delete path</button>
        </div>
      )}
    </div>
  );
}

function HopItem({
  base,
  hop,
  canEdit,
  open,
  onToggle,
  onChanged,
  onError,
}: {
  base: string;
  hop: PathHop;
  canEdit: boolean;
  open: boolean;
  onToggle: () => void;
  onChanged: () => void;
  onError: (m: string) => void;
}) {
  const t = useTime();
  const url = `${base}/hops/${hop.id}`;
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => api(url, { method: "PATCH", body: { ...body, version: hop.version } }),
    onSuccess: onChanged,
    onError: (e) => onError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api(url, { method: "DELETE" }),
    onSuccess: onChanged,
    onError: (e) => onError(e.message),
  });
  return (
    <li className={clsx("hop", open && "open")}>
      <button type="button" className="hop-head" onClick={onToggle} aria-expanded={open}>
        <span className="hop-seq-badge">{hop.seq}</span>
        <span className="min-w-0 grow truncate text-left">
          {hop.source_name} <span className="muted">to</span> {hop.target_name}
        </span>
        {hop.technique && <span className="mono small muted">{hop.technique}</span>}
      </button>
      {open && (
        <div className="hop-body stack">
          <div className="row">
            <label className="field grow">
              ATT&amp;CK technique
              <input
                key={`${hop.id}:${hop.version}:t`}
                className="mono"
                placeholder="T1021.001"
                defaultValue={hop.technique}
                maxLength={9}
                disabled={!canEdit}
                onBlur={(e) => e.target.value.trim().toUpperCase() !== hop.technique && patch.mutate({ technique: e.target.value.trim().toUpperCase() })}
              />
            </label>
            <label className="field grow">
              Verification
              <select value={hop.verification} disabled={!canEdit} onChange={(e) => patch.mutate({ verification: e.target.value })}>
                {HOP_VERIFICATION.map((v) => <option key={v} value={v}>{v}</option>)}
              </select>
            </label>
          </div>
          <label className="field">
            When ({t.short})
            <input
              key={`${hop.id}:${hop.version}:at`}
              type="datetime-local"
              defaultValue={t.toField(hop.occurred_at)}
              disabled={!canEdit}
              onBlur={(e) => {
                const v = e.target.value;
                if (!v && hop.occurred_at) patch.mutate({ clear_occurred_at: true });
                else if (v && v !== t.toField(hop.occurred_at)) patch.mutate({ occurred_at: t.toUtc(v) });
              }}
            />
          </label>
          <label className="field">
            Note
            <textarea
              key={`${hop.id}:${hop.version}:n`}
              rows={2}
              maxLength={5000}
              defaultValue={hop.note}
              disabled={!canEdit}
              onBlur={(e) => e.target.value !== hop.note && patch.mutate({ note: e.target.value })}
            />
          </label>
          <p className="muted small m-0">Added by {hop.created_by_name}. {hop.evidence_ids.length ? `${hop.evidence_ids.length} evidence items linked.` : "No evidence linked."}</p>
          {canEdit && (
            <div><button className="ghost danger" onClick={() => remove.mutate()}><X size={14} />Remove hop</button></div>
          )}
        </div>
      )}
    </li>
  );
}

/** Observed connections between two map assets in the chosen time window, with each
 * connection one click away. */
export function TrafficPanel({
  workspaceId,
  edge,
  sourceName,
  targetName,
  sourceIp,
  targetIp,
  windowStart,
  windowEnd,
  live,
}: {
  workspaceId: string;
  edge: ActivityEdge;
  sourceName: string;
  targetName: string;
  sourceIp: string | null;
  targetIp: string | null;
  windowStart: string | null;
  windowEnd: string | null;
  live: boolean;
}) {
  const conns = useQuery({
    queryKey: ["edge-connections", workspaceId, sourceIp, targetIp, windowStart, windowEnd],
    queryFn: () =>
      api<Page<Conversation>>(`/workspaces/${workspaceId}/traffic/conversations`, {
        query: {
          host: sourceIp ?? "",
          peer: targetIp ?? "",
          start: windowStart ?? "",
          end: windowEnd ?? "",
          newest_first: "true",
          limit: 25,
        },
      }),
    enabled: !!sourceIp && !!targetIp,
    placeholderData: keepPreviousData,
  });
  const traffic = (extra: string) =>
    `/w/${workspaceId}/traffic?host=${encodeURIComponent(sourceIp ?? "")}${extra}`;
  return (
    <div className="stack">
      <div className="row">
        <h2 className="m-0 grow">{sourceName} <span className="muted">to</span> {targetName}</h2>
        <span className="badge ok">observed</span>
      </div>
      <p className="muted small m-0">
        Connection records from collected traffic in the {live ? "live window (the newest records)" : "selected time window"},
        from the side that opened the connection to the side that answered.
      </p>
      <dl className="facts">
        <dt>Connections</dt><dd>{edge.connections.toLocaleString()}</dd>
        <dt>Payload bytes</dt><dd>{bytesText(edge.bytes)}</dd>
        <dt>First seen</dt><dd><Time value={edge.first_seen} /></dd>
        <dt>Last seen</dt><dd><Time value={edge.last_seen} /></dd>
        <dt>Services</dt><dd className="mono">{edge.services.join(", ")}</dd>
      </dl>
      {sourceIp && targetIp && (
        <>
          <h3 className="m-0">
            Each connection{" "}
            {conns.data && (
              <span className="small muted">
                ({conns.data.items.length}{conns.data.total > conns.data.items.length ? ` newest of ${conns.data.total.toLocaleString()}` : ""}, both directions)
              </span>
            )}
          </h3>
          {conns.error && <p className="error small">{conns.error.message}</p>}
          <ul className="plain small">
            {conns.data?.items.map((c) => (
              <li key={c.id} style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                <Link href={traffic(`&view=sessions&conversation=${c.id}`)}>
                  <Time value={c.ts} />
                </Link>{" "}
                <span className="mono" title={c.orig_h === sourceIp ? "opened by the first asset" : "opened by the second asset"}>
                  {c.orig_h === sourceIp ? "→" : "←"} {c.resp_p}/{c.proto}
                </span>{" "}
                <span className="muted">
                  {[c.service, CONN_STATE[c.conn_state] ?? c.conn_state].filter(Boolean).join(", ")}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
      {sourceIp && (
        <div className="row">
          <Link href={traffic(targetIp ? `&view=live` : "")}>Watch live on the Traffic page</Link>
          <Link href={traffic("")}>All records of {sourceName}</Link>
        </div>
      )}
    </div>
  );
}
