"use client";

import { DeviceProfile } from "@/components/DeviceProfile";
import { ReferencedByList } from "@/components/investigate/parts";
import { AssetRole } from "@/components/RoleAssessments";
import { AssetVulnerabilities } from "@/components/Vulnerabilities";
import { AssetDevice } from "@/components/DeviceIdentity";
import { BlastSection, ExplainSelection } from "@/components/BlastRadius";
import type { BlastRadius } from "@/lib/blast";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import {
  ASSESSMENT,
  ASSET_TYPES,
  CONFIDENCE,
  CRITICALITY,
  IDENTIFIER_KINDS,
  LIFECYCLE,
  REL_TYPES,
  VERIFICATION,
  api,
  label,
  noteByline,
  serviceText,
  type Asset,
  type AssetNote,
  type AssetNoteRevision,
  type AuditEvent,
  type HostObservation,
  type Page,
  type Relationship,
  type ResolutionAction,
  type Segment,
  type SourceKind,
} from "@/lib/api";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";

export function SourceBadge({ source }: { source: SourceKind }) {
  const text: Record<SourceKind, string> = {
    analyst_assertion: "analyst assertion",
    inventory_import: "inventory import",
    observation: "observed",
    inference: "inferred",
  };
  return (
    <span className={`badge ${source === "analyst_assertion" ? "assert" : ""}`} title="Where this came from">
      {text[source]}
    </span>
  );
}

function Select({ name, options, value }: { name: string; options: string[]; value: string }) {
  return (
    <select name={name} defaultValue={value}>
      {options.includes(value) ? null : <option value={value}>{label(value)}</option>}
      {options.map((o) => (
        <option key={o} value={o}>{label(o)}</option>
      ))}
    </select>
  );
}

function AssetEvidence({ workspaceId, assetId }: { workspaceId: string; assetId: string }) {
  const obs = useQuery({
    queryKey: ["asset-evidence", workspaceId, assetId],
    queryFn: () => api<HostObservation[]>(`/workspaces/${workspaceId}/assets/${assetId}/observations`),
  });
  if (!obs.data) return <p className="muted small">Loading…</p>;
  if (obs.data.length === 0) {
    return <p className="muted small">No imported evidence is linked to this asset.</p>;
  }
  return (
    <ul className="plain small stack">
      {obs.data.map((o) => (
        <li key={o.id}>
          <div>
            <SourceBadge source={o.source_kind} /> {o.evidence_filename}
            <span className="muted">{o.observed_at ? <>, <Time value={o.observed_at} /></> : ""}</span>
          </div>
          {o.services.length > 0 && (
            <div className="mono">{o.services.map(serviceText).join(" · ")}</div>
          )}
        </li>
      ))}
    </ul>
  );
}


function NoteRevisions({ workspaceId, noteId }: { workspaceId: string; noteId: string }) {
  const revs = useQuery({
    queryKey: ["note-revisions", workspaceId, noteId],
    queryFn: () => api<AssetNoteRevision[]>(`/workspaces/${workspaceId}/notes/${noteId}/revisions`),
  });
  if (!revs.data) return <p className="muted small">Loading…</p>;
  return (
    <ul className="plain small stack" aria-label="Earlier text">
      {revs.data.map((r) => (
        <li key={r.version}>
          <div className="muted">
            Version {r.version}, written by {r.written_by_name || "unknown"} <Time value={r.written_at} />, replaced by{" "}
            {r.replaced_by_name || "unknown"} <Time value={r.replaced_at} />
          </div>
          <div className="note-body">{r.body}</div>
        </li>
      ))}
    </ul>
  );
}

function NoteItem({ workspaceId, note, onChanged }: { workspaceId: string; note: AssetNote; onChanged: () => void }) {
  const t = useTime();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(note.body);
  const [showRevs, setShowRevs] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState("");
  const url = `/workspaces/${workspaceId}/notes/${note.id}`;
  const update = useMutation({
    mutationFn: (body: { body?: string; pinned?: boolean }) =>
      api<AssetNote>(url, { method: "PATCH", body: { ...body, version: note.version } }),
    onSuccess: () => { setEditing(false); setError(""); onChanged(); },
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api(url, { method: "DELETE" }),
    onSuccess: onChanged,
    onError: (e) => setError(e.message),
  });
  return (
    <li className="card stack small">
      <div className="row">
        <SourceBadge source="analyst_assertion" />
        {note.pinned && <span className="badge">pinned</span>}
        <span className="muted grow">{noteByline(note, (ts) => t.fmt(ts))}</span>
      </div>
      {editing ? (
        <form
          className="stack"
          onSubmit={(e) => { e.preventDefault(); update.mutate({ body: draft }); }}
        >
          <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={4} maxLength={20000} required
            aria-label="Note text" />
          <div className="row">
            <button className="primary" disabled={update.isPending || !draft.trim()}>Save</button>
            <button type="button" onClick={() => { setEditing(false); setDraft(note.body); }}>Cancel</button>
          </div>
        </form>
      ) : (
        <div className="note-body">{note.body}</div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        {note.revisions > 0 && (
          <button type="button" className="link" onClick={() => setShowRevs(!showRevs)} aria-expanded={showRevs}>
            {note.revisions === 1 ? "1 earlier version" : `${note.revisions} earlier versions`}
          </button>
        )}
        {note.can_edit && !editing && (
          <>
            <button type="button" onClick={() => { setDraft(note.body); setEditing(true); }}>Edit</button>
            <button type="button" onClick={() => update.mutate({ pinned: !note.pinned })}>
              {note.pinned ? "Unpin" : "Pin"}
            </button>
            {confirmDelete ? (
              <>
                <button type="button" className="danger" onClick={() => remove.mutate()}>Confirm delete</button>
                <button type="button" onClick={() => setConfirmDelete(false)}>Cancel</button>
              </>
            ) : (
              <button type="button" className="danger" onClick={() => setConfirmDelete(true)}>Delete</button>
            )}
          </>
        )}
      </div>
      {showRevs && <NoteRevisions workspaceId={workspaceId} noteId={note.id} />}
    </li>
  );
}

function AssetNotes({ workspaceId, assetId, canEdit }: { workspaceId: string; assetId: string; canEdit: boolean }) {
  const qc = useQueryClient();
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const key = ["asset-notes", workspaceId, assetId];
  const notes = useQuery({
    queryKey: key,
    queryFn: () => api<AssetNote[]>(`/workspaces/${workspaceId}/assets/${assetId}/notes`),
  });
  const changed = () => {
    void qc.invalidateQueries({ queryKey: key });
    void qc.invalidateQueries({ queryKey: ["note-revisions", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["audit", workspaceId] });
  };
  const add = useMutation({
    mutationFn: (body: string) =>
      api<AssetNote>(`/workspaces/${workspaceId}/assets/${assetId}/notes`, { method: "POST", body: { body } }),
    onSuccess: () => { setDraft(""); setError(""); changed(); },
    onError: (e) => setError(e.message),
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (draft.trim()) add.mutate(draft);
  }
  return (
    <div className="stack">
      {notes.error && <p className="error">{notes.error.message}</p>}
      {notes.data?.length === 0 && <p className="muted small">No notes yet.</p>}
      <ul className="plain stack">
        {notes.data?.map((n) => (
          <NoteItem key={`${n.id}-${n.version}`} workspaceId={workspaceId} note={n} onChanged={changed} />
        ))}
      </ul>
      {canEdit && (
        <form className="stack" onSubmit={submit} aria-label="Add a note">
          <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={3} maxLength={20000}
            placeholder="What you know about this device, who told you, what to check next" aria-label="New note" />
          {error && <p className="error" role="alert">{error}</p>}
          <div><button disabled={add.isPending || !draft.trim()}>Add note</button></div>
        </form>
      )}
    </div>
  );
}

function History({ workspaceId, objectId }: { workspaceId: string; objectId: string }) {
  const history = useQuery({
    queryKey: ["audit", workspaceId, objectId],
    queryFn: () =>
      api<Page<AuditEvent>>(`/workspaces/${workspaceId}/audit`, { query: { object_id: objectId, limit: 20 } }),
  });
  return (
    <ul className="list small">
      {history.data?.items.map((e) => (
        <li key={e.id}>
          <span className="muted"><Time value={e.occurred_at} /></span>
          <span>{label(e.action.split(".")[1] ?? e.action)}</span>
          <span className="muted">by {e.username}</span>
        </li>
      ))}
    </ul>
  );
}

function SplitAsset({
  workspaceId,
  asset,
  onSplit,
}: {
  workspaceId: string;
  asset: Asset;
  onSplit: (action: ResolutionAction) => void;
}) {
  const [idents, setIdents] = useState<Set<string>>(new Set());
  const [observations, setObservations] = useState<Set<string>>(new Set());
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const obs = useQuery({
    queryKey: ["asset-evidence", workspaceId, asset.id],
    queryFn: () => api<HostObservation[]>(`/workspaces/${workspaceId}/assets/${asset.id}/observations`),
  });
  const split = useMutation({
    mutationFn: () =>
      api<ResolutionAction>(`/workspaces/${workspaceId}/assets/${asset.id}/split`, {
        method: "POST",
        body: { name, reason, identifier_ids: [...idents], host_observation_ids: [...observations] },
      }),
    onSuccess: onSplit,
    onError: (e) => setError(e.message),
  });
  const toggle = (set: Set<string>, update: (s: Set<string>) => void, id: string) => {
    const next = new Set(set);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    update(next);
  };
  return (
    <details>
      <summary>Split this asset</summary>
      <div className="stack small" style={{ marginTop: 8 }}>
        <p className="muted">
          When one record turns out to describe two devices, move the identifiers and observations that belong to the
          other device onto a new asset. The split is recorded and can be undone from the Resolution tab.
        </p>
        <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
          <legend>Identifiers to move</legend>
          {asset.identifiers.map((i) => (
            <label key={i.id} className="row">
              <input type="checkbox" checked={idents.has(i.id)} onChange={() => toggle(idents, setIdents, i.id)} />
              <span>{i.kind}</span> <span className="mono">{i.value}</span>
            </label>
          ))}
        </fieldset>
        {obs.data && obs.data.length > 0 && (
          <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
            <legend>Observations to move</legend>
            {obs.data.map((o) => (
              <label key={o.id} className="row">
                <input type="checkbox" checked={observations.has(o.id)} onChange={() => toggle(observations, setObservations, o.id)} />
                <span>{o.label}</span> <span className="muted">{o.evidence_filename}</span>
              </label>
            ))}
          </fieldset>
        )}
        <label className="field">Name of the new asset<input value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label className="field">Reason<input value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <div>
          <button
            disabled={split.isPending || !name.trim() || !reason.trim() || idents.size + observations.size === 0}
            onClick={() => { setError(""); split.mutate(); }}
          >
            Split off a new asset
          </button>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </div>
    </details>
  );
}

export function AssetPanel({
  workspaceId,
  assetId,
  canEdit,
  segments,
  onRemoveFromMap,
  onDeleted,
  onChanged,
  onSplit,
  blastShown = false,
  onShowBlast,
}: {
  workspaceId: string;
  assetId: string;
  canEdit: boolean;
  segments: Segment[];
  blastShown?: boolean;
  onShowBlast?: (r: BlastRadius | null) => void;
  onRemoveFromMap?: () => void;
  onDeleted: () => void;
  onChanged?: () => void;
  onSplit?: (newAssetId: string) => void;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const asset = useQuery({
    queryKey: ["asset", workspaceId, assetId],
    queryFn: () => api<Asset>(`/workspaces/${workspaceId}/assets/${assetId}`),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["asset", workspaceId, assetId] });
    void qc.invalidateQueries({ queryKey: ["map"] });
    void qc.invalidateQueries({ queryKey: ["assets", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["audit", workspaceId, assetId] });
    void qc.invalidateQueries({ queryKey: ["asset-evidence", workspaceId, assetId] });
    void qc.invalidateQueries({ queryKey: ["resolution-candidates", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["resolution-actions", workspaceId] });
    onChanged?.();
  };
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<Asset>(`/workspaces/${workspaceId}/assets/${assetId}`, { method: "PATCH", body }),
    onSuccess: () => { setSaved(true); refresh(); },
    onError: (e) => setError(e.message),
  });
  const addIdent = useMutation({
    mutationFn: (body: { kind: string; value: string }) =>
      api(`/workspaces/${workspaceId}/assets/${assetId}/identifiers`, { method: "POST", body }),
    onSuccess: refresh,
    onError: (e) => setError(e.message),
  });
  const removeIdent = useMutation({
    mutationFn: (id: string) =>
      api(`/workspaces/${workspaceId}/assets/${assetId}/identifiers/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: () => api(`/workspaces/${workspaceId}/assets/${assetId}`, { method: "DELETE" }),
    onSuccess: () => { refresh(); onDeleted(); },
    onError: (e) => setError(e.message),
  });

  if (!asset.data) return <p className="muted">Loading…</p>;
  const a = asset.data;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSaved(false);
    const f = new FormData(event.currentTarget);
    save.mutate({
      version: a.version,
      name: f.get("name"),
      asset_type: f.get("asset_type"),
      assessment_state: f.get("assessment_state"),
      lifecycle_state: f.get("lifecycle_state"),
      criticality: f.get("criticality"),
      description: f.get("description"),
      tags: String(f.get("tags")).split(",").map((t) => t.trim()).filter(Boolean),
      segment_ids: f.getAll("segment_ids").map(String),
    });
  }

  function addIdentifier(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    setError("");
    addIdent.mutate({ kind: String(f.get("kind")), value: String(f.get("value")) });
    event.currentTarget.reset();
  }

  return (
    <div className="stack">
      <div className="row">
        <h2 className="grow" style={{ margin: 0 }}>{a.name}</h2>
        <SourceBadge source={a.source_kind} />
      </div>
      <form key={`${a.id}-${a.version}`} className="stack" onSubmit={submit}>
        <fieldset disabled={!canEdit} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
          <label className="field">Name<input name="name" defaultValue={a.name} required /></label>
          <label className="field">Type<Select name="asset_type" options={ASSET_TYPES} value={a.asset_type} /></label>
          <div className="row">
            <label className="field grow">Assessment<Select name="assessment_state" options={ASSESSMENT} value={a.assessment_state} /></label>
            <label className="field grow">Lifecycle<Select name="lifecycle_state" options={LIFECYCLE} value={a.lifecycle_state} /></label>
          </div>
          <label className="field">Criticality<Select name="criticality" options={CRITICALITY} value={a.criticality} /></label>
          <label className="field">Tags (comma separated)<input name="tags" defaultValue={a.tags.join(", ")} /></label>
          <label className="field">
            Segments
            <select name="segment_ids" multiple defaultValue={a.segment_ids} size={Math.min(5, Math.max(2, segments.length))}>
              {segments.map((s) => (
                <option key={s.id} value={s.id}>{s.name}{s.cidr ? ` (${s.cidr})` : ""}</option>
              ))}
            </select>
          </label>
          <label className="field">Description<textarea name="description" rows={3} defaultValue={a.description} /></label>
          {canEdit && (
            <div className="row">
              <button className="primary" disabled={save.isPending}>Save</button>
              {saved && <span className="ok small">Saved (version {a.version})</span>}
            </div>
          )}
        </fieldset>
      </form>
      {error && <p className="error" role="alert">{error}</p>}

      <h3>What this device is</h3>
      <AssetDevice workspaceId={workspaceId} assetId={a.id} canEdit={canEdit} />

      <h3>Known vulnerabilities (matched by version)</h3>
      <AssetVulnerabilities workspaceId={workspaceId} assetId={a.id} />

      <h3>Identifiers</h3>
      {a.identifiers.length === 0 && <p className="muted small">None recorded. Unknown values stay unknown.</p>}
      <table className="data small">
        <tbody>
          {a.identifiers.map((i) => (
            <tr key={i.id}>
              <td>{i.kind}</td>
              <td className="mono">
                {i.value}
                {(i.kind === "ipv4" || i.kind === "ipv6") && (
                  <>
                    {" "}
                    <Link className="small" href={`/w/${workspaceId}/traffic?host=${encodeURIComponent(i.value)}`}>traffic</Link>
                  </>
                )}
              </td>
              <td title={i.source_ref || undefined}><SourceBadge source={i.source_kind} /></td>
              <td>
                {canEdit && (
                  <button className="danger small" aria-label={`Remove ${i.value}`} onClick={() => removeIdent.mutate(i.id)}>×</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {canEdit && (
        <form className="row" onSubmit={addIdentifier}>
          <select name="kind" defaultValue="ipv4">
            {IDENTIFIER_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
          </select>
          <input name="value" required placeholder="value" className="grow" style={{ minWidth: 0 }} />
          <button>Add</button>
        </form>
      )}

      <h3>Findings and hypotheses</h3>
      <ReferencedByList targetType="asset" targetId={a.id} />
      <p className="small" style={{ margin: "6px 0 0" }}>
        <Link href={`/w/${workspaceId}/graph?n=${encodeURIComponent(`asset:${a.id}`)}`}>Open in investigation graph</Link>
      </p>

      <h3>Blast radius</h3>
      <BlastSection workspaceId={workspaceId} assetIds={[a.id]} shown={blastShown} onShow={(r) => onShowBlast?.(r)} />

      <h3>Explain with AI</h3>
      <ExplainSelection workspaceId={workspaceId} assetIds={[a.id]} subjectId={a.id} what="this asset" />

      <h3>Analyst notes</h3>
      <AssetNotes workspaceId={workspaceId} assetId={a.id} canEdit={canEdit} />

      <h3>Server role</h3>
      <AssetRole workspaceId={workspaceId} assetId={a.id} canEdit={canEdit} />

      <h3>Accounts and baseline</h3>
      <DeviceProfile workspaceId={workspaceId} assetId={a.id} />

      <h3>Evidence</h3>
      <AssetEvidence workspaceId={workspaceId} assetId={a.id} />

      <h3>History</h3>
      <History workspaceId={workspaceId} objectId={a.id} />

      {canEdit && (
        <SplitAsset
          key={`split-${a.id}-${a.version}`}
          workspaceId={workspaceId}
          asset={a}
          onSplit={(action) => {
            refresh();
            onSplit?.(action.target_asset_id);
          }}
        />
      )}

      {canEdit && (
        <div className="row" style={{ marginTop: 12 }}>
          {onRemoveFromMap && <button onClick={onRemoveFromMap}>Remove from this map</button>}
          <button
            className="danger"
            onClick={() => {
              if (window.confirm(`Delete asset "${a.name}" and its relationships from the workspace?`)) remove.mutate();
            }}
          >
            Delete asset
          </button>
        </div>
      )}
    </div>
  );
}

export function RelationshipPanel({
  workspaceId,
  relationship,
  assetName,
  canEdit,
  onDeleted,
}: {
  workspaceId: string;
  relationship: Relationship;
  assetName: (id: string) => string;
  canEdit: boolean;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const r = relationship;
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<Relationship>(`/workspaces/${workspaceId}/relationships/${r.id}`, { method: "PATCH", body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["map"] }),
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api(`/workspaces/${workspaceId}/relationships/${r.id}`, { method: "DELETE" }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["map"] }); onDeleted(); },
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const f = new FormData(event.currentTarget);
    const port = String(f.get("port")).trim();
    save.mutate({
      version: r.version,
      rel_type: f.get("rel_type"),
      direction: f.get("direction"),
      label: f.get("label"),
      protocol: f.get("protocol"),
      port: port === "" ? null : Number(port),
      confidence: f.get("confidence"),
      verification: f.get("verification"),
      description: f.get("description"),
    });
  }

  return (
    <div className="stack">
      <div className="row">
        <h2 className="grow" style={{ margin: 0 }}>Relationship</h2>
        <SourceBadge source={r.source_kind} />
      </div>
      <p className="small">
        <strong>{assetName(r.source_asset_id)}</strong> → <strong>{assetName(r.target_asset_id)}</strong>
      </p>
      <form key={`${r.id}-${r.version}`} className="stack" onSubmit={submit}>
        <fieldset disabled={!canEdit} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
          <label className="field">Type<Select name="rel_type" options={REL_TYPES} value={r.rel_type} /></label>
          <label className="field">Direction<Select name="direction" options={["directed", "bidirectional", "undirected"]} value={r.direction} /></label>
          <label className="field">Label<input name="label" defaultValue={r.label} /></label>
          <div className="row">
            <label className="field grow">Protocol<input name="protocol" defaultValue={r.protocol} /></label>
            <label className="field" style={{ width: 90 }}>Port<input name="port" type="number" min={0} max={65535} defaultValue={r.port ?? ""} /></label>
          </div>
          <div className="row">
            <label className="field grow">Confidence<Select name="confidence" options={CONFIDENCE} value={r.confidence} /></label>
            <label className="field grow">Verification<Select name="verification" options={VERIFICATION} value={r.verification} /></label>
          </div>
          <label className="field">Description<textarea name="description" rows={3} defaultValue={r.description} /></label>
          {canEdit && <div><button className="primary" disabled={save.isPending}>Save</button></div>}
        </fieldset>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      <p className="muted small">
        A relationship entered here is an analyst assertion. It is not evidence of observed traffic.
      </p>
      <h3>Explain with AI</h3>
      <ExplainSelection workspaceId={workspaceId} relationshipIds={[r.id]} subjectId={r.id} what="this relationship and its two assets" />
      <h3>History</h3>
      <History workspaceId={workspaceId} objectId={r.id} />
      {canEdit && (
        <div><button className="danger" onClick={() => remove.mutate()}>Delete relationship</button></div>
      )}
    </div>
  );
}
