"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import {
  actionText, api, LINK_ROLES,
  type AdversaryPath, type AuditEvent, type Evidence, type Finding, type FindingVerification,
  type Hypothesis, type HypothesisStatus, type Indicator, type InvestigationLinkOut, type LinkRole, type LinkSource,
  type LinkTarget, type Page, type ReferencedBy, type ReviewStatus, type SearchHit, type Severity,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

export function SeverityBadge({ value }: { value: Severity }) {
  const cls = value === "critical" ? "critical" : value === "high" ? "high" : "";
  return <span className={`badge ${cls}`}>{value}</span>;
}

/** Verification says how far a finding is backed; anything short of confirmed is drawn dashed. */
export function VerificationBadge({ value }: { value: FindingVerification }) {
  const cls = value === "confirmed" ? "ok" : value === "disproven" ? "" : "assert";
  return <span className={`badge ${cls}`} title="Verification">{value}</span>;
}

const REVIEW_TEXT: Record<ReviewStatus, string> = {
  draft: "draft",
  in_review: "in review",
  approved: "approved",
  changes_requested: "changes requested",
};

export function ReviewBadge({ value }: { value: ReviewStatus }) {
  const cls = value === "approved" ? "ok" : value === "changes_requested" ? "high" : "";
  return <span className={`badge ${cls}`} title="Review">{REVIEW_TEXT[value]}</span>;
}

export function HypothesisStatusBadge({ value }: { value: HypothesisStatus }) {
  const cls = value === "supported" ? "ok" : value === "refuted" ? "" : "assert";
  return <span className={`badge ${cls}`}>{value === "converted" ? "became a finding" : value}</span>;
}

const TARGET_LABEL: Record<LinkTarget, string> = {
  asset: "Assets",
  evidence: "Evidence",
  indicator: "Indicators",
  path: "Adversary paths",
  hypothesis: "Hypotheses",
  finding: "Findings",
  relationship: "Relationships",
};

const TARGET_ONE: Record<LinkTarget, string> = {
  asset: "asset",
  evidence: "evidence",
  indicator: "indicator",
  path: "path",
  hypothesis: "hypothesis",
  finding: "finding",
  relationship: "relationship",
};

const ROLE_TEXT: Record<LinkRole, string> = {
  affected: "Affected",
  supporting: "Supporting",
  contradicting: "Contradicting",
  related: "Related",
};

function targetHref(wsId: string, link: InvestigationLinkOut): string | null {
  const base = `/w/${wsId}`;
  switch (link.target_type) {
    case "asset": return `${base}/assets?asset=${link.target_id}`;
    case "evidence": return `${base}/evidence`;
    case "indicator": return `${base}/indicators?id=${link.target_id}`;
    case "hypothesis": return `${base}/hypotheses/${link.target_id}`;
    case "finding": return `${base}/findings/${link.target_id}`;
    case "path": return `${base}?path=${link.target_id}`;
    default: return null;
  }
}

/** Links grouped by role, then by what they point at. */
export function LinkList({
  links, canEdit, onRemove, removing,
}: {
  links: InvestigationLinkOut[];
  canEdit: boolean;
  onRemove: (id: string) => void;
  removing: boolean;
}) {
  const ws = useWorkspace();
  if (!links.length) return <p className="muted small">Nothing linked yet.</p>;
  return (
    <div className="inv-links">
      {LINK_ROLES.filter((r) => links.some((l) => l.role === r)).map((role) => (
        <section key={role}>
          <h4>{ROLE_TEXT[role]}</h4>
          <ul className="list">
            {links.filter((l) => l.role === role).map((l) => {
              const href = l.exists ? targetHref(ws.id, l) : null;
              return (
                <li key={l.id}>
                  <span className="badge">{TARGET_ONE[l.target_type]}</span>
                  <span className="grow min-w-0">
                    {href ? <Link href={href}>{l.label}</Link> : <span className={l.exists ? "" : "muted"}>{l.label}</span>}
                    {l.detail && <span className="muted small"> · {l.detail}</span>}
                    {l.note && <span className="block muted small">{l.note}</span>}
                  </span>
                  {canEdit && (
                    <button type="button" className="ghost icon" aria-label={`Remove link to ${l.label}`} disabled={removing}
                      onClick={() => onRemove(l.id)}>
                      <X size={14} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </div>
  );
}

type Option = { id: string; label: string; detail: string };

function useTargetOptions(kind: LinkTarget, q: string, open: boolean): { data: Option[]; loading: boolean } {
  const ws = useWorkspace();
  const base = `/workspaces/${ws.id}`;
  const query = useQuery({
    queryKey: ["link-options", ws.id, kind, kind === "asset" ? q : ""],
    enabled: open && kind !== "relationship" && (kind !== "asset" || q.trim().length > 0),
    queryFn: async (): Promise<Option[]> => {
      switch (kind) {
        case "asset":
          return (await api<SearchHit[]>(`${base}/search`, { query: { q } }))
            .filter((h) => h.kind === "asset")
            .map((h) => ({ id: h.id, label: h.label, detail: h.detail }));
        case "evidence":
          return (await api<Evidence[]>(`${base}/evidence`, { query: { limit: 200 } }))
            .map((e) => ({ id: e.id, label: e.filename, detail: `sha256 ${e.sha256.slice(0, 12)}` }));
        case "indicator":
          return (await api<Indicator[]>(`${base}/indicators`))
            .map((i) => ({ id: i.id, label: i.value, detail: `${i.type}, ${i.disposition}` }));
        case "path":
          return (await api<AdversaryPath[]>(`${base}/paths`))
            .map((p) => ({ id: p.id, label: p.name, detail: p.status }));
        case "hypothesis":
          return (await api<Hypothesis[]>(`${base}/hypotheses`))
            .map((h) => ({ id: h.id, label: h.statement, detail: h.status }));
        case "finding":
          return (await api<Finding[]>(`${base}/findings`))
            .map((f) => ({ id: f.id, label: f.title, detail: `${f.severity}, ${f.verification}` }));
        default:
          return [];
      }
    },
  });
  const needle = q.trim().toLowerCase();
  const data = (query.data ?? []).filter(
    (o) => kind === "asset" || !needle || `${o.label} ${o.detail}`.toLowerCase().includes(needle),
  );
  return { data: data.slice(0, 50), loading: query.isFetching };
}

const PICKABLE: LinkTarget[] = ["asset", "evidence", "indicator", "path", "hypothesis", "finding"];

/** Dialog that links a finding or hypothesis to another record. */
export function LinkPicker({
  sourceType, sourceId, onLinked, defaultRole = "supporting",
}: {
  sourceType: LinkSource;
  sourceId: string;
  onLinked: () => void;
  defaultRole?: LinkRole;
}) {
  const ws = useWorkspace();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<LinkTarget>("asset");
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<Option | null>(null);
  const [role, setRole] = useState<LinkRole>(defaultRole);
  const [error, setError] = useState("");
  const options = useTargetOptions(kind, q, open);
  const choices = PICKABLE;

  const create = useMutation({
    mutationFn: (body: { note: string }) =>
      api(`/workspaces/${ws.id}/links`, {
        method: "POST",
        body: { source_type: sourceType, source_id: sourceId, target_type: kind, target_id: picked?.id, role, note: body.note },
      }),
    onSuccess: () => {
      setOpen(false);
      setPicked(null);
      setQ("");
      onLinked();
    },
    onError: (e) => setError(e.message),
  });

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!picked) return setError("Pick a record to link.");
    setError("");
    create.mutate({ note: String(new FormData(e.currentTarget).get("note") ?? "") });
  }

  return (
    <Dialog.Root open={open} onOpenChange={(v) => { setOpen(v); setError(""); }}>
      <Dialog.Trigger asChild>
        <button type="button">Link a record</button>
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/30" />
        <Dialog.Content className="fixed left-1/2 top-[10vh] z-50 w-[min(560px,calc(100vw-32px))] -translate-x-1/2 rounded-xl border border-line bg-panel p-5 shadow-[var(--shadow-pop)] outline-none">
          <div className="mb-3 flex items-center justify-between">
            <Dialog.Title className="m-0 text-[15px] font-semibold">Link a record</Dialog.Title>
            <Dialog.Close asChild><button className="ghost icon" aria-label="Close"><X size={16} /></button></Dialog.Close>
          </div>
          <Dialog.Description className="muted small mb-3">
            A link is your assertion that the record bears on this {sourceType}. It does not change the record itself.
          </Dialog.Description>
          <form className="stack" onSubmit={submit}>
            <nav className="tabs" aria-label="Record type">
              {choices.map((k) => (
                <button key={k} type="button" className={kind === k ? "active" : ""} aria-pressed={kind === k}
                  onClick={() => { setKind(k); setPicked(null); setQ(""); }}>
                  {TARGET_LABEL[k]}
                </button>
              ))}
            </nav>
            <input autoFocus placeholder={kind === "asset" ? "Search by name, address or MAC" : "Filter"} value={q}
              onChange={(e) => setQ(e.target.value)} aria-label="Search records" />
            <ul className="list inv-pick" role="listbox" aria-label="Records">
              {options.loading && <li className="muted small">Loading…</li>}
              {!options.loading && options.data.length === 0 && (
                <li className="muted small">{kind === "asset" && !q.trim() ? "Type to search assets." : "No matches."}</li>
              )}
              {options.data.map((o) => (
                <li key={o.id} role="option" aria-selected={picked?.id === o.id}
                  className={picked?.id === o.id ? "picked" : ""} onClick={() => setPicked(o)}>
                  <span className="grow min-w-0 truncate">{o.label}</span>
                  <span className="muted small shrink-0">{o.detail}</span>
                </li>
              ))}
            </ul>
            <div className="row">
              <label className="field">Role
                <select value={role} onChange={(e) => setRole(e.target.value as LinkRole)}>
                  {LINK_ROLES.map((r) => <option key={r} value={r}>{ROLE_TEXT[r]}</option>)}
                </select>
              </label>
              <label className="field grow">Note (optional)
                <input name="note" maxLength={2000} placeholder="Why this record matters here" />
              </label>
            </div>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row justify-end">
              <Dialog.Close asChild><button type="button">Cancel</button></Dialog.Close>
              <button className="primary" disabled={!picked || create.isPending}>Add link</button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** Removes a link and refreshes whatever shows it. */
export function useRemoveLink(onDone: () => void) {
  const ws = useWorkspace();
  const [error, setError] = useState("");
  const m = useMutation({
    mutationFn: (id: string) => api(`/workspaces/${ws.id}/links/${id}`, { method: "DELETE" }),
    onSuccess: () => { setError(""); onDone(); },
    onError: (e) => setError(e.message),
  });
  return { remove: m.mutate, pending: m.isPending, error };
}

/** The audit trail of one record. */
export function History({ objectId }: { objectId: string }) {
  const ws = useWorkspace();
  const q = useQuery({
    queryKey: ["audit", ws.id, objectId],
    queryFn: () => api<Page<AuditEvent>>(`/workspaces/${ws.id}/audit`, { query: { object_id: objectId, limit: 50 } }),
  });
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data?.items.length) return <p className="muted small">No history.</p>;
  return (
    <ol className="inv-history">
      {q.data.items.map((e) => (
        <li key={e.id}>
          <span className="small">{actionText(e.action)}</span>
          <span className="muted small">{e.username}, <Time value={e.occurred_at} /></span>
        </li>
      ))}
    </ol>
  );
}

/** Findings and hypotheses that cite a record, for side panels. */
export function ReferencedByList({ targetType, targetId }: { targetType: LinkTarget; targetId: string }) {
  const ws = useWorkspace();
  const q = useQuery({
    queryKey: ["referenced-by", ws.id, targetType, targetId],
    queryFn: () => api<ReferencedBy[]>(`/workspaces/${ws.id}/links`, { query: { target_type: targetType, target_id: targetId } }),
  });
  if (!q.data?.length) return <p className="muted small">Not cited by any finding or hypothesis.</p>;
  return (
    <ul className="list">
      {q.data.map((r) => (
        <li key={`${r.source_type}-${r.source_id}-${r.role}`}>
          <span className="badge">{r.role}</span>
          <Link className="grow min-w-0 truncate" href={`/w/${ws.id}/${r.source_type === "finding" ? "findings" : "hypotheses"}/${r.source_id}`}>
            {r.label}
          </Link>
          <span className="muted small shrink-0">{r.detail}</span>
        </li>
      ))}
    </ul>
  );
}

export function useInvalidate() {
  const qc = useQueryClient();
  const ws = useWorkspace();
  /** Refreshes lists after a change; after a delete, drops them so a stale row never shows. */
  return (...keys: string[]) => {
    for (const k of keys) {
      if (k.startsWith("-")) qc.removeQueries({ queryKey: [k.slice(1), ws.id] });
      else void qc.invalidateQueries({ queryKey: [k, ws.id] });
    }
    void qc.invalidateQueries({ queryKey: ["audit", ws.id] });
    void qc.invalidateQueries({ queryKey: ["referenced-by", ws.id] });
  };
}
