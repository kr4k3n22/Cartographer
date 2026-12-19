"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { SourceBadge } from "@/components/DetailPanels";
import { RoleSuggestions } from "@/components/RoleAssessments";
import { DeviceSuggestions } from "@/components/DeviceIdentity";
import {
  api,
  serviceText,
  type AssetSummary,
  type Evidence,
  type HostObservation,
  type Page,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

type Review = { action: "accept_new" | "link" | "reject"; asset_id?: string };

function ObservationCard({
  o,
  canEdit,
  assets,
  selected,
  onToggle,
  onReview,
}: {
  o: HostObservation;
  canEdit: boolean;
  assets: AssetSummary[];
  selected: boolean;
  onToggle: () => void;
  onReview: (r: Review) => void;
}) {
  const [linkTo, setLinkTo] = useState("");
  const addresses = o.data.addresses ?? [];
  const names = o.data.hostnames ?? [];
  const os = o.data.os_guesses?.[0];
  return (
    <article className="card stack" aria-label={`Observation ${o.label}`}>
      <div className="row">
        {canEdit && <input type="checkbox" checked={selected} onChange={onToggle} aria-label={`Select ${o.label}`} />}
        <strong className="grow">{o.label}</strong>
        <SourceBadge source={o.source_kind} />
      </div>
      <div className="small muted">
        From {o.evidence_filename}
        {o.data.row ? `, row ${o.data.row}` : ""}
        {o.observed_at ? <>, seen <Time value={o.observed_at} /></> : ", time not recorded"}
      </div>
      <dl className="facts small">
        {addresses.length > 0 && (
          <>
            <dt>Addresses</dt>
            <dd className="mono">{addresses.map((a) => a.value + (a.vendor ? ` (${a.vendor})` : "")).join(", ")}</dd>
          </>
        )}
        {names.length > 0 && (<><dt>Names</dt><dd className="mono">{names.map((n) => n.name).join(", ")}</dd></>)}
        {os && (<><dt>OS guess</dt><dd>{os.name}{os.accuracy !== null ? ` (${os.accuracy}% by Nmap)` : ""}</dd></>)}
        {o.data.reported_type && (<><dt>Reported type</dt><dd>{o.data.reported_type}</dd></>)}
        {o.data.reported_segments && o.data.reported_segments.length > 0 && (
          <><dt>Reported segment</dt><dd>{o.data.reported_segments.join(", ")}</dd></>
        )}
        {o.services.length > 0 && (
          <>
            <dt>Services</dt>
            <dd><ul className="plain">{o.services.map((s) => <li key={s.id} className="mono">{serviceText(s)} <span className="muted">{s.state}</span></li>)}</ul></dd>
          </>
        )}
      </dl>
      {o.suggested_asset_id && (
        <p className="small">
          Possible match: <strong>{o.suggested_asset_name}</strong> ({o.suggestion_reason}). Not merged unless you link it.
        </p>
      )}
      {canEdit && (
        <div className="row wrap">
          {o.suggested_asset_id && (
            <button className="primary" onClick={() => onReview({ action: "link", asset_id: o.suggested_asset_id! })}>
              Link to {o.suggested_asset_name}
            </button>
          )}
          <button className={o.suggested_asset_id ? "" : "primary"} onClick={() => onReview({ action: "accept_new" })}>
            Accept as new asset
          </button>
          <select value={linkTo} onChange={(e) => setLinkTo(e.target.value)} aria-label="Link to another asset">
            <option value="">Link to another asset…</option>
            {assets.map((a) => <option key={a.id} value={a.id}>{a.name}{a.primary_ip ? ` (${a.primary_ip})` : ""}</option>)}
          </select>
          <button disabled={!linkTo} onClick={() => onReview({ action: "link", asset_id: linkTo })}>Link</button>
          <button className="danger" onClick={() => onReview({ action: "reject" })}>Reject</button>
        </div>
      )}
    </article>
  );
}

function ReviewQueue() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const router = useRouter();
  const params = useSearchParams();
  const evidenceId = params.get("evidence") ?? "";
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const base = `/workspaces/${ws.id}`;
  const evidence = useQuery({ queryKey: ["evidence", ws.id], queryFn: () => api<Evidence[]>(`${base}/evidence`) });
  const obs = useQuery({
    queryKey: ["observations", ws.id, evidenceId],
    queryFn: () =>
      api<Page<HostObservation>>(`${base}/observations`, { query: { state: "pending", evidence_id: evidenceId, limit: 200 } }),
  });
  const assets = useQuery({
    queryKey: ["assets", ws.id, "link-options"],
    queryFn: () => api<Page<AssetSummary>>(`${base}/assets`, { query: { limit: 500, sort: "name" } }),
    enabled: ws.canEdit,
  });
  const refresh = () => {
    setSelected(new Set());
    void qc.invalidateQueries({ queryKey: ["observations", ws.id] });
    void qc.invalidateQueries({ queryKey: ["evidence", ws.id] });
    void qc.invalidateQueries({ queryKey: ["assets", ws.id] });
    void qc.invalidateQueries({ queryKey: ["map"] });
  };
  const review = useMutation({
    mutationFn: ({ id, r }: { id: string; r: Review }) =>
      api(`${base}/observations/${id}/review`, { method: "POST", body: r }),
    onSuccess: refresh,
    onError: (e) => setError(e.message),
  });
  const bulk = useMutation({
    mutationFn: (action: "accept_new" | "accept_suggested" | "reject") =>
      api<{ accepted: number; linked: number; rejected: number; skipped: number }>(`${base}/observations/review`, {
        method: "POST",
        body: { ids: [...selected], action },
      }),
    onSuccess: (r) => {
      setNotice(`${r.accepted} accepted as new, ${r.linked} linked, ${r.rejected} rejected, ${r.skipped} skipped.`);
      refresh();
    },
    onError: (e) => setError(e.message),
  });
  const items = obs.data?.items ?? [];
  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <main className="pad">
      <RoleSuggestions workspaceId={ws.id} canEdit={ws.canEdit} />
      <DeviceSuggestions workspaceId={ws.id} canEdit={ws.canEdit} />
      <h1>Review observations</h1>
      <p className="muted">
        Each card is what one piece of evidence said about a host. Accepting it creates or updates an asset with
        identifiers that point back to that evidence. Existing names, types and other analyst-set values are never
        overwritten. Rejected observations stay on record but out of the inventory.
      </p>
      <div className="row wrap">
        <label className="row">Evidence
          <select value={evidenceId} onChange={(e) => router.replace(`/w/${ws.id}/review${e.target.value ? `?evidence=${e.target.value}` : ""}`)}>
            <option value="">All evidence</option>
            {evidence.data?.map((e) => <option key={e.id} value={e.id}>{e.filename}</option>)}
          </select>
        </label>
        <span className="muted grow">{obs.data ? `${obs.data.total} waiting for review` : "Loading…"}</span>
        {ws.canEdit && items.length > 0 && (
          <>
            <button onClick={() => setSelected(selected.size === items.length ? new Set() : new Set(items.map((o) => o.id)))}>
              {selected.size === items.length ? "Clear selection" : "Select all shown"}
            </button>
            <button disabled={!selected.size || bulk.isPending} onClick={() => bulk.mutate("accept_suggested")}>Link selected to their matches</button>
            <button disabled={!selected.size || bulk.isPending} onClick={() => bulk.mutate("accept_new")}>Accept selected as new</button>
            <button className="danger" disabled={!selected.size || bulk.isPending} onClick={() => bulk.mutate("reject")}>Reject selected</button>
          </>
        )}
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {obs.data?.total === 0 && <p className="muted">Nothing waiting. Upload evidence on the Evidence tab.</p>}
      <div className="cards">
        {items.map((o) => (
          <ObservationCard
            key={o.id}
            o={o}
            canEdit={ws.canEdit}
            assets={assets.data?.items ?? []}
            selected={selected.has(o.id)}
            onToggle={() => toggle(o.id)}
            onReview={(r) => {
              setError("");
              setNotice("");
              review.mutate({ id: o.id, r });
            }}
          />
        ))}
      </div>
      {obs.data && obs.data.total > items.length && (
        <p className="muted">Showing the first {items.length}. Review these to see more.</p>
      )}
    </main>
  );
}

export default function ReviewPage() {
  return (
    <Suspense fallback={<main className="pad muted">Loading…</main>}>
      <ReviewQueue />
    </Suspense>
  );
}
