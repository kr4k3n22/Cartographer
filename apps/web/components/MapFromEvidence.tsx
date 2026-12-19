"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { api, type MapInfo } from "@/lib/api";

export interface MapFromEvidenceResult {
  map_id: string;
  map_created: boolean;
  accepted: number;
  linked: number;
  left_for_review: number;
  placed: number;
  already_on_map: number;
  groups: number;
  truncated: boolean;
}

/** Accept what a file or live source proposed and place it on a map, then open that map with
 *  the observed-traffic layer on. The server decides what is accepted, linked or left. */
export function MapFromEvidence({
  workspaceId,
  evidenceIds,
  sourceId,
  defaultName,
  onCancel,
}: {
  workspaceId: string;
  evidenceIds?: string[];
  sourceId?: string;
  defaultName: string;
  onCancel: () => void;
}) {
  const base = `/workspaces/${workspaceId}`;
  const qc = useQueryClient();
  const maps = useQuery({ queryKey: ["maps", workspaceId], queryFn: () => api<MapInfo[]>(`${base}/maps`) });
  const [target, setTarget] = useState("new");
  const [name, setName] = useState(defaultName.slice(0, 200));
  const [error, setError] = useState("");
  const [result, setResult] = useState<MapFromEvidenceResult | null>(null);

  const run = useMutation({
    mutationFn: () =>
      api<MapFromEvidenceResult>(`${base}/maps/from-evidence`, {
        method: "POST",
        body: {
          evidence_ids: evidenceIds ?? [],
          source_id: sourceId ?? null,
          ...(target === "new" ? { map_name: name } : { map_id: target }),
        },
      }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["maps", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["observations", workspaceId] });
      void qc.invalidateQueries({ queryKey: ["evidence", workspaceId] });
      setResult(r);
    },
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    run.mutate();
  }

  if (result) {
    const r = result;
    return (
      <div className="stack small" role="status">
        <p>
          {r.accepted} new {r.accepted === 1 ? "asset" : "assets"}, {r.linked} linked to existing
          assets. {r.placed} placed on the map in {r.groups} network {r.groups === 1 ? "group" : "groups"}
          {r.already_on_map > 0 ? `, ${r.already_on_map} already there` : ""}.
        </p>
        {r.left_for_review > 0 && (
          <p>
            {r.left_for_review} matched an existing asset only by address or name and are waiting
            in <Link href={`/w/${workspaceId}/review`}>Review</Link>.
          </p>
        )}
        {r.truncated && <p className="warn">Only the first 5,000 hosts were handled. Run it again to continue.</p>}
        <div className="row">
          <Link className="button-link" href={`/w/${workspaceId}?map=${r.map_id}&traffic=1`}>Open the map</Link>
          <button type="button" className="ghost" onClick={onCancel}>Close</button>
        </div>
      </div>
    );
  }

  return (
    <form className="stack small" onSubmit={submit} style={{ maxWidth: 640 }}>
      <p className="muted">
        Hosts this evidence proposed are accepted as new assets, or linked to an existing asset when
        they share a MAC address, host name, FQDN or serial with exactly one asset. A host that
        matches an existing asset only by IP address or name stays in Review for you to decide. All
        of them are placed on the map grouped by network, and the map opens with the observed-traffic
        layer on. No relationships are created.
      </p>
      <label className="field">Map
        <select value={target} onChange={(e) => setTarget(e.target.value)}>
          <option value="new">New map</option>
          {maps.data?.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
        </select>
      </label>
      {target === "new" && (
        <label className="field">Name of the new map
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />
        </label>
      )}
      <div className="row">
        <button className="primary" disabled={run.isPending}>{run.isPending ? "Building…" : "Build map"}</button>
        <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
        {error && <span className="error" role="alert">{error}</span>}
      </div>
    </form>
  );
}
