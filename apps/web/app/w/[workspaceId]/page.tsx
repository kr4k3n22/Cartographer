"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ReactFlowProvider } from "@xyflow/react";
import { useCallback, useMemo, useRef, useState, type FormEvent } from "react";
import { AssetPanel, RelationshipPanel } from "@/components/DetailPanels";
import { MapCanvas, type NodeMove } from "@/components/MapCanvas";
import {
  ASSET_TYPES,
  api,
  label,
  type AssetSummary,
  type MapDetail,
  type MapInfo,
  type Page,
  type Relationship,
  type Segment,
} from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

type LayoutBody = {
  upsert?: { asset_id?: string; segment_id?: string; x: number; y: number; width?: number; height?: number }[];
  remove_asset_ids?: string[];
  remove_segment_ids?: string[];
};

export default function MapPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [chosenMapId, setMapId] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");
  const undoStack = useRef<NodeMove[][]>([]);
  const redoStack = useRef<NodeMove[][]>([]);

  const maps = useQuery({ queryKey: ["maps", ws.id], queryFn: () => api<MapInfo[]>(`${base}/maps`) });
  const segments = useQuery({ queryKey: ["segments", ws.id], queryFn: () => api<Segment[]>(`${base}/segments`) });
  const assets = useQuery({
    queryKey: ["assets", ws.id, "palette", filter],
    queryFn: () => api<Page<AssetSummary>>(`${base}/assets`, { query: { q: filter, limit: 200 } }),
  });
  const mapId = chosenMapId ?? maps.data?.[0]?.id ?? null;
  const detail = useQuery({
    queryKey: ["map", ws.id, mapId],
    queryFn: () => api<MapDetail>(`${base}/maps/${mapId}`),
    enabled: !!mapId,
  });

  const layout = useMutation({
    mutationFn: (body: LayoutBody) => api(`${base}/maps/${mapId}/layout`, { method: "PUT", body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["map", ws.id, mapId] }),
    onError: (e) => setError(e.message),
  });

  const applyMoves = useCallback(
    (moves: NodeMove[], to: "from" | "to") => {
      layout.mutate({
        upsert: moves.map((m) => {
          const current = detail.data?.nodes.find((n) => (m.kind === "asset" ? n.asset_id : n.segment_id) === m.id);
          return {
            ...(m.kind === "asset" ? { asset_id: m.id } : { segment_id: m.id }),
            ...m[to],
            ...(current?.width ? { width: current.width } : {}),
            ...(current?.height ? { height: current.height } : {}),
          };
        }),
      });
    },
    [layout, detail.data],
  );

  const onMoved = useCallback(
    (moves: NodeMove[]) => {
      undoStack.current.push(moves);
      redoStack.current = [];
      applyMoves(moves, "to");
    },
    [applyMoves],
  );
  const onUndo = useCallback(() => {
    const moves = undoStack.current.pop();
    if (!moves) return;
    redoStack.current.push(moves);
    applyMoves(moves, "from");
  }, [applyMoves]);
  const onRedo = useCallback(() => {
    const moves = redoStack.current.pop();
    if (!moves) return;
    undoStack.current.push(moves);
    applyMoves(moves, "to");
  }, [applyMoves]);

  const onResized = useCallback(
    (segmentId: string, width: number, height: number) => {
      const node = detail.data?.nodes.find((n) => n.segment_id === segmentId);
      if (node) layout.mutate({ upsert: [{ segment_id: segmentId, x: node.x, y: node.y, width, height }] });
    },
    [layout, detail.data],
  );

  const connect = useMutation({
    mutationFn: (pair: { source: string; target: string }) =>
      api<Relationship>(`${base}/relationships`, {
        method: "POST",
        body: { source_asset_id: pair.source, target_asset_id: pair.target, rel_type: "connected_to" },
      }),
    onSuccess: (rel) => {
      void qc.invalidateQueries({ queryKey: ["map", ws.id, mapId] });
      setSelected(`rel:${rel.id}`);
    },
    onError: (e) => setError(e.message),
  });
  const onConnect = useCallback(
    (source: string, target: string) => connect.mutate({ source, target }),
    [connect],
  );

  const createMap = useMutation({
    mutationFn: (name: string) => api<MapInfo>(`${base}/maps`, { method: "POST", body: { name } }),
    onSuccess: (m) => {
      void qc.invalidateQueries({ queryKey: ["maps", ws.id] });
      setMapId(m.id);
    },
    onError: (e) => setError(e.message),
  });

  const createAsset = useMutation({
    mutationFn: async (body: Record<string, unknown>) => {
      const created = await api<{ asset: AssetSummary; duplicate_warnings: { asset_name: string; reason: string }[] }>(
        `${base}/assets`,
        { method: "POST", body },
      );
      if (mapId) {
        const count = detail.data?.nodes.length ?? 0;
        await api(`${base}/maps/${mapId}/layout`, {
          method: "PUT",
          body: { upsert: [{ asset_id: created.asset.id, x: 40 + (count % 6) * 190, y: 40 + Math.floor(count / 6) * 110 }] },
        });
      }
      return created;
    },
    onSuccess: (created) => {
      void qc.invalidateQueries({ queryKey: ["map", ws.id, mapId] });
      void qc.invalidateQueries({ queryKey: ["assets", ws.id] });
      setSelected(`asset:${created.asset.id}`);
      setError(
        created.duplicate_warnings.length
          ? `Created. Possible duplicates: ${created.duplicate_warnings.map((d) => `${d.asset_name} (${d.reason})`).join("; ")}`
          : "",
      );
    },
    onError: (e) => setError(e.message),
  });

  const onMap = useMemo(() => {
    const ids = new Set<string>();
    for (const n of detail.data?.nodes ?? []) ids.add(n.asset_id ?? n.segment_id ?? "");
    return ids;
  }, [detail.data]);

  function place(kind: "asset" | "segment", id: string) {
    const count = detail.data?.nodes.length ?? 0;
    const pos = { x: 40 + (count % 6) * 190, y: 40 + Math.floor(count / 6) * 110 };
    layout.mutate({
      upsert: [kind === "asset" ? { asset_id: id, ...pos } : { segment_id: id, ...pos, width: 360, height: 240 }],
    });
  }

  function submitAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const ip = String(f.get("ip")).trim();
    const identifiers = ip ? [{ kind: ip.includes(":") ? "ipv6" : "ipv4", value: ip }] : [];
    createAsset.mutate({ name: f.get("name"), asset_type: f.get("asset_type"), identifiers });
    event.currentTarget.reset();
  }

  const assetName = (id: string) =>
    detail.data?.assets.find((a) => a.id === id)?.name ?? assets.data?.items.find((a) => a.id === id)?.name ?? id;
  const selectedRel = selected?.startsWith("rel:")
    ? detail.data?.relationships.find((r) => `rel:${r.id}` === selected)
    : undefined;

  return (
    <div className="workbench">
      <aside aria-label="Maps and palette">
        <h3>Map</h3>
        <div className="row">
          <select className="grow" value={mapId ?? ""} onChange={(e) => { setMapId(e.target.value); setSelected(null); }}>
            {maps.data?.length === 0 && <option value="">No maps yet</option>}
            {maps.data?.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
          {ws.canEdit && (
            <button onClick={() => { const n = window.prompt("Name for the new map"); if (n) createMap.mutate(n); }}>New</button>
          )}
        </div>
        {ws.canEdit && mapId && (
          <>
            <h3>New asset</h3>
            <form className="stack" onSubmit={submitAsset}>
              <input name="name" placeholder="Name or IP" required />
              <select name="asset_type" defaultValue="unknown">
                {ASSET_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
              </select>
              <input name="ip" placeholder="IP address (optional)" />
              <button className="primary" disabled={createAsset.isPending}>Add to map</button>
            </form>
          </>
        )}
        <h3>Assets</h3>
        <input placeholder="Filter by name or identifier" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ width: "100%" }} />
        <ul className="list small">
          {assets.data?.items.map((a) => (
            <li key={a.id}>
              <button className="grow" style={{ textAlign: "left", border: 0, background: "none", padding: 0 }}
                onClick={() => setSelected(`asset:${a.id}`)}>
                {a.name} <span className="muted">{a.primary_ip ?? ""}</span>
              </button>
              {ws.canEdit && mapId && !onMap.has(a.id) && <button onClick={() => place("asset", a.id)}>Place</button>}
            </li>
          ))}
        </ul>
        <h3>Segments</h3>
        <ul className="list small">
          {segments.data?.map((s) => (
            <li key={s.id}>
              <span className="grow">{s.name} <span className="muted">{s.cidr ?? label(s.kind)}</span></span>
              {ws.canEdit && mapId && !onMap.has(s.id) && <button onClick={() => place("segment", s.id)}>Place</button>}
            </li>
          ))}
          {segments.data?.length === 0 && <li className="muted">Add segments on the Segments tab.</li>}
        </ul>
        <p className="muted small">
          {ws.canEdit
            ? "Drag between two assets to add a relationship. Ctrl+Z and Ctrl+Shift+Z undo and redo moves. "
            : "You have read-only access to this workspace. "}
          Dashed lines are asserted or inferred, solid lines observed or confirmed.
        </p>
      </aside>

      <section className="canvas" aria-label="Network map">
        {error && <p className="pad error" role="alert" style={{ position: "absolute", zIndex: 5 }}>{error}</p>}
        {!mapId && maps.isSuccess && (
          <div className="pad">
            <p>This workspace has no maps yet.</p>
            {ws.canEdit && <button className="primary" onClick={() => createMap.mutate("Main map")}>Create a map</button>}
          </div>
        )}
        {detail.data && (
          <ReactFlowProvider>
            <MapCanvas
              detail={detail.data}
              canEdit={ws.canEdit}
              selectedId={selected}
              onSelect={setSelected}
              onMoved={onMoved}
              onResized={onResized}
              onConnect={onConnect}
              onUndo={onUndo}
              onRedo={onRedo}
            />
          </ReactFlowProvider>
        )}
      </section>

      <aside className="right" aria-label="Details">
        {!selected && <p className="muted">Select an asset or relationship to see its details.</p>}
        {selected?.startsWith("asset:") && (
          <AssetPanel
            key={selected}
            workspaceId={ws.id}
            assetId={selected.slice(6)}
            canEdit={ws.canEdit}
            segments={segments.data ?? []}
            {...(onMap.has(selected.slice(6))
              ? { onRemoveFromMap: () => { layout.mutate({ remove_asset_ids: [selected.slice(6)] }); setSelected(null); } }
              : {})}
            onDeleted={() => setSelected(null)}
          />
        )}
        {selected?.startsWith("segment:") && (
          <div className="stack">
            <h2>{detail.data?.segments.find((s) => `segment:${s.id}` === selected)?.name}</h2>
            <p className="muted small">Edit segment details on the Segments tab.</p>
            {ws.canEdit && (
              <div><button onClick={() => { layout.mutate({ remove_segment_ids: [selected.slice(8)] }); setSelected(null); }}>Remove from this map</button></div>
            )}
          </div>
        )}
        {selectedRel && (
          <RelationshipPanel
            workspaceId={ws.id}
            relationship={selectedRel}
            assetName={assetName}
            canEdit={ws.canEdit}
            onDeleted={() => setSelected(null)}
          />
        )}
      </aside>
    </div>
  );
}
