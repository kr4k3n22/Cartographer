"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ReactFlowProvider } from "@xyflow/react";
import { Plus, Route, X } from "lucide-react";
import { useCallback, useMemo, useRef, useState, type FormEvent } from "react";
import { AssetPanel, RelationshipPanel } from "@/components/DetailPanels";
import { MapCanvas, type NodeMove, type Overlays } from "@/components/MapCanvas";
import { AnnotationPanel, PathPanel, Section, TrafficPanel, VisibilityRow } from "@/components/map/Panels";
import { TimeScrubber, type TimeWindow } from "@/components/map/TimeScrubber";
import { Toolbar, type Tool } from "@/components/map/Toolbar";
import { colorVar } from "@/components/map/overlays";
import {
  ASSET_TYPES,
  api,
  label,
  type AdversaryPath,
  type Annotation,
  type AnnotationGeometry,
  type AnnotationKind,
  type AssetSummary,
  type MapActivity,
  type MapDetail,
  type MapInfo,
  type OverlayColor,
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
  const [tool, setToolState] = useState<Tool>("select");
  const [drawColor, setDrawColor] = useState<OverlayColor>("accent");
  const [drawLayer, setDrawLayer] = useState("Notes");
  const [hiddenLayers, setHiddenLayers] = useState<Set<string>>(new Set());
  const [hiddenPaths, setHiddenPaths] = useState<Set<string>>(new Set());
  const [showTraffic, setShowTraffic] = useState(false);
  const [showRelationships, setShowRelationships] = useState(true);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [highlightedHop, setHighlightedHop] = useState<string | null>(null);
  const [pickFrom, setPickFrom] = useState<string | null>(null);
  const [win, setWin] = useState<TimeWindow>(null);
  const [newMapName, setNewMapName] = useState<string | null>(null);
  const setTool = useCallback((t: Tool) => {
    setToolState(t);
    if (t !== "path") setPickFrom(null);
  }, []);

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

  const annotations = useQuery({
    queryKey: ["annotations", ws.id, mapId],
    queryFn: () => api<Annotation[]>(`${base}/maps/${mapId}/annotations`),
    enabled: !!mapId,
  });
  const paths = useQuery({ queryKey: ["paths", ws.id], queryFn: () => api<AdversaryPath[]>(`${base}/paths`) });
  // The window is rounded to the second so a drag does not create a new query per pixel.
  const winKey = win ? [Math.round(win.start / 1000), Math.round(win.end / 1000)] : null;
  const activity = useQuery({
    queryKey: ["map-activity", ws.id, mapId, winKey],
    queryFn: () =>
      api<MapActivity>(`${base}/maps/${mapId}/activity`, {
        query: win ? { start: new Date(win.start).toISOString(), end: new Date(win.end).toISOString() } : {},
      }),
    enabled: !!mapId && showTraffic,
    placeholderData: keepPreviousData,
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

  // --- drawings -------------------------------------------------------------------------------
  const annKey = ["annotations", ws.id, mapId];
  const createAnnotation = useMutation({
    mutationFn: (body: { kind: AnnotationKind; geometry: AnnotationGeometry }) =>
      api<Annotation>(`${base}/maps/${mapId}/annotations`, {
        method: "POST",
        body: { ...body, color: drawColor, layer: drawLayer },
      }),
    onSuccess: (a) => {
      qc.setQueryData<Annotation[]>(annKey, (old) => [...(old ?? []), a]);
      setSelected(`ann:${a.id}`);
      if (a.kind === "text" || a.kind === "note") setEditingId(a.id);
      setTool("select");
    },
    onError: (e) => setError(e.message),
  });
  const patchAnnotation = useMutation({
    mutationFn: ({ a, body }: { a: Annotation; body: Record<string, unknown> }) =>
      api<Annotation>(`${base}/annotations/${a.id}`, { method: "PATCH", body: { ...body, version: a.version } }),
    onMutate: ({ a, body }) => {
      // Apply moves and text at once so the drawing does not jump back while the request runs.
      qc.setQueryData<Annotation[]>(annKey, (old) =>
        (old ?? []).map((x) => (x.id === a.id ? ({ ...x, ...body } as Annotation) : x)),
      );
    },
    onSuccess: (a) => qc.setQueryData<Annotation[]>(annKey, (old) => (old ?? []).map((x) => (x.id === a.id ? a : x))),
    onError: (e) => {
      setError(e.message);
      void qc.invalidateQueries({ queryKey: annKey });
    },
  });
  const onDrawn = useCallback(
    (kind: AnnotationKind, geometry: AnnotationGeometry) => createAnnotation.mutate({ kind, geometry }),
    [createAnnotation],
  );

  // --- adversary paths ----------------------------------------------------------------------
  const createPath = useMutation({
    mutationFn: () =>
      api<AdversaryPath>(`${base}/paths`, {
        method: "POST",
        body: { name: `Path ${(paths.data?.length ?? 0) + 1}` },
      }),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ["paths", ws.id] });
      setActivePath(p.id);
      setSelected(`path:${p.id}`);
      setPickFrom(null);
      setTool("path");
    },
    onError: (e) => setError(e.message),
  });
  const addHop = useMutation({
    mutationFn: (hop: { pathId: string; source: string; target: string }) =>
      api<AdversaryPath>(`${base}/paths/${hop.pathId}/hops`, {
        method: "POST",
        body: { source_asset_id: hop.source, target_asset_id: hop.target },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["paths", ws.id] }),
    onError: (e) => setError(e.message),
  });
  const currentPath = paths.data?.find((p) => p.id === activePath) ?? null;
  const onPickAsset = useCallback(
    (assetId: string) => {
      if (!currentPath || !ws.canEdit) return;
      const lastHop = currentPath.hops[currentPath.hops.length - 1];
      const from = pickFrom ?? lastHop?.target_asset_id ?? null;
      if (from && from !== assetId) addHop.mutate({ pathId: currentPath.id, source: from, target: assetId });
      setPickFrom(assetId);
    },
    [currentPath, pickFrom, addHop, ws.canEdit],
  );

  const layers = useMemo(() => {
    const names = new Set<string>(["Notes"]);
    for (const a of annotations.data ?? []) names.add(a.layer);
    names.add(drawLayer);
    return [...names].sort((a, b) => a.localeCompare(b));
  }, [annotations.data, drawLayer]);

  const overlays: Overlays = useMemo(
    () => ({
      annotations: (annotations.data ?? []).filter((a) => !hiddenLayers.has(a.layer)),
      paths: (paths.data ?? []).filter((p) => !hiddenPaths.has(p.id)),
      highlightedHop,
      activity: showTraffic ? (activity.data ?? null) : null,
      showRelationships,
      editingId,
      pickedAsset: tool === "path" ? pickFrom : null,
      onGeometry: (a, g) => patchAnnotation.mutate({ a, body: { geometry: g } }),
      onText: (a, text) => patchAnnotation.mutate({ a, body: { body: text } }),
      onEditDone: () => setEditingId(null),
    }),
    [annotations.data, hiddenLayers, paths.data, hiddenPaths, highlightedHop, showTraffic, activity.data, showRelationships, editingId, tool, pickFrom, patchAnnotation],
  );

  const onSelect = useCallback((id: string | null) => {
    if (id?.startsWith("edit:")) {
      setSelected(`ann:${id.slice(5)}`);
      setEditingId(id.slice(5));
      return;
    }
    if (id?.startsWith("hop:")) {
      const [, pathId, hopId] = id.split(":");
      setActivePath(pathId ?? null);
      setHighlightedHop(hopId ?? null);
      setSelected(`path:${pathId}`);
      return;
    }
    setSelected(id);
  }, []);

  function toggle<T>(set: Set<T>, value: T): Set<T> {
    const next = new Set(set);
    if (next.has(value)) next.delete(value);
    else next.add(value);
    return next;
  }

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
  const selectedAnn = selected?.startsWith("ann:")
    ? annotations.data?.find((a) => `ann:${a.id}` === selected)
    : undefined;
  const selectedPath = selected?.startsWith("path:") ? paths.data?.find((p) => `path:${p.id}` === selected) : undefined;
  const selectedAct = selected?.startsWith("act:")
    ? activity.data?.edges.find((e) => `act:${e.source_asset_id}:${e.target_asset_id}` === selected)
    : undefined;
  const annCount = (layer: string) => (annotations.data ?? []).filter((a) => a.layer === layer).length;

  return (
    <div className={`workbench map-workbench ${selected ? "" : "no-detail"}`}>
      <aside aria-label="Maps, layers and palette" className="map-left">
        <div className="map-picker">
          <select className="grow" value={mapId ?? ""} aria-label="Map" onChange={(e) => { setMapId(e.target.value); setSelected(null); }}>
            {maps.data?.length === 0 && <option value="">No maps yet</option>}
            {maps.data?.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
          {ws.canEdit && (
            <button className="icon" aria-label="New map" title="New map" onClick={() => setNewMapName("")}><Plus size={15} /></button>
          )}
        </div>
        {newMapName !== null && (
          <form
            className="row mb-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (newMapName.trim()) createMap.mutate(newMapName.trim());
              setNewMapName(null);
            }}
          >
            <input autoFocus className="grow" placeholder="Name for the new map" value={newMapName} maxLength={200} onChange={(e) => setNewMapName(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setNewMapName(null)} />
            <button className="primary" disabled={!newMapName.trim()}>Create</button>
          </form>
        )}

        {mapId && (
          <Section title="Layers">
            <ul className="plain">
              <VisibilityRow visible={showRelationships} onToggle={() => setShowRelationships((v) => !v)}>
                <span className="legend-line rel" aria-hidden="true" />Relationships
              </VisibilityRow>
              <VisibilityRow visible={showTraffic} onToggle={() => setShowTraffic((v) => !v)}>
                <span className="legend-line traffic" aria-hidden="true" />Observed traffic
              </VisibilityRow>
              {layers.map((l) => (
                <VisibilityRow
                  key={l}
                  visible={!hiddenLayers.has(l)}
                  onToggle={() => setHiddenLayers((h) => toggle(h, l))}
                  onClick={() => setDrawLayer(l)}
                  active={drawLayer === l}
                >
                  <span className="legend-square" aria-hidden="true" />
                  <span className="grow truncate">{l}</span>
                  <span className="muted small">{annCount(l)}</span>
                </VisibilityRow>
              ))}
            </ul>
            {ws.canEdit && (
              <form
                className="row mt-1"
                onSubmit={(e) => {
                  e.preventDefault();
                  const f = new FormData(e.currentTarget);
                  const name = String(f.get("layer") ?? "").trim();
                  if (name) setDrawLayer(name);
                  e.currentTarget.reset();
                }}
              >
                <input name="layer" className="grow" placeholder="New drawing layer" maxLength={64} />
                <button>Add</button>
              </form>
            )}
            <p className="muted small mt-1 mb-0">New drawings go on <strong>{drawLayer}</strong>. Click a layer to draw on it.</p>
          </Section>
        )}

        {mapId && (
          <Section
            title="Adversary paths"
            action={ws.canEdit ? (
              <button className="ghost icon !size-6" aria-label="New adversary path" title="New adversary path" onClick={() => createPath.mutate()}>
                <Plus size={14} />
              </button>
            ) : undefined}
          >
            <ul className="plain">
              {(paths.data ?? []).map((p) => (
                <VisibilityRow
                  key={p.id}
                  visible={!hiddenPaths.has(p.id)}
                  onToggle={() => setHiddenPaths((h) => toggle(h, p.id))}
                  onClick={() => { setActivePath(p.id); setSelected(`path:${p.id}`); }}
                  active={activePath === p.id}
                >
                  <span className="dot static" style={{ background: colorVar(p.color) }} aria-hidden="true" />
                  <span className="grow truncate">{p.name}</span>
                  <span className={`badge ${p.status === "confirmed" ? "critical" : p.status === "disproven" ? "" : "assert"}`}>{p.status}</span>
                </VisibilityRow>
              ))}
            </ul>
            {paths.data?.length === 0 && (
              <p className="muted small m-0">
                Sketch how an adversary moved: create a path, then click assets in order.
              </p>
            )}
          </Section>
        )}

        {ws.canEdit && mapId && (
          <Section title="New asset" open={false}>
            <form className="stack" onSubmit={submitAsset}>
              <input name="name" placeholder="Name or IP" required />
              <select name="asset_type" defaultValue="unknown">
                {ASSET_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
              </select>
              <input name="ip" placeholder="IP address (optional)" />
              <button className="primary" disabled={createAsset.isPending}>Add to map</button>
            </form>
          </Section>
        )}
        <Section title="Assets">
          <input placeholder="Filter by name or identifier" value={filter} onChange={(e) => setFilter(e.target.value)} className="w-full" />
          <ul className="list small mt-1">
            {assets.data?.items.map((a) => (
              <li key={a.id}>
                <button className="grow ghost !h-6 !px-0 !font-normal" onClick={() => setSelected(`asset:${a.id}`)}>
                  <span className="truncate">{a.name}</span> <span className="muted mono">{a.primary_ip ?? ""}</span>
                </button>
                {ws.canEdit && mapId && !onMap.has(a.id) && <button className="!h-6" onClick={() => place("asset", a.id)}>Place</button>}
              </li>
            ))}
          </ul>
        </Section>
        <Section title="Segments" open={false}>
          <ul className="list small">
            {segments.data?.map((s) => (
              <li key={s.id}>
                <span className="grow">{s.name} <span className="muted mono">{s.cidr ?? label(s.kind)}</span></span>
                {ws.canEdit && mapId && !onMap.has(s.id) && <button className="!h-6" onClick={() => place("segment", s.id)}>Place</button>}
              </li>
            ))}
            {segments.data?.length === 0 && <li className="muted">Add segments on the Segments tab.</li>}
          </ul>
        </Section>
        <p className="muted small map-help">
          {ws.canEdit
            ? "Drag between two assets to add a relationship. Ctrl+Z and Ctrl+Shift+Z undo and redo moves. Double-click a drawing to edit its text. "
            : "You have read-only access to this workspace. "}
          Dashed lines are asserted or inferred, solid lines observed or confirmed. Dotted moving lines are observed traffic.
        </p>
      </aside>

      <section
        className={`canvas map-canvas ${showTraffic && activity.data?.range_start ? "has-scrubber" : ""}`}
        aria-label="Network map"
      >
        {error && (
          <p className="map-error error" role="alert">
            {error} <button className="link" onClick={() => setError("")}>Dismiss</button>
          </p>
        )}
        {!mapId && maps.isSuccess && (
          <div className="pad">
            <p>This workspace has no maps yet.</p>
            {ws.canEdit && <button className="primary" onClick={() => createMap.mutate("Main map")}>Create a map</button>}
          </div>
        )}
        {detail.data && (
          <ReactFlowProvider>
            {ws.canEdit && <Toolbar tool={tool} onTool={setTool} color={drawColor} onColor={setDrawColor} />}
            {tool === "path" && (
              <div className="map-hint" role="status">
                <Route size={14} />
                {currentPath
                  ? <>Adding hops to <strong>{currentPath.name}</strong>. Click assets in order{pickFrom ? `, starting from ${assetName(pickFrom)}` : ""}. Esc to finish.</>
                  : <>Choose or create an adversary path in the left panel first.</>}
              </div>
            )}
            <MapCanvas
              detail={detail.data}
              canEdit={ws.canEdit}
              selectedId={selected}
              onSelect={onSelect}
              onMoved={onMoved}
              onResized={onResized}
              onConnect={onConnect}
              onUndo={onUndo}
              onRedo={onRedo}
              overlays={overlays}
              tool={tool}
              drawColor={drawColor}
              onDrawn={onDrawn}
              onPickAsset={onPickAsset}
            />
            {showTraffic && activity.data && activity.data.range_start && (
              <TimeScrubber activity={activity.data} win={win} onWindow={setWin} />
            )}
            {showTraffic && activity.data && !activity.data.range_start && (
              <div className="map-hint bottom" role="status">
                No connection records involve the assets on this map yet. Import Zeek logs, flows or a capture on the
                Evidence page, or connect a live source.
              </div>
            )}
          </ReactFlowProvider>
        )}
      </section>

      <aside className="right" aria-label="Details" hidden={!selected}>
        <button className="ghost icon detail-close" aria-label="Close details" onClick={() => setSelected(null)}>
          <X size={15} />
        </button>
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
        {selectedAnn && (
          <AnnotationPanel
            key={selectedAnn.id}
            workspaceId={ws.id}
            annotation={selectedAnn}
            layers={layers}
            onChanged={() => void qc.invalidateQueries({ queryKey: annKey })}
            onDeleted={() => { setSelected(null); void qc.invalidateQueries({ queryKey: annKey }); }}
            onEdit={() => setEditingId(selectedAnn.id)}
          />
        )}
        {selectedPath && (
          <PathPanel
            key={selectedPath.id}
            workspaceId={ws.id}
            path={selectedPath}
            canEdit={ws.canEdit}
            picking={tool === "path" && activePath === selectedPath.id}
            onPick={() => { setActivePath(selectedPath.id); setPickFrom(null); setTool(tool === "path" ? "select" : "path"); }}
            highlightedHop={highlightedHop}
            onHighlightHop={setHighlightedHop}
            onChanged={() => undefined}
            onDeleted={() => { setSelected(null); setActivePath(null); setTool("select"); }}
          />
        )}
        {selectedAct && (
          <TrafficPanel
            workspaceId={ws.id}
            edge={selectedAct}
            sourceName={assetName(selectedAct.source_asset_id)}
            targetName={assetName(selectedAct.target_asset_id)}
            sourceIp={detail.data?.assets.find((a) => a.id === selectedAct.source_asset_id)?.primary_ip ?? null}
          />
        )}
      </aside>
    </div>
  );
}
