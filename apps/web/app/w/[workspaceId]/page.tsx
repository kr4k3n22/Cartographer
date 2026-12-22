"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ReactFlowProvider } from "@xyflow/react";
import { Check, Link2, Plus, Route, X } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { readMapUrl, writeMapUrl } from "@/lib/mapUrl";
import { AssetPanel, RelationshipPanel } from "@/components/DetailPanels";
import { ExplainSelection, SegmentInsight } from "@/components/BlastRadius";
import { hopTone, hops, type BlastRadius } from "@/lib/blast";
import { MapCanvas, type MapView, type NodeMove, type Overlays } from "@/components/MapCanvas";
import { ViewPanel } from "@/components/map/ViewPanel";
import { AiProposalsPanel, AiSuggestionPanel, useAiSuggestions } from "@/components/map/AiProposals";
import {
  applyFilter, cluster, filterActive, LAYOUTS, tone,
  type ColorBy, type LayoutKind, type LayoutResult, type MapFilter,
} from "@/components/map/views";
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

/** Above this many assets, a map opens with its segments folded. */
const LARGE_MAP = 800;

type LayoutBody = {
  upsert?: { asset_id?: string; segment_id?: string; x: number; y: number; width?: number; height?: number }[];
  remove_asset_ids?: string[];
  remove_segment_ids?: string[];
};

export default function MapPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const searchParams = useSearchParams();
  // The view (map, selection, layers, filters, time window, viewport) is read from the URL once,
  // then written back as it changes, so the address bar always holds a shareable link.
  const [initial] = useState(() => readMapUrl(new URLSearchParams(searchParams.toString())));
  const [chosenMapId, setMapId] = useState<string | null>(initial.map);
  const [selected, setSelected] = useState<string | null>(initial.selected);
  const [blast, setBlast] = useState<{ owner: string; radius: BlastRadius } | null>(null);
  const [filter, setFilter] = useState("");
  const [error, setError] = useState("");
  const undoStack = useRef<NodeMove[][]>([]);
  const redoStack = useRef<NodeMove[][]>([]);
  const [tool, setToolState] = useState<Tool>("select");
  const [drawColor, setDrawColor] = useState<OverlayColor>("accent");
  const [drawLayer, setDrawLayer] = useState("Notes");
  const [hiddenLayers, setHiddenLayers] = useState<Set<string>>(() => new Set(initial.hiddenLayers));
  const [hiddenPaths, setHiddenPaths] = useState<Set<string>>(() => new Set(initial.hiddenPaths));
  const [showTraffic, setShowTraffic] = useState(initial.traffic);
  const [showRelationships, setShowRelationships] = useState(initial.relationships);
  const [showAi, setShowAi] = useState(true);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [highlightedHop, setHighlightedHop] = useState<string | null>(null);
  const [pickFrom, setPickFrom] = useState<string | null>(null);
  const [win, setWin] = useState<TimeWindow>(initial.window);
  // Live: the map shows the newest stretch of records and refreshes while it is on.
  const [liveMinutes, setLiveMinutes] = useState<number | null>(null);
  const [newMapName, setNewMapName] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ kind: LayoutKind; result: LayoutResult } | null>(null);
  const [mapFilter, setMapFilter] = useState<MapFilter>(() => ({
    hiddenTypes: initial.hiddenTypes,
    minCriticality: initial.minCriticality,
    tag: initial.tag,
    hiddenRelTypes: initial.hiddenRelTypes,
    hideIsolated: initial.hideIsolated,
  }));
  const [colorBy, setColorBy] = useState<ColorBy>(initial.colorBy);
  const [folded, setFolded] = useState<Set<string>>(() => new Set(initial.folded));
  const [viewport, setViewport] = useState(initial.viewport);
  // The URL's viewport applies to the map it was saved with, once.
  const [urlViewport, setUrlViewport] = useState(initial.viewport);
  const [copied, setCopied] = useState(false);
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
    queryKey: ["map-activity", ws.id, mapId, liveMinutes ? `live:${liveMinutes}` : winKey],
    queryFn: () =>
      api<MapActivity>(`${base}/maps/${mapId}/activity`, {
        query: liveMinutes
          ? { last_minutes: liveMinutes }
          : win
            ? { start: new Date(win.start).toISOString(), end: new Date(win.end).toISOString() }
            : {},
      }),
    enabled: !!mapId && showTraffic,
    placeholderData: keepPreviousData,
    refetchInterval: liveMinutes && showTraffic ? 10_000 : false,
  });
  const liveWin: TimeWindow =
    liveMinutes && activity.data?.window_start && activity.data.window_end
      ? { start: Date.parse(activity.data.window_start), end: Date.parse(activity.data.window_end) }
      : null;
  const chooseWindow = useCallback((w: TimeWindow) => {
    // Choosing a period by hand leaves the live view.
    setLiveMinutes(null);
    setWin(w);
  }, []);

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

  const aiSuggestions = useAiSuggestions(ws.id, mapId, true);
  const aiPending = useMemo(() => aiSuggestions.data ?? [], [aiSuggestions.data]);
  const overlays: Overlays = useMemo(
    () => ({
      aiSuggestions: showAi ? aiPending : [],
      annotations: (annotations.data ?? []).filter((a) => !hiddenLayers.has(a.layer)),
      paths: (paths.data ?? []).filter((p) => !hiddenPaths.has(p.id)),
      highlightedHop,
      activity: showTraffic ? (activity.data ?? null) : null,
      live: liveMinutes !== null,
      showRelationships,
      editingId,
      pickedAsset: tool === "path" ? pickFrom : null,
      onGeometry: (a, g) => patchAnnotation.mutate({ a, body: { geometry: g } }),
      onText: (a, text) => patchAnnotation.mutate({ a, body: { body: text } }),
      onEditDone: () => setEditingId(null),
    }),
    [annotations.data, hiddenLayers, paths.data, hiddenPaths, highlightedHop, showTraffic, activity.data, liveMinutes, showRelationships, editingId, tool, pickFrom, patchAnnotation, showAi, aiPending],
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

  const mapAssets = useMemo(() => {
    const byId = new Map((detail.data?.assets ?? []).map((a) => [a.id, a]));
    return (detail.data?.nodes ?? []).flatMap((n) => (n.asset_id && byId.has(n.asset_id) ? [byId.get(n.asset_id) as AssetSummary] : []));
  }, [detail.data]);
  const mapSegmentIds = useMemo(
    () => (detail.data?.nodes ?? []).flatMap((n) => (n.segment_id ? [n.segment_id] : [])),
    [detail.data],
  );

  const blastSeedText = blast
    ? blast.radius.assets.filter((a) => a.hop === 0).map((a) => a.name).slice(0, 3).join(", ") +
      (blast.radius.seeds.length > 3 ? ` and ${blast.radius.seeds.length - 3} more` : "")
    : "";
  const blastOffMap = blast ? blast.radius.assets.filter((a) => !onMap.has(a.id)).length : 0;

  const view: MapView = useMemo(() => {
    const rels = detail.data?.relationships ?? [];
    const filtered = filterActive(mapFilter) ? applyFilter(mapAssets, rels, mapFilter) : null;
    const segs = new Map((segments.data ?? []).map((s) => [s.id, s]));
    // While a blast radius is shown it takes over the colours: seeds, hop 1, further hops, and
    // everything it does not reach drawn faint.
    const reach = blast ? hops(blast.radius) : null;
    const tones = new Map(mapAssets.map((a) => [a.id, reach ? hopTone(reach.get(a.id)) : tone(a, colorBy, segs)]));
    const live = new Set([...folded].filter((id) => mapSegmentIds.includes(id)));
    // Folding works on what the filter leaves, so hidden assets do not come back as counts.
    const shownAssets = filtered ? mapAssets.filter((a) => filtered.assets.has(a.id)) : mapAssets;
    const shownRels = filtered ? rels.filter((r) => filtered.relationships.has(r.id)) : rels;
    return {
      visibleAssets: filtered?.assets ?? null,
      visibleRelationships: filtered?.relationships ?? null,
      tones,
      folded: cluster(shownAssets, shownRels, mapSegmentIds, live),
      preview: preview?.result ?? null,
    };
  }, [detail.data, mapAssets, mapSegmentIds, mapFilter, colorBy, segments.data, folded, preview, blast]);

  const [arranging, setArranging] = useState<LayoutKind | null>(null);
  // Large maps open with their segments folded, so the first view is readable and quick.
  const [autoFoldedFor, setAutoFoldedFor] = useState<string | null>(initial.map && initial.folded.length ? initial.map : null);
  if (detail.data && mapId && autoFoldedFor !== mapId) {
    setAutoFoldedFor(mapId);
    if (mapAssets.length > LARGE_MAP && mapSegmentIds.length) setFolded(new Set(mapSegmentIds));
  }

  const worker = useRef<Worker | null>(null);
  const request = useRef(0);
  useEffect(() => () => worker.current?.terminate(), []);

  function startPreview(kind: LayoutKind) {
    const shown = mapAssets.filter((a) => (!view.visibleAssets || view.visibleAssets.has(a.id)) && !view.folded.hidden.has(a.id));
    const center = selected?.startsWith("asset:") ? selected.slice(6) : null;
    const start = (detail.data?.nodes ?? []).flatMap((n) => (n.asset_id ? [[n.asset_id, { x: n.x, y: n.y }] as [string, { x: number; y: number }]] : []));
    const mapSegments = (segments.data ?? []).filter((s) => mapSegmentIds.includes(s.id) && !folded.has(s.id));
    const id = ++request.current;
    setArranging(kind);
    if (!worker.current) {
      worker.current = new Worker(new URL("../../../components/map/layout.worker.ts", import.meta.url), { type: "module" });
    }
    worker.current.onmessage = (e: MessageEvent<{ id: number; result?: LayoutResult; error?: string }>) => {
      if (e.data.id !== request.current) return; // a newer request replaced this one
      setArranging(null);
      if (e.data.error || !e.data.result) setError(`Layout failed: ${e.data.error ?? "no result"}`);
      else setPreview({ kind, result: e.data.result });
    };
    worker.current.postMessage({
      id, kind, assets: shown, relationships: detail.data?.relationships ?? [], mapSegments,
      allSegments: segments.data ?? [], center, start,
    });
  }

  function keepPreview() {
    if (!preview || !detail.data) return;
    const moves: NodeMove[] = [];
    for (const n of detail.data.nodes) {
      const p = n.asset_id ? preview.result.assets.get(n.asset_id) : n.segment_id ? preview.result.segments.get(n.segment_id) : undefined;
      if (!p) continue;
      moves.push({ kind: n.asset_id ? "asset" : "segment", id: (n.asset_id ?? n.segment_id) as string, from: { x: n.x, y: n.y }, to: { x: p.x, y: p.y } });
    }
    const sized = [...preview.result.segments.entries()];
    if (sized.length) {
      // Segment boxes change size as well as position; save both in one request.
      layout.mutate({
        upsert: [
          ...moves.filter((m) => m.kind === "asset").map((m) => ({ asset_id: m.id, ...m.to })),
          ...sized.map(([id, b]) => ({ segment_id: id, x: b.x, y: b.y, width: b.width, height: b.height })),
        ],
      });
    } else {
      applyMoves(moves, "to");
    }
    undoStack.current.push(moves);
    redoStack.current = [];
    setPreview(null);
  }

  const addSegmentMembers = useMutation({
    mutationFn: async (segmentId: string) => {
      const node = detail.data?.nodes.find((n) => n.segment_id === segmentId);
      const page = await api<Page<AssetSummary>>(`${base}/assets`, { query: { segment_id: segmentId, limit: 500 } });
      const missing = page.items.filter((a) => !onMap.has(a.id));
      const cols = Math.max(1, Math.min(6, Math.ceil(Math.sqrt(missing.length))));
      const x0 = (node?.x ?? 0) + 24;
      const y0 = (node?.y ?? 0) + 40;
      await api(`${base}/maps/${mapId}/layout`, {
        method: "PUT",
        body: {
          upsert: missing.map((a, i) => ({ asset_id: a.id, x: x0 + (i % cols) * 210, y: y0 + Math.floor(i / cols) * 86 })),
        },
      });
      return { added: missing.length, total: page.total };
    },
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["map", ws.id, mapId] });
      setError(r.total > 500 ? `Added ${r.added}. This segment has ${r.total} assets; only the first 500 were considered.` : "");
    },
    onError: (e) => setError(e.message),
  });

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
  const selectedAi = selected?.startsWith("ai:") ? aiPending.find((x) => `ai:${x.id}` === selected) : undefined;
  const selectedAnn = selected?.startsWith("ann:")
    ? annotations.data?.find((a) => `ann:${a.id}` === selected)
    : undefined;
  const selectedPath = selected?.startsWith("path:") ? paths.data?.find((p) => `path:${p.id}` === selected) : undefined;
  const selectedAct = selected?.startsWith("act:")
    ? activity.data?.edges.find((e) => `act:${e.source_asset_id}:${e.target_asset_id}` === selected)
    : undefined;
  const annCount = (layer: string) => (annotations.data ?? []).filter((a) => a.layer === layer).length;

  useEffect(() => {
    const qs = writeMapUrl({
      map: mapId,
      selected: selected && /^(asset|segment|rel|ann|path):/.test(selected) ? selected : null,
      hiddenLayers: [...hiddenLayers],
      hiddenPaths: [...hiddenPaths],
      relationships: showRelationships,
      traffic: showTraffic,
      window: showTraffic ? win : null,
      colorBy,
      ...mapFilter,
      folded: [...folded].filter((id) => mapSegmentIds.includes(id)),
      viewport,
    }).toString();
    const url = `${window.location.pathname}${qs ? `?${qs}` : ""}`;
    if (url !== `${window.location.pathname}${window.location.search}`) window.history.replaceState(null, "", url);
  }, [mapId, selected, hiddenLayers, hiddenPaths, showRelationships, showTraffic, win, colorBy, mapFilter, folded, mapSegmentIds, viewport]);

  async function copyLink() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Could not copy. The address bar holds the link to this view.");
    }
  }

  return (
    <div className={`workbench map-workbench ${selected ? "" : "no-detail"}`}>
      <aside aria-label="Maps, layers and palette" className="map-left">
        <div className="map-picker">
          <select className="grow" value={mapId ?? ""} aria-label="Map" onChange={(e) => { setMapId(e.target.value); setSelected(null); setBlast(null); setPreview(null); setFolded(new Set()); setUrlViewport(null); setViewport(null); }}>
            {maps.data?.length === 0 && <option value="">No maps yet</option>}
            {maps.data?.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
          {mapId && (
            <button className="icon" aria-label="Copy a link to this view" title="Copy a link to this view (map, selection, layers, filters, time window and position)" onClick={() => void copyLink()}>
              {copied ? <Check size={15} /> : <Link2 size={15} />}
            </button>
          )}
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
              {showTraffic && (
                <li className="row small" style={{ paddingLeft: 26 }}>
                  <label className="row grow" title="Show the newest stretch of records and refresh every 10 seconds">
                    <input
                      type="checkbox"
                      checked={liveMinutes !== null}
                      onChange={(e) => setLiveMinutes(e.target.checked ? 15 : null)}
                    />
                    Live
                  </label>
                  {liveMinutes !== null && (
                    <select
                      aria-label="Live window"
                      value={liveMinutes}
                      onChange={(e) => setLiveMinutes(Number(e.target.value))}
                    >
                      <option value={5}>last 5 min</option>
                      <option value={15}>last 15 min</option>
                      <option value={60}>last hour</option>
                    </select>
                  )}
                </li>
              )}
              {aiPending.length > 0 && (
                <VisibilityRow visible={showAi} onToggle={() => setShowAi((v) => !v)}>
                  <span className="legend-line ai" aria-hidden="true" />
                  <span className="grow">AI suggestions</span>
                  <span className="muted small">{aiPending.length}</span>
                </VisibilityRow>
              )}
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
          <Section title="AI proposals" open={aiPending.length > 0}>
            <AiProposalsPanel
              workspaceId={ws.id}
              mapId={mapId}
              canEdit={ws.canEdit}
              pending={aiPending}
              selected={selected}
              onSelect={setSelected}
            />
          </Section>
        )}

        {mapId && detail.data && (
          <Section title="View" open={false}>
            <ViewPanel
              assets={mapAssets}
              relationships={detail.data.relationships}
              shown={mapAssets.length - (view.visibleAssets ? mapAssets.filter((a) => !view.visibleAssets?.has(a.id)).length : 0)}
              filter={mapFilter}
              onFilter={setMapFilter}
              colorBy={colorBy}
              onColorBy={setColorBy}
              canEdit={ws.canEdit}
              previewing={arranging ?? preview?.kind ?? null}
              busy={arranging !== null}
              largeMap={mapAssets.length > LARGE_MAP}
              onPreview={startPreview}
              segmentsOnMap={mapSegmentIds.length}
              folded={mapSegmentIds.filter((id) => folded.has(id)).length}
              onFoldAll={(fold) => setFolded(fold ? new Set(mapSegmentIds) : new Set())}
            />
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
            {blast && !preview && tool !== "path" && (
              <div className="map-hint preview-bar blast-bar" role="status">
                <span>
                  Blast radius from <strong>{blastSeedText}</strong>: {blast.radius.assets.length - blast.radius.seeds.length} assets
                  within {blast.radius.depth} {blast.radius.depth === 1 ? "hop" : "hops"}
                  {blastOffMap > 0 ? `, ${blastOffMap} not on this map` : ""}. Potential reach from records, not observed movement.
                </span>
                <button onClick={() => setBlast(null)}>Clear</button>
              </div>
            )}
            {preview && (
              <div className="map-hint preview-bar" role="status">
                <span>
                  Layout preview: <strong>{LAYOUTS.find((l) => l.kind === preview.kind)?.text}</strong>
                  {view.visibleAssets || view.folded.hidden.size ? ", assets shown only" : ""}
                </span>
                {ws.canEdit && <button className="primary" onClick={keepPreview} disabled={layout.isPending}>Keep layout</button>}
                <button onClick={() => setPreview(null)}>Discard</button>
              </div>
            )}
            <MapCanvas
              key={mapId}
              initialViewport={urlViewport}
              onViewport={setViewport}
              view={view}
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
              <TimeScrubber activity={activity.data} win={liveMinutes ? liveWin : win} onWindow={chooseWindow} />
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
            blastShown={blast?.owner === selected}
            onShowBlast={(r) => setBlast(r ? { owner: selected, radius: r } : null)}
          />
        )}
        {selected?.startsWith("segment:") && (
          <div className="stack">
            <h2>{detail.data?.segments.find((s) => `segment:${s.id}` === selected)?.name}</h2>
            <p className="muted small">Edit segment details, including its Purdue level, on the Segments tab.</p>
            <div>
              <button onClick={() => setFolded((f) => toggle(f, selected.slice(8)))}>
                {folded.has(selected.slice(8)) ? "Unfold" : "Fold into one node"}
              </button>
            </div>
            {ws.canEdit && (
              <div>
                <button disabled={addSegmentMembers.isPending} onClick={() => addSegmentMembers.mutate(selected.slice(8))}>
                  Add its assets to this map
                </button>
              </div>
            )}
            {ws.canEdit && (
              <div><button onClick={() => { layout.mutate({ remove_segment_ids: [selected.slice(8)] }); setSelected(null); }}>Remove from this map</button></div>
            )}
            <SegmentInsight
              key={selected}
              workspaceId={ws.id}
              segmentId={selected.slice(8)}
              memberIds={mapAssets.filter((a) => a.segment_ids.includes(selected.slice(8))).map((a) => a.id)}
              shown={blast?.owner === selected}
              onShow={(r) => setBlast(r ? { owner: selected, radius: r } : null)}
            />
          </div>
        )}
        {selectedAi && (
          <AiSuggestionPanel
            key={selectedAi.id}
            workspaceId={ws.id}
            suggestion={selectedAi}
            canEdit={ws.canEdit}
            onDone={() => setSelected(null)}
          />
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
        {selectedPath && (
          <div className="stack" style={{ marginTop: 12 }}>
            <h3>Explain with AI</h3>
            <ExplainSelection
              key={selectedPath.id}
              workspaceId={ws.id}
              assetIds={[...new Set(selectedPath.hops.flatMap((h) => [h.source_asset_id, h.target_asset_id]))]}
              subjectId={selectedPath.id}
              pathId={selectedPath.id}
              what="the assets on this path"
            />
          </div>
        )}
        {selectedAct && (
          <TrafficPanel
            workspaceId={ws.id}
            edge={selectedAct}
            sourceName={assetName(selectedAct.source_asset_id)}
            targetName={assetName(selectedAct.target_asset_id)}
            sourceIp={detail.data?.assets.find((a) => a.id === selectedAct.source_asset_id)?.primary_ip ?? null}
            targetIp={detail.data?.assets.find((a) => a.id === selectedAct.target_asset_id)?.primary_ip ?? null}
            windowStart={activity.data?.window_start ?? null}
            windowEnd={activity.data?.window_end ?? null}
            live={liveMinutes !== null}
          />
        )}
      </aside>
    </div>
  );
}
