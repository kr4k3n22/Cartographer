"use client";

import {
  Background,
  ConnectionMode,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  NodeResizer,
  Position,
  ReactFlow,
  useNodesState,
  useReactFlow,
  useViewportStore,
  type Connection,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { AssetTypeIcon, DeviceClassIcon } from "@/components/assetIcons";
import { DrawLayer } from "@/components/map/DrawLayer";
import {
  AnnotationNode,
  compact,
  PathEdge,
  RelationEdge,
  TrafficEdge,
  type AnnotationFlowNode,
  type PathFlowEdge,
  type RelationFlowEdge,
  type TrafficFlowEdge,
} from "@/components/map/overlays";
import type { Tool } from "@/components/map/Toolbar";
import type { Band, ClusterEdge, LayoutResult } from "@/components/map/views";
import {
  DEVICE_CLASSES,
  label,
  type AdversaryPath,
  type AiMapSuggestion,
  type Annotation,
  type AnnotationGeometry,
  type AnnotationKind,
  type AssetSummary,
  type MapActivity,
  type MapDetail,
  type OverlayColor,
  type Relationship,
  type Segment,
} from "@/lib/api";
import { isRecent } from "@/lib/live";

type Tone = "danger" | "warn" | "ok" | "accent" | "muted" | "faint" | null;
/** A pending AI suggestion about a node, shown apart from recorded values until reviewed. */
type AiHint = { id: string; text: string };
type AssetNodeData = {
  asset: AssetSummary;
  activity: number | null;
  picked: boolean;
  tone: Tone;
  ai: AiHint | null;
};
type SegmentNodeData = {
  segment: Segment;
  canEdit: boolean;
  onResized: (id: string, w: number, h: number) => void;
  /** Number of member assets folded into this segment, or null when it is expanded. */
  folded: number | null;
  ai: AiHint | null;
};
type BandNodeData = { band: Band };
type AssetFlowNode = Node<AssetNodeData, "asset">;
type SegmentFlowNode = Node<SegmentNodeData, "segment">;
type BandFlowNode = Node<BandNodeData, "band">;
type FlowNode = AssetFlowNode | SegmentFlowNode | AnnotationFlowNode | BandFlowNode;
type FlowEdge = Edge | RelationFlowEdge | PathFlowEdge | TrafficFlowEdge;

const STATE_TEXT: Record<string, string> = {
  suspected_compromise: "suspected compromise",
  confirmed_compromise: "confirmed compromise",
};

/** Zoom below which nodes drop their detail, so large maps stay readable and fast. */
const COMPACT_ZOOM = 0.5;
const DOT_ZOOM = 0.22;
const zoomLevel = (s: { transform: [number, number, number] }) =>
  s.transform[2] < DOT_ZOOM ? 2 : s.transform[2] < COMPACT_ZOOM ? 1 : 0;

function AssetNode({ data, selected }: NodeProps<AssetFlowNode>) {
  const a = data.asset;
  const detail = useViewportStore(zoomLevel);
  const state = STATE_TEXT[a.assessment_state];
  const critical = a.criticality === "critical" || a.criticality === "high";
  const dev = a.device?.label ? a.device : null;
  const inferred = Boolean(dev?.device_class) && (a.asset_type === "unknown" || a.asset_type === "");
  const inferredText = dev
    ? `Inferred: ${DEVICE_CLASSES[dev.device_class] ?? dev.device_class}, ${dev.level} confidence. Not confirmed.`
    : "";
  const cls = `asset-node ${selected ? "selected" : ""} ${data.picked ? "picked" : ""} ${data.tone ? `tone-${data.tone}` : ""}`;
  const handles = (
    <>
      <Handle type="source" position={Position.Top} id="t" />
      <Handle type="source" position={Position.Right} id="r" />
      <Handle type="source" position={Position.Bottom} id="b" />
      <Handle type="source" position={Position.Left} id="l" />
    </>
  );
  if (detail === 2) {
    // One handle is enough for the floating edges; fewer elements keep big maps fast.
    return (
      <div className={`${cls} dot-node`} data-state={a.assessment_state} title={a.name}>
        <Handle type="source" position={Position.Top} id="t" isConnectable={false} />
      </div>
    );
  }
  return (
    <div className={`${cls} ${detail === 1 ? "compact" : ""}`} data-state={a.assessment_state}>
      {handles}
      {inferred ? (
        // No recorded type: show the inferred device class, styled apart from recorded types.
        <span className="glyph inferred-glyph" role="img" aria-label={inferredText} title={inferredText}>
          <DeviceClassIcon cls={dev!.device_class} />
        </span>
      ) : (
        <span className="glyph" role="img" aria-label={label(a.asset_type)} title={label(a.asset_type)}>
          <AssetTypeIcon type={a.asset_type} />
        </span>
      )}
      <div className="name">{a.name}</div>
      {detail === 0 && <div className="meta">{a.primary_ip ?? label(a.asset_type)}</div>}
      {detail === 0 && data.ai && (
        <div className="ai-line" title="AI suggestion, not verified. Select it in AI proposals to review.">
          <span className="ai-tag">AI</span> {data.ai.text}
        </div>
      )}
      {detail === 0 && dev?.label && (
        <div className="device-line" title={`Inferred from records, ${dev.level} confidence (${Math.round(dev.confidence * 100)}%). Not confirmed.`}>
          {dev.label}
        </div>
      )}
      {data.activity !== null && data.activity > 0 && (
        <span className="activity" title={`${data.activity} connection records in the time window`}>
          {compact(data.activity)}
        </span>
      )}
      {detail === 0 && (state || critical) && (
        <div className="badges">
          {state && <span className={`badge ${a.assessment_state}`}>{state}</span>}
          {critical && <span className={`badge ${a.criticality}`}>{a.criticality} criticality</span>}
        </div>
      )}
    </div>
  );
}

function BandNode({ data }: NodeProps<BandFlowNode>) {
  return <div className="band-node"><span>{data.band.label}</span></div>;
}

function SegmentNode({ id, data, selected }: NodeProps<SegmentFlowNode>) {
  const s = data.segment;
  return (
    <>
      <NodeResizer
        isVisible={selected && data.canEdit}
        minWidth={160}
        minHeight={100}
        onResizeEnd={(_, p) => data.onResized(id, p.width, p.height)}
      />
      <div className={`segment-node ${data.folded !== null ? "folded" : ""}`}>
        <strong>{s.name}</strong>{" "}
        {s.cidr !== s.name && <span className="mono">{s.cidr ?? label(s.kind)}{s.vlan_id ? ` · VLAN ${s.vlan_id}` : ""}</span>}
        {s.purdue_level && <span className="badge">L{s.purdue_level}</span>}
        {s.source_kind === "inference" && (
          <span className="badge" title="Created by Cartographer from addresses in imported evidence. Edit the segment to confirm or correct it.">
            inferred
          </span>
        )}
        {data.ai && (
          <span className="badge ai-tag" title="AI suggestion, not verified. Select it in AI proposals to review.">
            AI: {data.ai.text}
          </span>
        )}
        {data.folded !== null && (
          <div className="folded-count">{data.folded} asset{data.folded === 1 ? "" : "s"} folded in</div>
        )}
      </div>
      {data.folded !== null && (
        <>
          <Handle type="source" position={Position.Top} id="t" isConnectable={false} />
          <Handle type="source" position={Position.Bottom} id="b" isConnectable={false} />
        </>
      )}
    </>
  );
}

const nodeTypes = { asset: AssetNode, segment: SegmentNode, annotation: AnnotationNode, band: BandNode };
const edgeTypes = { relation: RelationEdge, path: PathEdge, traffic: TrafficEdge };

export type Position2D = { x: number; y: number };
export type NodeMove = { kind: "asset" | "segment"; id: string; from: Position2D; to: Position2D };

function edgeStyle(r: Relationship): React.CSSProperties {
  if (r.verification === "disproven") return { strokeDasharray: "2 4", stroke: "var(--danger)" };
  if (r.verification === "observed" || r.verification === "confirmed") return { strokeWidth: 1.75 };
  // Asserted, inferred and suspected links are dashed so they are not mistaken for observations.
  return { strokeDasharray: "6 4" };
}

export type Overlays = {
  aiSuggestions: AiMapSuggestion[];
  annotations: Annotation[];
  paths: AdversaryPath[];
  highlightedHop: string | null;
  activity: MapActivity | null;
  /** Live view: only pairs active in the last two minutes of the window keep moving. */
  live: boolean;
  showRelationships: boolean;
  editingId: string | null;
  pickedAsset: string | null;
  onGeometry: (a: Annotation, g: AnnotationGeometry) => void;
  onText: (a: Annotation, body: string) => void;
  onEditDone: () => void;
};

/** What the current view hides, colours, folds or previews. Never saved by itself. */
export type MapView = {
  /** Assets that pass the filter, or null for all. */
  visibleAssets: Set<string> | null;
  /** Relationships that pass the filter, or null for all. */
  visibleRelationships: Set<string> | null;
  tones: Map<string, Tone>;
  /** Folded segments: hidden members, counts, merged edges and the relationships they replace. */
  folded: { hidden: Set<string>; members: Map<string, number>; edges: ClusterEdge[]; touched: Set<string> };
  /** A layout being previewed; positions here win over the saved ones. */
  preview: LayoutResult | null;
};

function toFlow(
  detail: MapDetail,
  canEdit: boolean,
  onResized: SegmentNodeData["onResized"],
  o: Overlays,
  v: MapView,
): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const assets = new Map(detail.assets.map((a) => [a.id, a]));
  const segments = new Map(detail.segments.map((s) => [s.id, s]));
  const activityByAsset = o.activity ? new Map(o.activity.nodes.map((n) => [n.asset_id, n.connections])) : null;
  const nodes: FlowNode[] = [];
  const onMap = new Set<string>();
  const aiAsset = new Map<string, AiHint>();
  const aiSegment = new Map<string, AiHint>();
  for (const x of o.aiSuggestions) {
    if (x.kind === "asset" && x.asset_id) {
      aiAsset.set(x.asset_id, {
        id: x.id,
        text: [x.payload.role, x.payload.asset_type ? label(x.payload.asset_type) : ""].filter(Boolean).join(", "),
      });
    } else if (x.kind === "segment" && x.segment_id) {
      aiSegment.set(x.segment_id, {
        id: x.id,
        text: [x.payload.name, x.payload.role && x.payload.role !== "unknown" ? label(x.payload.role) : ""]
          .filter(Boolean)
          .join(", "),
      });
    }
  }
  for (const n of detail.nodes) {
    if (n.segment_id) {
      const segment = segments.get(n.segment_id);
      if (!segment) continue;
      const box = v.preview?.segments.get(n.segment_id);
      const folded = v.folded.members.has(n.segment_id) ? (v.folded.members.get(n.segment_id) ?? 0) : null;
      nodes.push({
        id: `segment:${n.segment_id}`,
        type: "segment",
        position: box ? { x: box.x, y: box.y } : { x: n.x, y: n.y },
        style: folded !== null
          ? { width: 220, height: 74 }
          : { width: box?.width ?? n.width ?? 320, height: box?.height ?? n.height ?? 220 },
        zIndex: folded !== null ? 1 : -2,
        data: {
          segment,
          canEdit: canEdit && folded === null && !v.preview,
          onResized,
          folded,
          ai: aiSegment.get(n.segment_id) ?? null,
        },
      });
    } else if (n.asset_id) {
      const asset = assets.get(n.asset_id);
      if (!asset) continue;
      if (v.folded.hidden.has(asset.id)) continue;
      if (v.visibleAssets && !v.visibleAssets.has(asset.id)) continue;
      onMap.add(asset.id);
      const p = v.preview?.assets.get(asset.id);
      nodes.push({
        id: `asset:${n.asset_id}`,
        type: "asset",
        position: p ?? { x: n.x, y: n.y },
        data: {
          asset,
          activity: activityByAsset ? (activityByAsset.get(asset.id) ?? 0) : null,
          picked: o.pickedAsset === asset.id,
          tone: v.tones.get(asset.id) ?? null,
          ai: aiAsset.get(asset.id) ?? null,
        },
      });
    }
  }
  for (const [i, band] of (v.preview?.bands ?? []).entries()) {
    nodes.push({
      id: `band:${i}`,
      type: "band",
      position: { x: -40, y: band.y },
      style: { width: 1880, height: band.height },
      zIndex: -3,
      draggable: false,
      selectable: false,
      connectable: false,
      data: { band },
    });
  }
  for (const a of o.annotations) {
    const behind = a.kind === "rect" || a.kind === "ellipse" || a.kind === "freehand";
    nodes.push({
      id: `ann:${a.id}`,
      type: "annotation",
      position: { x: a.geometry.x, y: a.geometry.y },
      style: { width: a.geometry.w, height: a.geometry.h },
      width: a.geometry.w,
      height: a.geometry.h,
      zIndex: behind ? -1 : 5,
      draggable: a.can_edit && o.editingId !== a.id,
      connectable: false,
      data: {
        annotation: a,
        editing: o.editingId === a.id,
        onGeometry: o.onGeometry,
        onText: o.onText,
        onEditDone: o.onEditDone,
      },
    });
  }

  const edges: FlowEdge[] = [];
  if (o.showRelationships) {
    for (const r of detail.relationships) {
      if (v.folded.touched.has(r.id)) continue;
      if (v.visibleRelationships && !v.visibleRelationships.has(r.id)) continue;
      if (!onMap.has(r.source_asset_id) || !onMap.has(r.target_asset_id)) continue;
      edges.push({
        id: `rel:${r.id}`,
        type: "relation",
        source: `asset:${r.source_asset_id}`,
        target: `asset:${r.target_asset_id}`,
        data: {
          text: [label(r.rel_type), r.port !== null ? `${r.protocol || ""}/${r.port}`.replace(/^\//, "") : r.protocol]
            .filter(Boolean)
            .join(" "),
        },
        style: edgeStyle(r),
        ...(r.direction === "directed" ? { markerEnd: { type: MarkerType.ArrowClosed } } : {}),
        ...(r.direction === "bidirectional"
          ? { markerEnd: { type: MarkerType.ArrowClosed }, markerStart: { type: MarkerType.ArrowClosed } }
          : {}),
      });
    }
  }
  if (o.showRelationships) {
    for (const e of v.folded.edges) {
      const ends = [e.source, e.target];
      if (ends.some((id) => id.startsWith("asset:") && !onMap.has(id.slice(6)))) continue;
      edges.push({
        id: e.id,
        type: "relation",
        source: e.source,
        target: e.target,
        data: { text: `${e.count} relationship${e.count === 1 ? "" : "s"}` },
        style: { strokeWidth: Math.min(4, 1 + Math.log2(e.count)) },
      });
    }
  }
  for (const x of o.aiSuggestions) {
    if (x.kind !== "relationship" || !x.source_asset_id || !x.target_asset_id) continue;
    if (!onMap.has(x.source_asset_id) || !onMap.has(x.target_asset_id)) continue;
    const p = x.payload;
    edges.push({
      id: `ai:${x.id}`,
      type: "relation",
      source: `asset:${x.source_asset_id}`,
      target: `asset:${x.target_asset_id}`,
      className: "ai-edge",
      zIndex: 2,
      data: {
        text: `AI: ${label(p.rel_type ?? "")}${p.port ? ` ${p.protocol ? `${p.protocol}/` : ""}${p.port}` : ""}`,
      },
      style: { strokeDasharray: "2 5", stroke: "var(--ai)", strokeWidth: 1.5 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "var(--ai)" },
    });
  }
  if (o.activity) {
    const max = Math.max(1, ...o.activity.edges.map((e) => e.connections));
    for (const e of o.activity.edges) {
      if (!onMap.has(e.source_asset_id) || !onMap.has(e.target_asset_id)) continue;
      edges.push({
        id: `act:${e.source_asset_id}:${e.target_asset_id}`,
        type: "traffic",
        source: `asset:${e.source_asset_id}`,
        target: `asset:${e.target_asset_id}`,
        zIndex: 0,
        data: {
          connections: e.connections,
          bytes: e.bytes,
          services: e.services,
          max,
          quiet: o.live && !isRecent(e.last_seen, o.activity.range_end),
        },
      });
    }
  }
  for (const p of o.paths) {
    for (const h of p.hops) {
      if (!onMap.has(h.source_asset_id) || !onMap.has(h.target_asset_id)) continue;
      edges.push({
        id: `hop:${p.id}:${h.id}`,
        type: "path",
        source: `asset:${h.source_asset_id}`,
        target: `asset:${h.target_asset_id}`,
        zIndex: 10,
        data: { hop: h, pathName: p.name, status: p.status, color: p.color, highlighted: o.highlightedHop === h.id },
      });
    }
  }
  return { nodes, edges };
}

export function MapCanvas({
  detail,
  canEdit,
  selectedId,
  onSelect,
  onMoved,
  onResized,
  onConnect,
  onUndo,
  onRedo,
  overlays,
  tool,
  drawColor,
  onDrawn,
  onPickAsset,
  view,
  initialViewport,
  onViewport,
}: {
  initialViewport: { x: number; y: number; zoom: number } | null;
  onViewport: (v: { x: number; y: number; zoom: number }) => void;
  view: MapView;
  detail: MapDetail;
  canEdit: boolean;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  onMoved: (moves: NodeMove[]) => void;
  onResized: (segmentId: string, width: number, height: number) => void;
  onConnect: (sourceAssetId: string, targetAssetId: string) => void;
  onUndo: () => void;
  onRedo: () => void;
  overlays: Overlays;
  tool: Tool;
  drawColor: OverlayColor;
  onDrawn: (kind: AnnotationKind, geometry: AnnotationGeometry) => void;
  onPickAsset: (assetId: string) => void;
}) {
  const flow = useMemo(
    () => toFlow(detail, canEdit, (id, w, h) => onResized(id.replace("segment:", ""), w, h), overlays, view),
    [detail, canEdit, onResized, overlays, view],
  );
  const [nodes, setNodes, onNodesChange] = useNodesState<FlowNode>(flow.nodes);
  useEffect(() => setNodes(flow.nodes), [flow.nodes, setNodes]);
  const dragStart = useRef(new Map<string, Position2D>());
  const { fitView } = useReactFlow();
  // A layout preview, or leaving one, can move everything: bring it all into view. Not on the
  // first render, so a viewport from a shared link is kept.
  const previewing = view.preview;
  const lastPreview = useRef(previewing);
  useEffect(() => {
    if (lastPreview.current === previewing) return;
    lastPreview.current = previewing;
    const t = window.setTimeout(() => void fitView({ maxZoom: 1.1, padding: 0.12, duration: 250 }), 60);
    return () => window.clearTimeout(t);
  }, [previewing, fitView]);

  const edges = useMemo(
    () => flow.edges.map((e) => ({ ...e, selected: e.id === selectedId })),
    [flow.edges, selectedId],
  );

  const handleConnect = useCallback(
    (c: Connection) => {
      if (!c.source || !c.target || c.source === c.target) return;
      if (!c.source.startsWith("asset:") || !c.target.startsWith("asset:")) return;
      onConnect(c.source.slice(6), c.target.slice(6));
    },
    [onConnect],
  );

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
      if (!(e.ctrlKey || e.metaKey)) return;
      if (e.key.toLowerCase() === "z" && !e.shiftKey) { e.preventDefault(); onUndo(); }
      if ((e.key.toLowerCase() === "z" && e.shiftKey) || e.key.toLowerCase() === "y") { e.preventDefault(); onRedo(); }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onUndo, onRedo]);

  const drawing = tool !== "select" && tool !== "path";

  return (
    <ReactFlow<FlowNode, FlowEdge>
      nodes={nodes}
      edges={edges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodesChange={onNodesChange}
      nodesDraggable={canEdit && tool === "select" && !view.preview}
      nodesConnectable={canEdit && tool === "select" && !view.preview}
      onlyRenderVisibleElements={nodes.length > 300}
      connectionMode={ConnectionMode.Loose}
      deleteKeyCode={null}
      snapToGrid
      snapGrid={[10, 10]}
      fitView={!initialViewport}
      {...(initialViewport ? { defaultViewport: initialViewport } : {})}
      onMoveEnd={(_, v) => onViewport(v)}
      fitViewOptions={{ maxZoom: 1.1, padding: 0.12 }}
      minZoom={0.05}
      maxZoom={3}
      onConnect={handleConnect}
      onNodeClick={(_, n) => {
        if (n.type === "band") return;
        if (tool === "path" && n.id.startsWith("asset:")) {
          onPickAsset(n.id.slice(6));
          return;
        }
        onSelect(n.id);
      }}
      onEdgeClick={(_, e) => onSelect(e.id)}
      onPaneClick={() => onSelect(null)}
      onNodeDragStart={(_, __, dragged) => {
        dragStart.current = new Map(dragged.map((n) => [n.id, { ...n.position }]));
      }}
      onNodeDragStop={(_, __, dragged) => {
        const moves: NodeMove[] = [];
        for (const n of dragged) {
          const from = dragStart.current.get(n.id);
          if (!from || (from.x === n.position.x && from.y === n.position.y)) continue;
          if (n.type === "annotation") {
            const a = (n as AnnotationFlowNode).data.annotation;
            overlays.onGeometry(a, { ...a.geometry, x: n.position.x, y: n.position.y });
            continue;
          }
          const [kind, id] = n.id.split(":") as ["asset" | "segment", string];
          moves.push({ kind, id, from, to: { ...n.position } });
        }
        if (moves.length) onMoved(moves);
      }}
      onNodeDoubleClick={(_, n) => {
        if (n.type === "annotation") onSelect(`edit:${n.id.slice(4)}`);
      }}
      className={tool === "path" ? "picking" : undefined}
    >
      <Background gap={20} />
      <Controls fitViewOptions={{ maxZoom: 1.1, padding: 0.12 }} showInteractive={false} />
      <MiniMap pannable zoomable nodeStrokeWidth={2} nodeColor={(n) => (n.type === "segment" || n.type === "band" ? "transparent" : "var(--muted)")} />
      {drawing && canEdit && <DrawLayer tool={tool} color={drawColor} onDrawn={onDrawn} />}
    </ReactFlow>
  );
}
