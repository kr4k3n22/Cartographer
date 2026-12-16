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
  type Connection,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { AssetTypeIcon } from "@/components/assetIcons";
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
import {
  label,
  type AdversaryPath,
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

type AssetNodeData = { asset: AssetSummary; activity: number | null; picked: boolean };
type SegmentNodeData = { segment: Segment; canEdit: boolean; onResized: (id: string, w: number, h: number) => void };
type AssetFlowNode = Node<AssetNodeData, "asset">;
type SegmentFlowNode = Node<SegmentNodeData, "segment">;
type FlowNode = AssetFlowNode | SegmentFlowNode | AnnotationFlowNode;
type FlowEdge = Edge | RelationFlowEdge | PathFlowEdge | TrafficFlowEdge;

const STATE_TEXT: Record<string, string> = {
  suspected_compromise: "suspected compromise",
  confirmed_compromise: "confirmed compromise",
};

function AssetNode({ data, selected }: NodeProps<AssetFlowNode>) {
  const a = data.asset;
  const state = STATE_TEXT[a.assessment_state];
  const critical = a.criticality === "critical" || a.criticality === "high";
  return (
    <div className={`asset-node ${selected ? "selected" : ""} ${data.picked ? "picked" : ""}`} data-state={a.assessment_state}>
      <Handle type="source" position={Position.Top} id="t" />
      <Handle type="source" position={Position.Right} id="r" />
      <Handle type="source" position={Position.Bottom} id="b" />
      <Handle type="source" position={Position.Left} id="l" />
      <span className="glyph" role="img" aria-label={label(a.asset_type)} title={label(a.asset_type)}>
        <AssetTypeIcon type={a.asset_type} />
      </span>
      <div className="name">{a.name}</div>
      <div className="meta">{a.primary_ip ?? label(a.asset_type)}</div>
      {data.activity !== null && data.activity > 0 && (
        <span className="activity" title={`${data.activity} connection records in the time window`}>
          {compact(data.activity)}
        </span>
      )}
      {(state || critical) && (
        <div className="badges">
          {state && <span className={`badge ${a.assessment_state}`}>{state}</span>}
          {critical && <span className={`badge ${a.criticality}`}>{a.criticality} criticality</span>}
        </div>
      )}
    </div>
  );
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
      <div className="segment-node">
        <strong>{s.name}</strong> <span className="mono">{s.cidr ?? label(s.kind)}{s.vlan_id ? ` · VLAN ${s.vlan_id}` : ""}</span>
      </div>
    </>
  );
}

const nodeTypes = { asset: AssetNode, segment: SegmentNode, annotation: AnnotationNode };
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
  annotations: Annotation[];
  paths: AdversaryPath[];
  highlightedHop: string | null;
  activity: MapActivity | null;
  showRelationships: boolean;
  editingId: string | null;
  pickedAsset: string | null;
  onGeometry: (a: Annotation, g: AnnotationGeometry) => void;
  onText: (a: Annotation, body: string) => void;
  onEditDone: () => void;
};

function toFlow(
  detail: MapDetail,
  canEdit: boolean,
  onResized: SegmentNodeData["onResized"],
  o: Overlays,
): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const assets = new Map(detail.assets.map((a) => [a.id, a]));
  const segments = new Map(detail.segments.map((s) => [s.id, s]));
  const activityByAsset = o.activity ? new Map(o.activity.nodes.map((n) => [n.asset_id, n.connections])) : null;
  const nodes: FlowNode[] = [];
  const onMap = new Set<string>();
  for (const n of detail.nodes) {
    if (n.segment_id) {
      const segment = segments.get(n.segment_id);
      if (!segment) continue;
      nodes.push({
        id: `segment:${n.segment_id}`,
        type: "segment",
        position: { x: n.x, y: n.y },
        style: { width: n.width ?? 320, height: n.height ?? 220 },
        zIndex: -2,
        data: { segment, canEdit, onResized },
      });
    } else if (n.asset_id) {
      const asset = assets.get(n.asset_id);
      if (!asset) continue;
      onMap.add(asset.id);
      nodes.push({
        id: `asset:${n.asset_id}`,
        type: "asset",
        position: { x: n.x, y: n.y },
        data: {
          asset,
          activity: activityByAsset ? (activityByAsset.get(asset.id) ?? 0) : null,
          picked: o.pickedAsset === asset.id,
        },
      });
    }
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
        data: { connections: e.connections, bytes: e.bytes, services: e.services, max },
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
}: {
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
    () => toFlow(detail, canEdit, (id, w, h) => onResized(id.replace("segment:", ""), w, h), overlays),
    [detail, canEdit, onResized, overlays],
  );
  const [nodes, setNodes, onNodesChange] = useNodesState<FlowNode>(flow.nodes);
  useEffect(() => setNodes(flow.nodes), [flow.nodes, setNodes]);
  const dragStart = useRef(new Map<string, Position2D>());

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
      nodesDraggable={canEdit && tool === "select"}
      nodesConnectable={canEdit && tool === "select"}
      connectionMode={ConnectionMode.Loose}
      deleteKeyCode={null}
      snapToGrid
      snapGrid={[10, 10]}
      fitView
      fitViewOptions={{ maxZoom: 1.1, padding: 0.12 }}
      minZoom={0.05}
      maxZoom={3}
      onConnect={handleConnect}
      onNodeClick={(_, n) => {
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
      <MiniMap pannable zoomable nodeStrokeWidth={2} nodeColor={(n) => (n.type === "segment" ? "transparent" : "var(--muted)")} />
      {drawing && canEdit && <DrawLayer tool={tool} color={drawColor} onDrawn={onDrawn} />}
    </ReactFlow>
  );
}
