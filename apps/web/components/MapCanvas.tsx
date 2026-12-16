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
import { label, type AssetSummary, type MapDetail, type Relationship, type Segment } from "@/lib/api";

type AssetNodeData = { asset: AssetSummary };
type SegmentNodeData = { segment: Segment; canEdit: boolean; onResized: (id: string, w: number, h: number) => void };
type AssetFlowNode = Node<AssetNodeData, "asset">;
type SegmentFlowNode = Node<SegmentNodeData, "segment">;
type FlowNode = AssetFlowNode | SegmentFlowNode;

const STATE_TEXT: Record<string, string> = {
  suspected_compromise: "suspected compromise",
  confirmed_compromise: "confirmed compromise",
};

function AssetNode({ data, selected }: NodeProps<AssetFlowNode>) {
  const a = data.asset;
  const state = STATE_TEXT[a.assessment_state];
  const critical = a.criticality === "critical" || a.criticality === "high";
  return (
    <div className={`asset-node ${selected ? "selected" : ""}`} data-state={a.assessment_state}>
      <Handle type="source" position={Position.Top} id="t" />
      <Handle type="source" position={Position.Right} id="r" />
      <Handle type="source" position={Position.Bottom} id="b" />
      <Handle type="source" position={Position.Left} id="l" />
      <span className="glyph" role="img" aria-label={label(a.asset_type)} title={label(a.asset_type)}><AssetTypeIcon type={a.asset_type} /></span>
      <div className="name">{a.name}</div>
      <div className="meta">{a.primary_ip ?? label(a.asset_type)}</div>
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
        <strong>{s.name}</strong> <span>{label(s.kind)}{s.cidr ? ` ${s.cidr}` : ""}{s.vlan_id ? ` VLAN ${s.vlan_id}` : ""}</span>
      </div>
    </>
  );
}

const nodeTypes = { asset: AssetNode, segment: SegmentNode };

export type Position2D = { x: number; y: number };
export type NodeMove = { kind: "asset" | "segment"; id: string; from: Position2D; to: Position2D };

function edgeStyle(r: Relationship): React.CSSProperties {
  if (r.verification === "disproven") return { strokeDasharray: "2 4", stroke: "var(--danger)" };
  if (r.verification === "observed" || r.verification === "confirmed") return { strokeWidth: 1.75 };
  // Asserted, inferred and suspected links are dashed so they are not mistaken for observations.
  return { strokeDasharray: "6 4" };
}

export function toFlow(detail: MapDetail, canEdit: boolean, onResized: SegmentNodeData["onResized"]) {
  const assets = new Map(detail.assets.map((a) => [a.id, a]));
  const segments = new Map(detail.segments.map((s) => [s.id, s]));
  const nodes: FlowNode[] = [];
  for (const n of detail.nodes) {
    if (n.segment_id) {
      const segment = segments.get(n.segment_id);
      if (!segment) continue;
      nodes.push({
        id: `segment:${n.segment_id}`,
        type: "segment",
        position: { x: n.x, y: n.y },
        style: { width: n.width ?? 320, height: n.height ?? 220 },
        zIndex: -1,
        data: { segment, canEdit, onResized },
      });
    } else if (n.asset_id) {
      const asset = assets.get(n.asset_id);
      if (!asset) continue;
      nodes.push({ id: `asset:${n.asset_id}`, type: "asset", position: { x: n.x, y: n.y }, data: { asset } });
    }
  }
  const edges: Edge[] = detail.relationships.map((r) => ({
    id: `rel:${r.id}`,
    source: `asset:${r.source_asset_id}`,
    target: `asset:${r.target_asset_id}`,
    label: [label(r.rel_type), r.port !== null ? `${r.protocol || ""}/${r.port}`.replace(/^\//, "") : r.protocol]
      .filter(Boolean)
      .join(" "),
    style: edgeStyle(r),
    ...(r.direction === "directed" ? { markerEnd: { type: MarkerType.ArrowClosed } } : {}),
    ...(r.direction === "bidirectional"
      ? { markerEnd: { type: MarkerType.ArrowClosed }, markerStart: { type: MarkerType.ArrowClosed } }
      : {}),
  }));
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
}) {
  const flow = useMemo(
    () => toFlow(detail, canEdit, (id, w, h) => onResized(id.replace("segment:", ""), w, h)),
    [detail, canEdit, onResized],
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

  return (
    <ReactFlow<FlowNode, Edge>
      nodes={nodes}
      edges={edges}
      nodeTypes={nodeTypes}
      onNodesChange={onNodesChange}
      nodesDraggable={canEdit}
      nodesConnectable={canEdit}
      connectionMode={ConnectionMode.Loose}
      deleteKeyCode={null}
      snapToGrid
      snapGrid={[10, 10]}
      fitView
      fitViewOptions={{ maxZoom: 1, padding: 0.2 }}
      minZoom={0.05}
      onConnect={handleConnect}
      onNodeClick={(_, n) => onSelect(n.id)}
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
          const [kind, id] = n.id.split(":") as ["asset" | "segment", string];
          moves.push({ kind, id, from, to: { ...n.position } });
        }
        if (moves.length) onMoved(moves);
      }}
    >
      <Background gap={20} />
      <Controls fitViewOptions={{ maxZoom: 1, padding: 0.2 }} />
      <MiniMap pannable zoomable />
    </ReactFlow>
  );
}
