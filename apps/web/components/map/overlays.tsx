"use client";

import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  getStraightPath,
  NodeResizer,
  useInternalNode,
  useViewportStore,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useEffect, useRef, useState } from "react";
import type { Annotation, AnnotationGeometry, OverlayColor, PathHop, PathStatus } from "@/lib/api";
import { floatingParams } from "./floating";

/** Border-to-border geometry for an edge, or null while either node is not measured yet. */
function useFloating(source: string, target: string) {
  const s = useInternalNode(source);
  const t = useInternalNode(target);
  if (!s || !t) return null;
  return floatingParams(s, t);
}

/** Theme variable for an overlay color token. Stored colors are tokens, never CSS. */
export function colorVar(c: OverlayColor): string {
  return `var(--${c})`;
}

export function compact(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}

export function bytesText(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

// --- drawings ---------------------------------------------------------------------------------

export type AnnotationNodeData = {
  annotation: Annotation;
  editing: boolean;
  onGeometry: (a: Annotation, g: AnnotationGeometry) => void;
  onText: (a: Annotation, body: string) => void;
  onEditDone: () => void;
};
export type AnnotationFlowNode = Node<AnnotationNodeData, "annotation">;

function TextEditor({
  initial,
  onDone,
  className,
}: {
  initial: string;
  onDone: (value: string) => void;
  className: string;
}) {
  const ref = useRef<HTMLTextAreaElement>(null);
  const [value, setValue] = useState(initial);
  useEffect(() => {
    ref.current?.focus();
    ref.current?.select();
  }, []);
  return (
    <textarea
      ref={ref}
      value={value}
      maxLength={2000}
      aria-label="Text"
      className={`nodrag nowheel ${className}`}
      onChange={(e) => setValue(e.target.value)}
      onBlur={() => onDone(value)}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === "Escape" || (e.key === "Enter" && (e.metaKey || e.ctrlKey))) {
          e.currentTarget.blur();
        }
      }}
    />
  );
}

export function AnnotationNode({ data, selected, width, height }: NodeProps<AnnotationFlowNode>) {
  const a = data.annotation;
  const color = colorVar(a.color);
  const g = a.geometry;
  const resizable = a.can_edit && selected && (a.kind === "rect" || a.kind === "ellipse" || a.kind === "note" || a.kind === "text");
  const finish = (value: string) => {
    if (value !== a.body) data.onText(a, value);
    data.onEditDone();
  };
  const resizer = resizable ? (
    <NodeResizer
      isVisible
      minWidth={24}
      minHeight={18}
      color={color}
      onResizeEnd={(_, p) => data.onGeometry(a, { x: p.x, y: p.y, w: p.width, h: p.height })}
    />
  ) : null;

  if (a.kind === "rect" || a.kind === "ellipse") {
    return (
      <>
        {resizer}
        <div
          className="ann-shape"
          style={{
            borderColor: color,
            background: `color-mix(in srgb, ${color} 6%, transparent)`,
            borderRadius: a.kind === "ellipse" ? "50%" : 8,
          }}
        >
          {data.editing ? (
            <TextEditor initial={a.body} onDone={finish} className="ann-input" />
          ) : (
            a.body && <span className="ann-label" style={{ color }}>{a.body}</span>
          )}
        </div>
      </>
    );
  }
  if (a.kind === "text") {
    return (
      <>
        {resizer}
        {data.editing ? (
          <TextEditor initial={a.body} onDone={finish} className="ann-input ann-text" />
        ) : (
          <div className="ann-text" style={{ color }}>{a.body || "Text"}</div>
        )}
      </>
    );
  }
  if (a.kind === "note") {
    return (
      <>
        {resizer}
        <div className="ann-note" style={{ borderLeftColor: color }}>
          {data.editing ? (
            <TextEditor initial={a.body} onDone={finish} className="ann-input" />
          ) : (
            <div className="ann-note-body">{a.body || <span className="muted">Empty note</span>}</div>
          )}
          <div className="ann-note-meta">{a.created_by_name}</div>
        </div>
      </>
    );
  }
  // Arrow and freehand: points are relative to the node origin.
  const pts = g.points ?? [];
  const w = width ?? g.w;
  const h = height ?? g.h;
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return (
    <svg width={w} height={h} style={{ overflow: "visible", display: "block" }} aria-label={a.kind === "arrow" ? "Arrow" : "Drawing"}>
      {a.kind === "arrow" && (
        <defs>
          <marker id={`ah-${a.id}`} viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M0 0 L10 5 L0 10 z" fill={color} />
          </marker>
        </defs>
      )}
      {/* A wide transparent stroke makes thin lines easy to click. */}
      <path d={d} fill="none" stroke="transparent" strokeWidth={14} />
      <path
        d={d}
        fill="none"
        stroke={color}
        strokeWidth={a.kind === "arrow" ? 2 : 2.25}
        strokeLinecap="round"
        strokeLinejoin="round"
        markerEnd={a.kind === "arrow" ? `url(#ah-${a.id})` : undefined}
        style={selected ? { filter: `drop-shadow(0 0 0.5px ${color})` } : undefined}
      />
      {a.kind === "arrow" && a.body && pts.length === 2 && (
        <text
          x={((pts[0]?.[0] ?? 0) + (pts[1]?.[0] ?? 0)) / 2}
          y={((pts[0]?.[1] ?? 0) + (pts[1]?.[1] ?? 0)) / 2 - 6}
          fill={color}
          fontSize={12}
          textAnchor="middle"
          className="ann-arrow-label"
        >
          {a.body}
        </text>
      )}
    </svg>
  );
}

// --- adversary path hops ----------------------------------------------------------------------

export type PathEdgeData = {
  hop: PathHop;
  pathName: string;
  status: PathStatus;
  color: OverlayColor;
  highlighted: boolean;
};
export type PathFlowEdge = Edge<PathEdgeData, "path">;

export function PathEdge(props: EdgeProps<PathFlowEdge>) {
  const { source, target, data, selected, id } = props;
  const f = useFloating(source, target);
  if (!data || !f) return null;
  const [path, labelX, labelY] = getBezierPath({
    sourceX: f.sx,
    sourceY: f.sy,
    targetX: f.tx,
    targetY: f.ty,
    sourcePosition: f.sourcePos,
    targetPosition: f.targetPos,
    curvature: 0.45,
  });
  const color = colorVar(data.color);
  const tentative = data.status === "hypothesis" || data.hop.verification === "asserted" || data.hop.verification === "suspected";
  const disproven = data.status === "disproven" || data.hop.verification === "disproven";
  const stroke = disproven ? "var(--muted)" : color;
  const markerId = `pm-${id}`;
  return (
    <>
      <defs>
        <marker id={markerId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0 0 L10 5 L0 10 z" fill={stroke} />
        </marker>
      </defs>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={`url(#${markerId})`}
        interactionWidth={16}
        style={{
          stroke,
          strokeWidth: selected || data.highlighted ? 3.5 : 2.5,
          strokeDasharray: disproven ? "2 5" : tentative ? "8 5" : undefined,
          opacity: disproven ? 0.6 : 1,
        }}
      />
      <EdgeLabelRenderer>
        <div
          className="hop-label nodrag nopan"
          style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`, borderColor: stroke }}
          title={`${data.pathName}, step ${data.hop.seq}: ${data.hop.source_name} to ${data.hop.target_name} (${data.hop.verification})`}
        >
          <span className="hop-seq" style={{ background: stroke }}>{data.hop.seq}</span>
          {data.hop.technique && <span className="mono">{data.hop.technique}</span>}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

// --- observed traffic -------------------------------------------------------------------------

export type TrafficEdgeData = { connections: number; bytes: number; services: string[]; max: number; quiet?: boolean };
export type TrafficFlowEdge = Edge<TrafficEdgeData, "traffic">;

export function TrafficEdge(props: EdgeProps<TrafficFlowEdge>) {
  const { source, target, data, selected, id } = props;
  const f = useFloating(source, target);
  if (!data || !f) return null;
  const [path] = getBezierPath({
    sourceX: f.sx,
    sourceY: f.sy,
    targetX: f.tx,
    targetY: f.ty,
    sourcePosition: f.sourcePos,
    targetPosition: f.targetPos,
    curvature: 0.2,
  });
  // Width grows with the log of the connection count so one busy pair does not drown the rest.
  const width = 1.25 + (3.5 * Math.log10(data.connections + 1)) / Math.log10(Math.max(data.max, 9) + 1);
  return (
    <BaseEdge
      id={id}
      path={path}
      interactionWidth={14}
      className={data.quiet ? "traffic-edge quiet" : "traffic-edge"}
      style={{
        stroke: "var(--accent)",
        strokeOpacity: selected ? 0.95 : 0.55,
        strokeWidth: selected ? width + 1 : width,
        strokeDasharray: "1 7",
        strokeLinecap: "round",
      }}
    />
  );
}

// --- relationships ----------------------------------------------------------------------------

export type RelationEdgeData = { text: string };
export type RelationFlowEdge = Edge<RelationEdgeData, "relation">;

/** A relationship record, drawn straight between the two assets' borders. */
const farOut = (s: { transform: [number, number, number] }) => s.transform[2] < 0.5;

export function RelationEdge(props: EdgeProps<RelationFlowEdge>) {
  const { source, target, data, id, style, markerEnd, markerStart } = props;
  const f = useFloating(source, target);
  // Labels are unreadable when zoomed far out and cost the most to draw on large maps.
  const hideLabel = useViewportStore(farOut);
  if (!f) return null;
  const [path, labelX, labelY] = getStraightPath({ sourceX: f.sx, sourceY: f.sy, targetX: f.tx, targetY: f.ty });
  return (
    <BaseEdge
      id={id}
      path={path}
      {...(style ? { style } : {})}
      {...(markerEnd ? { markerEnd } : {})}
      {...(markerStart ? { markerStart } : {})}
      interactionWidth={14}
      label={hideLabel ? "" : (data?.text ?? "")}
      labelX={labelX}
      labelY={labelY}
      labelShowBg
      labelBgPadding={[4, 2]}
      labelBgBorderRadius={3}
    />
  );
}
