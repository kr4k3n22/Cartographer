"use client";

import { useReactFlow } from "@xyflow/react";
import { useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import type { AnnotationGeometry, AnnotationKind, OverlayColor } from "@/lib/api";
import { colorVar } from "./overlays";

export type DrawTool = Exclude<AnnotationKind, never>;

const DEFAULT_SIZE: Record<string, [number, number]> = {
  rect: [220, 130],
  ellipse: [180, 120],
  text: [180, 34],
  note: [200, 110],
};

type Pt = { x: number; y: number };

/**
 * Captures pointer input while a drawing tool is active and turns it into a shape in map
 * coordinates. The preview is drawn in screen space; nothing is saved until the pointer is
 * released.
 */
export function DrawLayer({
  tool,
  color,
  onDrawn,
}: {
  tool: DrawTool;
  color: OverlayColor;
  onDrawn: (kind: AnnotationKind, geometry: AnnotationGeometry) => void;
}) {
  const flow = useReactFlow();
  const box = useRef<HTMLDivElement>(null);
  const [screen, setScreen] = useState<Pt[]>([]);

  function local(e: ReactPointerEvent): Pt {
    const r = box.current?.getBoundingClientRect();
    return { x: e.clientX - (r?.left ?? 0), y: e.clientY - (r?.top ?? 0) };
  }

  function down(e: ReactPointerEvent<HTMLDivElement>) {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setScreen([local(e)]);
  }

  function move(e: ReactPointerEvent<HTMLDivElement>) {
    if (!screen.length) return;
    const p = local(e);
    if (tool === "freehand") {
      const last = screen[screen.length - 1];
      if (last && Math.hypot(p.x - last.x, p.y - last.y) < 2) return;
      setScreen((s) => (s.length < 2000 ? [...s, p] : s));
    } else {
      setScreen((s) => [s[0] ?? p, p]);
    }
  }

  function up(e: ReactPointerEvent<HTMLDivElement>) {
    const pts = screen;
    setScreen([]);
    if (!pts.length || !box.current) return;
    const r = box.current.getBoundingClientRect();
    const toFlow = (p: Pt) => flow.screenToFlowPosition({ x: p.x + r.left, y: p.y + r.top });
    const first = pts[0] as Pt;
    const last = pts[pts.length - 1] as Pt;
    const dragged = Math.hypot(last.x - first.x, last.y - first.y) > 6;
    e.currentTarget.releasePointerCapture(e.pointerId);

    if (tool === "arrow" || tool === "freehand") {
      if (!dragged && tool === "arrow") return;
      const fp = (tool === "arrow" ? [first, last] : pts).map(toFlow);
      if (fp.length < 2) return;
      const minX = Math.min(...fp.map((p) => p.x));
      const minY = Math.min(...fp.map((p) => p.y));
      const maxX = Math.max(...fp.map((p) => p.x));
      const maxY = Math.max(...fp.map((p) => p.y));
      onDrawn(tool, {
        x: minX,
        y: minY,
        w: Math.max(maxX - minX, 1),
        h: Math.max(maxY - minY, 1),
        points: fp.map((p) => [round(p.x - minX), round(p.y - minY)] as [number, number]),
      });
      return;
    }
    const a = toFlow(first);
    if (!dragged) {
      const [w, h] = DEFAULT_SIZE[tool] ?? [200, 120];
      onDrawn(tool, { x: round(a.x), y: round(a.y), w, h });
      return;
    }
    const b = toFlow(last);
    onDrawn(tool, {
      x: round(Math.min(a.x, b.x)),
      y: round(Math.min(a.y, b.y)),
      w: Math.max(round(Math.abs(b.x - a.x)), 24),
      h: Math.max(round(Math.abs(b.y - a.y)), 18),
    });
  }

  const c = colorVar(color);
  const first = screen[0];
  const last = screen[screen.length - 1];
  return (
    <div
      ref={box}
      className="draw-layer"
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={up}
      role="application"
      aria-label={`Drawing ${tool}. Drag on the map to draw.`}
    >
      {first && last && (
        <svg className="draw-preview" width="100%" height="100%">
          {(tool === "rect" || tool === "note" || tool === "text") && (
            <rect
              x={Math.min(first.x, last.x)}
              y={Math.min(first.y, last.y)}
              width={Math.abs(last.x - first.x)}
              height={Math.abs(last.y - first.y)}
              rx={tool === "rect" ? 8 : 4}
              fill={`color-mix(in srgb, ${c} 8%, transparent)`}
              stroke={c}
              strokeWidth={1.5}
              strokeDasharray={tool === "rect" ? undefined : "4 3"}
            />
          )}
          {tool === "ellipse" && (
            <ellipse
              cx={(first.x + last.x) / 2}
              cy={(first.y + last.y) / 2}
              rx={Math.abs(last.x - first.x) / 2}
              ry={Math.abs(last.y - first.y) / 2}
              fill={`color-mix(in srgb, ${c} 8%, transparent)`}
              stroke={c}
              strokeWidth={1.5}
            />
          )}
          {tool === "arrow" && <line x1={first.x} y1={first.y} x2={last.x} y2={last.y} stroke={c} strokeWidth={2} />}
          {tool === "freehand" && (
            <polyline
              points={screen.map((p) => `${p.x},${p.y}`).join(" ")}
              fill="none"
              stroke={c}
              strokeWidth={2.25}
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
        </svg>
      )}
    </div>
  );
}

function round(n: number): number {
  return Math.round(n * 10) / 10;
}
