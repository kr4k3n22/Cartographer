import { Position, type InternalNode, type Node } from "@xyflow/react";

// Edges that attach where the line between two node centres crosses each node's border, so
// paths and traffic read as straight connections instead of leaving from a fixed handle.
// Approach adapted from the React Flow "floating edges" example (MIT).

type Box = { x: number; y: number; w: number; h: number };

function box(n: InternalNode<Node>): Box {
  return {
    x: n.internals.positionAbsolute.x,
    y: n.internals.positionAbsolute.y,
    w: n.measured.width ?? n.width ?? 0,
    h: n.measured.height ?? n.height ?? 0,
  };
}

function intersection(a: Box, b: Box): { x: number; y: number } {
  const w = a.w / 2;
  const h = a.h / 2;
  const x2 = a.x + w;
  const y2 = a.y + h;
  const x1 = b.x + b.w / 2;
  const y1 = b.y + b.h / 2;
  if (w === 0 || h === 0) return { x: x2, y: y2 };
  const xx1 = (x1 - x2) / (2 * w) - (y1 - y2) / (2 * h);
  const yy1 = (x1 - x2) / (2 * w) + (y1 - y2) / (2 * h);
  const s = 1 / (Math.abs(xx1) + Math.abs(yy1) || 1);
  const xx3 = s * xx1;
  const yy3 = s * yy1;
  return { x: w * (xx3 + yy3) + x2, y: h * (-xx3 + yy3) + y2 };
}

function side(b: Box, p: { x: number; y: number }): Position {
  const px = Math.round(p.x);
  const py = Math.round(p.y);
  if (px <= Math.round(b.x) + 1) return Position.Left;
  if (px >= Math.round(b.x + b.w) - 1) return Position.Right;
  if (py <= Math.round(b.y) + 1) return Position.Top;
  return Position.Bottom;
}

export function floatingParams(source: InternalNode<Node>, target: InternalNode<Node>) {
  const a = box(source);
  const b = box(target);
  const s = intersection(a, b);
  const t = intersection(b, a);
  return { sx: s.x, sy: s.y, tx: t.x, ty: t.y, sourcePos: side(a, s), targetPos: side(b, t) };
}
