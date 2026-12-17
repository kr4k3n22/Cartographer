/**
 * A static figure of a topology map for reports and downloads: segments, assets, relationships,
 * adversary path hops and analyst drawings, plus a legend that names what each mark means.
 * Pure geometry, no DOM, so it is easy to test; components/MapFigure.tsx draws it as SVG.
 */
import type { AdversaryPath, Annotation, MapDetail, OverlayColor } from "./api";

export const ASSET_W = 150;
export const ASSET_H = 44;
const PAD = 32;
const LEGEND_ROW = 18;

export interface FigAsset { id: string; name: string; meta: string; x: number; y: number; flagged: boolean }
export interface FigSegment { id: string; name: string; meta: string; x: number; y: number; w: number; h: number }
export interface FigLine { x1: number; y1: number; x2: number; y2: number }
export interface FigRelationship extends FigLine { id: string; label: string; directed: boolean; observed: boolean }
export interface FigHop extends FigLine { key: string; seq: number; color: OverlayColor; established: boolean }
export interface FigLegend { kind: "asset" | "flagged" | "segment" | "observed" | "asserted" | "hop" | "hop-asserted" | "drawing"; label: string }

export interface Figure {
  /** View box origin and size, legend included. */
  x: number;
  y: number;
  width: number;
  height: number;
  segments: FigSegment[];
  assets: FigAsset[];
  relationships: FigRelationship[];
  hops: FigHop[];
  annotations: Annotation[];
  legend: FigLegend[];
  legendY: number;
  offMap: number;
}

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Shorten a line so it starts and ends at the border of two asset boxes, not their centres. */
export function edgeBetween(a: { x: number; y: number }, b: { x: number; y: number }): FigLine {
  const ca = { x: a.x + ASSET_W / 2, y: a.y + ASSET_H / 2 };
  const cb = { x: b.x + ASSET_W / 2, y: b.y + ASSET_H / 2 };
  const dx = cb.x - ca.x;
  const dy = cb.y - ca.y;
  const cut = (d: number): number => {
    const sx = Math.abs(dx) > 0 ? ASSET_W / 2 / Math.abs(dx) : Infinity;
    const sy = Math.abs(dy) > 0 ? ASSET_H / 2 / Math.abs(dy) : Infinity;
    return Math.min(sx, sy, 0.5) * d;
  };
  return { x1: ca.x + cut(dx), y1: ca.y + cut(dy), x2: cb.x - cut(dx), y2: cb.y - cut(dy) };
}

const ESTABLISHED = new Set(["observed", "confirmed"]);

export function buildFigure(
  detail: MapDetail,
  annotations: Annotation[],
  paths: AdversaryPath[],
  flagged: ReadonlySet<string> = new Set(),
): Figure {
  const assets = new Map(detail.assets.map((a) => [a.id, a]));
  const segments = new Map(detail.segments.map((s) => [s.id, s]));
  const at = new Map<string, { x: number; y: number }>();
  const figAssets: FigAsset[] = [];
  const figSegments: FigSegment[] = [];
  for (const n of detail.nodes) {
    if (n.asset_id) {
      const a = assets.get(n.asset_id);
      if (!a) continue;
      at.set(a.id, { x: n.x, y: n.y });
      figAssets.push({
        id: a.id,
        name: clip(a.name, 22),
        meta: clip([a.asset_type, a.primary_ip].filter(Boolean).join(" · "), 26),
        x: n.x,
        y: n.y,
        flagged: flagged.has(a.id),
      });
    } else if (n.segment_id) {
      const s = segments.get(n.segment_id);
      if (!s) continue;
      figSegments.push({
        id: s.id,
        name: clip(s.name, 40),
        meta: s.cidr ?? (s.vlan_id !== null ? `VLAN ${s.vlan_id}` : s.kind),
        x: n.x,
        y: n.y,
        w: n.width ?? 320,
        h: n.height ?? 220,
      });
    }
  }
  const relationships: FigRelationship[] = [];
  for (const r of detail.relationships) {
    const a = at.get(r.source_asset_id);
    const b = at.get(r.target_asset_id);
    if (!a || !b) continue;
    relationships.push({
      id: r.id,
      ...edgeBetween(a, b),
      label: clip(r.label || [r.protocol, r.port].filter((v) => v !== null && v !== "").join("/"), 24),
      directed: r.direction === "directed",
      observed: r.source_kind === "observation" || r.source_kind === "inventory_import",
    });
  }
  const hops: FigHop[] = [];
  let offMap = 0;
  for (const p of paths) {
    if (p.status === "disproven") continue;
    for (const h of p.hops) {
      const a = at.get(h.source_asset_id);
      const b = at.get(h.target_asset_id);
      if (!a || !b) {
        offMap += 1;
        continue;
      }
      hops.push({ key: h.id, seq: h.seq, color: p.color, established: ESTABLISHED.has(h.verification), ...edgeBetween(a, b) });
    }
  }

  // Bounds over everything drawn.
  const xs: number[] = [];
  const ys: number[] = [];
  const take = (x: number, y: number, w: number, h: number) => {
    xs.push(x, x + w);
    ys.push(y, y + h);
  };
  for (const s of figSegments) take(s.x, s.y, s.w, s.h);
  for (const a of figAssets) take(a.x, a.y, ASSET_W, ASSET_H);
  for (const a of annotations) {
    const g = a.geometry;
    take(g.x, g.y, g.w, g.h);
    for (const [px, py] of g.points ?? []) take(g.x + px, g.y + py, 0, 0);
  }
  if (!xs.length) take(0, 0, 400, 200);
  const minX = Math.min(...xs) - PAD;
  const minY = Math.min(...ys) - PAD;
  const width = Math.max(Math.max(...xs) + PAD - minX, 480);
  const bodyBottom = Math.max(...ys) + PAD;

  const legend: FigLegend[] = [];
  if (figSegments.length) legend.push({ kind: "segment", label: "Segment" });
  if (figAssets.length) legend.push({ kind: "asset", label: "Asset" });
  if (figAssets.some((a) => a.flagged)) legend.push({ kind: "flagged", label: "Asset named in a finding in this report" });
  if (relationships.some((r) => r.observed)) legend.push({ kind: "observed", label: "Relationship from observed or imported data" });
  if (relationships.some((r) => !r.observed)) legend.push({ kind: "asserted", label: "Relationship asserted by an analyst" });
  if (hops.some((h) => h.established)) legend.push({ kind: "hop", label: "Adversary path hop, observed or confirmed" });
  if (hops.some((h) => !h.established)) legend.push({ kind: "hop-asserted", label: "Adversary path hop, asserted or suspected" });
  if (annotations.length) legend.push({ kind: "drawing", label: "Analyst drawing or note (an assertion)" });

  const legendY = bodyBottom + 8;
  const height = legendY + 26 + legend.length * LEGEND_ROW + 12 - minY;
  return {
    x: minX,
    y: minY,
    width,
    height,
    segments: figSegments,
    assets: figAssets,
    relationships,
    hops,
    annotations,
    legend,
    legendY,
    offMap,
  };
}
