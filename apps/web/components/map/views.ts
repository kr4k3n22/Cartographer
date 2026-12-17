/**
 * Map views: automatic layouts, filters, colouring and segment clustering. Everything here is
 * pure so it can be tested without a browser; the map page decides what to show and what to save.
 */
import dagre from "@dagrejs/dagre";
import { forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY, type SimulationNodeDatum } from "d3-force";
import type { AssetSummary, PurdueLevel, Relationship, Segment } from "@/lib/api";

export const NODE_W = 180;
export const NODE_H = 56;

export type Point = { x: number; y: number };
export type Box = Point & { width: number; height: number };
export type LayoutKind = "hierarchical" | "force" | "radial" | "segments" | "purdue";
export type LayoutResult = { assets: Map<string, Point>; segments: Map<string, Box>; bands: Band[] };
/** A labelled horizontal band drawn behind a Purdue layout. Not saved; a guide only. */
export type Band = { label: string; y: number; height: number };

export const LAYOUTS: { kind: LayoutKind; text: string; hint: string }[] = [
  { kind: "hierarchical", text: "Hierarchical", hint: "Layers that follow relationship direction" },
  { kind: "force", text: "Force-directed", hint: "Connected assets pull together" },
  { kind: "radial", text: "Radial", hint: "Rings by hops from the selected asset" },
  { kind: "segments", text: "By segment", hint: "Each segment as a box, members in a grid" },
  { kind: "purdue", text: "Purdue levels", hint: "Rows by the Purdue level of each asset's segment" },
];

type Edge = { source: string; target: string };

function edgesAmong(ids: Set<string>, relationships: Relationship[]): Edge[] {
  const seen = new Set<string>();
  const out: Edge[] = [];
  for (const r of relationships) {
    if (!ids.has(r.source_asset_id) || !ids.has(r.target_asset_id) || r.source_asset_id === r.target_asset_id) continue;
    const key = `${r.source_asset_id}>${r.target_asset_id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ source: r.source_asset_id, target: r.target_asset_id });
  }
  return out;
}

const empty = (): LayoutResult => ({ assets: new Map(), segments: new Map(), bands: [] });

/** Top-to-bottom layers with dagre. Disconnected assets go in a grid underneath. */
export function hierarchical(ids: string[], relationships: Relationship[]): LayoutResult {
  const set = new Set(ids);
  const edges = edgesAmong(set, relationships);
  const linked = new Set(edges.flatMap((e) => [e.source, e.target]));
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "TB", nodesep: 40, ranksep: 90, marginx: 0, marginy: 0 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const id of ids) if (linked.has(id)) g.setNode(id, { width: NODE_W, height: NODE_H });
  for (const e of edges) g.setEdge(e.source, e.target);
  dagre.layout(g);
  const out = empty();
  let bottom = 0;
  for (const id of ids) {
    if (!linked.has(id)) continue;
    const n = g.node(id);
    out.assets.set(id, { x: Math.round(n.x - NODE_W / 2), y: Math.round(n.y - NODE_H / 2) });
    bottom = Math.max(bottom, n.y + NODE_H);
  }
  grid(ids.filter((id) => !linked.has(id)), { x: 0, y: linked.size ? bottom + 80 : 0 }, 6).forEach((p, id) => out.assets.set(id, p));
  return out;
}

type SimNode = SimulationNodeDatum & { id: string };

/** Force-directed placement, run to a fixed number of ticks so the result is repeatable. */
export function force(ids: string[], relationships: Relationship[], start?: Map<string, Point>): LayoutResult {
  const edges = edgesAmong(new Set(ids), relationships);
  const nodes: SimNode[] = ids.map((id, i) => {
    const p = start?.get(id);
    // A deterministic spiral for assets with no position yet.
    const angle = i * 2.399963;
    const radius = 30 * Math.sqrt(i + 1);
    return { id, x: p?.x ?? Math.cos(angle) * radius, y: p?.y ?? Math.sin(angle) * radius };
  });
  const sim = forceSimulation<SimNode>(nodes)
    .force("charge", forceManyBody<SimNode>().strength(-420).theta(ids.length > 1000 ? 1.2 : 0.9))
    .force("link", forceLink<SimNode, { source: string; target: string }>(edges.map((e) => ({ ...e }))).id((n) => n.id).distance(170).strength(0.6))
    .force("collide", forceCollide<SimNode>(NODE_W * 0.62))
    .force("x", forceX<SimNode>(0).strength(0.04))
    .force("y", forceY<SimNode>(0).strength(0.06))
    .stop();
  // Fewer ticks on big graphs: the layout settles early and the cost grows with n log n per tick.
  const ticks = ids.length > 1000 ? 120 : ids.length > 300 ? 200 : 300;
  for (let i = 0; i < ticks; i++) sim.tick();
  const out = empty();
  for (const n of nodes) out.assets.set(n.id, { x: Math.round(n.x ?? 0), y: Math.round(n.y ?? 0) });
  return out;
}

/** Rings by hop count from a centre asset (the most connected one if none is given). */
export function radial(ids: string[], relationships: Relationship[], center: string | null): LayoutResult {
  const edges = edgesAmong(new Set(ids), relationships);
  const adj = new Map<string, Set<string>>(ids.map((id) => [id, new Set()]));
  for (const e of edges) {
    adj.get(e.source)?.add(e.target);
    adj.get(e.target)?.add(e.source);
  }
  const root = center && adj.has(center)
    ? center
    : [...adj.entries()].sort((a, b) => b[1].size - a[1].size || a[0].localeCompare(b[0]))[0]?.[0];
  const out = empty();
  if (!root) return out;
  const depth = new Map<string, number>([[root, 0]]);
  const queue = [root];
  while (queue.length) {
    const id = queue.shift() as string;
    for (const n of adj.get(id) ?? []) {
      if (!depth.has(n)) {
        depth.set(n, (depth.get(id) ?? 0) + 1);
        queue.push(n);
      }
    }
  }
  const maxDepth = Math.max(0, ...depth.values());
  // Assets not reachable from the centre go on an outer ring of their own.
  for (const id of ids) if (!depth.has(id)) depth.set(id, maxDepth + 1);
  const rings = new Map<number, string[]>();
  for (const [id, d] of depth) rings.set(d, [...(rings.get(d) ?? []), id]);
  let radius = 0;
  for (const d of [...rings.keys()].sort((a, b) => a - b)) {
    const members = (rings.get(d) ?? []).sort();
    if (d === 0) {
      out.assets.set(members[0] as string, { x: -NODE_W / 2, y: -NODE_H / 2 });
      continue;
    }
    // Each ring is far enough out that its members do not overlap.
    radius = Math.max(radius + 220, (members.length * (NODE_W + 30)) / (2 * Math.PI));
    members.forEach((id, i) => {
      const a = (2 * Math.PI * i) / members.length - Math.PI / 2;
      out.assets.set(id, { x: Math.round(Math.cos(a) * radius - NODE_W / 2), y: Math.round(Math.sin(a) * radius - NODE_H / 2) });
    });
  }
  return out;
}

function grid(ids: string[], origin: Point, cols: number): Map<string, Point> {
  const out = new Map<string, Point>();
  ids.forEach((id, i) => {
    out.set(id, { x: origin.x + (i % cols) * (NODE_W + 30), y: origin.y + Math.floor(i / cols) * (NODE_H + 30) });
  });
  return out;
}

const PAD = 24;
const HEAD = 34;

/** The segment an asset is drawn in: the first of its segments that is in the given list. */
export function homeSegment(a: AssetSummary, segmentIds: string[]): string | null {
  for (const s of segmentIds) if (a.segment_ids.includes(s)) return s;
  return null;
}

/** Each segment as a box with its member assets in a grid; boxes flow left to right in rows. */
export function bySegment(assets: AssetSummary[], segments: Segment[]): LayoutResult {
  const out = empty();
  const order = [...segments].sort((a, b) => a.name.localeCompare(b.name));
  const ids = order.map((s) => s.id);
  const members = new Map<string, string[]>(ids.map((id) => [id, []]));
  const loose: string[] = [];
  for (const a of [...assets].sort((x, y) => x.name.localeCompare(y.name))) {
    const home = homeSegment(a, ids);
    if (home) members.get(home)?.push(a.id);
    else loose.push(a.id);
  }
  let x = 0;
  let y = 0;
  let rowH = 0;
  const maxRow = 2400;
  for (const s of order) {
    const m = members.get(s.id) ?? [];
    const cols = Math.max(1, Math.min(4, Math.ceil(Math.sqrt(m.length))));
    const rows = Math.max(1, Math.ceil(m.length / cols));
    const width = PAD * 2 + cols * NODE_W + (cols - 1) * 30;
    const height = HEAD + PAD + rows * NODE_H + (rows - 1) * 30;
    if (x > 0 && x + width > maxRow) {
      x = 0;
      y += rowH + 60;
      rowH = 0;
    }
    out.segments.set(s.id, { x, y, width, height });
    grid(m, { x: x + PAD, y: y + HEAD }, cols).forEach((p, id) => out.assets.set(id, p));
    x += width + 60;
    rowH = Math.max(rowH, height);
  }
  grid(loose, { x: 0, y: y + rowH + (order.length ? 80 : 0) }, 8).forEach((p, id) => out.assets.set(id, p));
  return out;
}

const LEVEL_ORDER: PurdueLevel[] = ["5", "4", "3.5", "3", "2", "1", "0"];

/** The Purdue level of an asset: the highest-numbered level among its segments, or null. */
export function assetLevel(a: AssetSummary, segments: Map<string, Segment>): PurdueLevel | null {
  let best: PurdueLevel | null = null;
  for (const id of a.segment_ids) {
    const level = segments.get(id)?.purdue_level ?? null;
    if (level && (best === null || Number(level) > Number(best))) best = level;
  }
  return best;
}

/**
 * One row per Purdue level, highest at the top; assets with no level in a final row. Within a
 * row, assets are grouped by their segment on the map, and each group gets the segment's box.
 */
export function purdue(assets: AssetSummary[], segments: Segment[], mapSegmentIds: string[] = []): LayoutResult {
  const out = empty();
  const segs = new Map(segments.map((s) => [s.id, s]));
  const onMap = [...mapSegmentIds].sort((a, b) => (segs.get(a)?.name ?? "").localeCompare(segs.get(b)?.name ?? ""));
  const rows = new Map<string, Map<string, string[]>>();
  for (const a of [...assets].sort((x, y) => x.name.localeCompare(y.name))) {
    const key = assetLevel(a, segs) ?? "none";
    const group = homeSegment(a, onMap) ?? "";
    const row = rows.get(key) ?? new Map<string, string[]>();
    row.set(group, [...(row.get(group) ?? []), a.id]);
    rows.set(key, row);
  }
  let y = 0;
  for (const key of [...LEVEL_ORDER, "none"]) {
    const row = rows.get(key);
    if (!row) continue;
    let x = 160;
    let rowH = 0;
    const groups = [...row.keys()].sort((a, b) => (a === "" ? 1 : b === "" ? -1 : onMap.indexOf(a) - onMap.indexOf(b)));
    for (const g of groups) {
      const ids = row.get(g) ?? [];
      const cols = Math.max(1, Math.min(4, ids.length));
      const lines = Math.ceil(ids.length / cols);
      const inner = { x: x + (g ? PAD : 0), y: y + HEAD + (g ? HEAD - 10 : 0) };
      grid(ids, inner, cols).forEach((p, id) => out.assets.set(id, p));
      const width = cols * NODE_W + (cols - 1) * 30 + (g ? PAD * 2 : 0);
      const height = lines * NODE_H + (lines - 1) * 30 + (g ? HEAD - 10 + PAD : 0);
      if (g && !out.segments.has(g)) out.segments.set(g, { x, y: y + HEAD - 6, width, height: height + 6 });
      x += width + 40;
      rowH = Math.max(rowH, height);
    }
    const bandH = HEAD + rowH + PAD;
    out.bands.push({ label: key === "none" ? "No Purdue level" : `Level ${key}`, y, height: bandH });
    y += bandH + 16;
  }
  return out;
}

/**
 * Fits each segment box on the map around its members after a layout that ignores segments,
 * so a box still contains what it contains. Boxes can overlap when the layout mixes members.
 */
export function fitSegments(result: LayoutResult, assets: AssetSummary[], mapSegmentIds: string[]): LayoutResult {
  const boxes = new Map<string, Box>();
  for (const sid of mapSegmentIds) {
    const pts = assets.filter((a) => homeSegment(a, mapSegmentIds) === sid).flatMap((a) => {
      const p = result.assets.get(a.id);
      return p ? [p] : [];
    });
    if (!pts.length) continue;
    const x0 = Math.min(...pts.map((p) => p.x)) - PAD;
    const y0 = Math.min(...pts.map((p) => p.y)) - HEAD;
    const x1 = Math.max(...pts.map((p) => p.x + NODE_W)) + PAD;
    const y1 = Math.max(...pts.map((p) => p.y + NODE_H)) + PAD;
    boxes.set(sid, { x: x0, y: y0, width: x1 - x0, height: y1 - y0 });
  }
  return { ...result, segments: boxes };
}

/** Runs one layout over the assets on a map. */
export function runLayout(
  kind: LayoutKind,
  assets: AssetSummary[],
  relationships: Relationship[],
  mapSegments: Segment[],
  allSegments: Segment[],
  opts: { center?: string | null; start?: Map<string, Point> } = {},
): LayoutResult {
  const ids = assets.map((a) => a.id).sort();
  const mapIds = mapSegments.map((s) => s.id);
  switch (kind) {
    case "hierarchical": return fitSegments(hierarchical(ids, relationships), assets, mapIds);
    case "force": return fitSegments(force(ids, relationships, opts.start), assets, mapIds);
    case "radial": return fitSegments(radial(ids, relationships, opts.center ?? null), assets, mapIds);
    case "segments": return bySegment(assets, mapSegments);
    case "purdue": return purdue(assets, allSegments, mapIds);
  }
}

// --- filters and colouring ------------------------------------------------------------------

export type ColorBy = "none" | "assessment" | "criticality" | "purdue";
export const CRITICALITY_RANK: Record<string, number> = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };

export type MapFilter = {
  /** Asset types to hide. */
  hiddenTypes: string[];
  /** Hide assets below this criticality (0 shows all). */
  minCriticality: number;
  /** Only assets with this tag ("" for any). */
  tag: string;
  /** Relationship types to hide. */
  hiddenRelTypes: string[];
  /** Hide assets with no relationship shown on the map. */
  hideIsolated: boolean;
};

export const NO_FILTER: MapFilter = { hiddenTypes: [], minCriticality: 0, tag: "", hiddenRelTypes: [], hideIsolated: false };

export function filterActive(f: MapFilter): boolean {
  return f.hiddenTypes.length > 0 || f.minCriticality > 0 || !!f.tag || f.hiddenRelTypes.length > 0 || f.hideIsolated;
}

/** The asset ids and relationship ids that pass a filter. */
export function applyFilter(assets: AssetSummary[], relationships: Relationship[], f: MapFilter): { assets: Set<string>; relationships: Set<string> } {
  const hiddenTypes = new Set(f.hiddenTypes);
  const hiddenRel = new Set(f.hiddenRelTypes);
  const tag = f.tag.trim().toLowerCase();
  const keep = new Set(
    assets
      .filter((a) => !hiddenTypes.has(a.asset_type))
      .filter((a) => (CRITICALITY_RANK[a.criticality] ?? 0) >= f.minCriticality)
      .filter((a) => !tag || a.tags.some((t) => t.toLowerCase() === tag))
      .map((a) => a.id),
  );
  const rels = new Set(
    relationships
      .filter((r) => !hiddenRel.has(r.rel_type) && keep.has(r.source_asset_id) && keep.has(r.target_asset_id))
      .map((r) => r.id),
  );
  if (f.hideIsolated) {
    const linked = new Set<string>();
    for (const r of relationships) {
      if (!rels.has(r.id)) continue;
      linked.add(r.source_asset_id);
      linked.add(r.target_asset_id);
    }
    for (const id of [...keep]) if (!linked.has(id)) keep.delete(id);
  }
  return { assets: keep, relationships: rels };
}

/** A theme colour token for an asset under the chosen colouring, or null for the default. */
export function tone(a: AssetSummary, by: ColorBy, segments: Map<string, Segment>): "danger" | "warn" | "ok" | "accent" | "muted" | null {
  if (by === "assessment") {
    if (a.assessment_state === "confirmed_compromise") return "danger";
    if (a.assessment_state === "suspected_compromise") return "warn";
    if (a.assessment_state === "remediated" || a.assessment_state === "assessed") return "ok";
    return "muted";
  }
  if (by === "criticality") {
    const r = CRITICALITY_RANK[a.criticality] ?? 0;
    return r >= 4 ? "danger" : r === 3 ? "warn" : r === 2 ? "accent" : "muted";
  }
  if (by === "purdue") {
    const level = assetLevel(a, segments);
    if (level === null) return "muted";
    // Red and amber mean risk elsewhere on the map, so control levels use the accent colour.
    return Number(level) <= 2 ? "accent" : level === "3.5" ? "warn" : "ok";
  }
  return null;
}

// --- clustering -----------------------------------------------------------------------------

export type ClusterEdge = { id: string; source: string; target: string; count: number };

/**
 * Collapses segments on the map into single nodes. Members of a collapsed segment are hidden,
 * and relationships that touch them are re-pointed at the segment and merged, with a count.
 * Returns the hidden asset ids, member counts per collapsed segment, and the merged edges.
 */
export function cluster(
  assets: AssetSummary[],
  relationships: Relationship[],
  mapSegmentIds: string[],
  collapsed: Set<string>,
): { hidden: Set<string>; members: Map<string, number>; edges: ClusterEdge[]; touched: Set<string> } {
  const owner = new Map<string, string>();
  const members = new Map<string, number>();
  const order = mapSegmentIds.filter((s) => collapsed.has(s));
  for (const a of assets) {
    const home = homeSegment(a, order);
    if (!home) continue;
    owner.set(a.id, home);
    members.set(home, (members.get(home) ?? 0) + 1);
  }
  const merged = new Map<string, ClusterEdge>();
  const touched = new Set<string>();
  for (const r of relationships) {
    const s = owner.get(r.source_asset_id);
    const t = owner.get(r.target_asset_id);
    if (!s && !t) continue;
    touched.add(r.id);
    const source = s ? `segment:${s}` : `asset:${r.source_asset_id}`;
    const target = t ? `segment:${t}` : `asset:${r.target_asset_id}`;
    if (source === target) continue;
    const [a, b] = source < target ? [source, target] : [target, source];
    const key = `${a}|${b}`;
    const e = merged.get(key) ?? { id: `cl:${key}`, source: a, target: b, count: 0 };
    e.count += 1;
    merged.set(key, e);
  }
  return { hidden: new Set(owner.keys()), members, edges: [...merged.values()], touched };
}
