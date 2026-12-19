/**
 * Investigation graph state: nodes and edges gathered from expansions, plus the pure helpers the
 * page uses to merge, prune, lay out and query them. No React here, so it can be tested directly.
 */
import { forceCollide, forceLink, forceManyBody, forceSimulation, type SimulationNodeDatum } from "d3-force";

export const GRAPH_NODE_TYPES = ["asset", "ip", "account", "process", "host", "domain", "indicator", "finding"] as const;
export type GraphNodeType = (typeof GRAPH_NODE_TYPES)[number];
export type GraphBasis = "observed" | "asserted" | "inferred";

export interface GraphNode {
  key: string;
  type: GraphNodeType;
  label: string;
  detail: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string;
  basis: GraphBasis;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
  evidence_ids: string[];
}

export interface GraphExpansion {
  node: GraphNode;
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: string[];
}

export interface GraphPath {
  found: boolean;
  nodes: GraphNode[];
  edges: GraphEdge[];
  expanded: number;
  max_depth: number;
}

export interface GraphState {
  nodes: Map<string, GraphNode>;
  edges: Map<string, GraphEdge>;
  /** Nodes whose neighbours have been loaded. */
  expanded: Set<string>;
  /** Edge kinds that hit the server's per-kind limit, by expanded node. */
  truncated: Map<string, string[]>;
}

export const MAX_EXPANDED = 30;

export const emptyGraph = (): GraphState => ({ nodes: new Map(), edges: new Map(), expanded: new Set(), truncated: new Map() });

export const edgeId = (e: Pick<GraphEdge, "source" | "target" | "kind">): string => `${e.source}|${e.kind}|${e.target}`;

/** Light client-side check that mirrors the server's: a known type and a non-empty value. */
export function isNodeKey(key: string): boolean {
  const i = key.indexOf(":");
  if (i <= 0 || key.length > 520) return false;
  return (GRAPH_NODE_TYPES as readonly string[]).includes(key.slice(0, i)) && key.slice(i + 1).trim().length > 0;
}

export function typeOf(key: string): GraphNodeType {
  return key.slice(0, key.indexOf(":")) as GraphNodeType;
}

function addAll(state: GraphState, nodes: GraphNode[], edges: GraphEdge[]): void {
  for (const n of nodes) state.nodes.set(n.key, n);
  for (const e of edges) state.edges.set(edgeId(e), e);
}

/** Adds an expansion. Returns a new state; the old one is not changed. */
export function merge(state: GraphState, ex: GraphExpansion): GraphState {
  const next: GraphState = {
    nodes: new Map(state.nodes),
    edges: new Map(state.edges),
    expanded: new Set(state.expanded).add(ex.node.key),
    truncated: new Map(state.truncated),
  };
  addAll(next, [ex.node, ...ex.nodes], ex.edges);
  if (ex.truncated.length) next.truncated.set(ex.node.key, ex.truncated);
  else next.truncated.delete(ex.node.key);
  return next;
}

/** Adds the nodes and edges of a path without marking anything expanded. */
export function mergePath(state: GraphState, path: GraphPath): GraphState {
  const next: GraphState = { ...state, nodes: new Map(state.nodes), edges: new Map(state.edges) };
  addAll(next, path.nodes, path.edges);
  return next;
}

/**
 * Removes a node and its edges, then any neighbour left with no edges that was only on the canvas
 * because of it (not expanded itself). The rest of the graph stays where it is.
 */
export function remove(state: GraphState, key: string): GraphState {
  const next: GraphState = {
    nodes: new Map(state.nodes),
    edges: new Map(state.edges),
    expanded: new Set(state.expanded),
    truncated: new Map(state.truncated),
  };
  const touched = new Set<string>();
  for (const [id, e] of state.edges) {
    if (e.source !== key && e.target !== key) continue;
    next.edges.delete(id);
    touched.add(e.source === key ? e.target : e.source);
  }
  next.nodes.delete(key);
  next.expanded.delete(key);
  next.truncated.delete(key);
  const linked = new Set<string>();
  for (const e of next.edges.values()) linked.add(e.source).add(e.target);
  for (const n of touched) if (!linked.has(n) && !next.expanded.has(n)) next.nodes.delete(n);
  return next;
}

export function neighbours(edges: Iterable<GraphEdge>, key: string): Set<string> {
  const out = new Set<string>();
  for (const e of edges) {
    if (e.source === key && e.target !== key) out.add(e.target);
    else if (e.target === key && e.source !== key) out.add(e.source);
  }
  return out;
}

/** Nodes joined to every one of `keys` by a loaded edge. Only as complete as the expansions. */
export function commonNeighbours(edges: Iterable<GraphEdge>, keys: string[]): string[] {
  if (keys.length < 2) return [];
  const list = [...edges];
  const sets = keys.map((k) => neighbours(list, k));
  const [first, ...rest] = sets;
  return [...(first ?? [])].filter((n) => !keys.includes(n) && rest.every((s) => s.has(n))).sort();
}

/** Edges between consecutive nodes of a path, in either direction. */
export function pathEdgeIds(path: GraphPath): Set<string> {
  return new Set(path.edges.map(edgeId));
}

export type Point = { x: number; y: number };
type Sim = SimulationNodeDatum & { id: string };

export const G_NODE_W = 168;
export const G_NODE_H = 44;

/**
 * Places new nodes near a neighbour that already has a position, then runs a short force
 * simulation with the old nodes pinned, so expanding a node does not move the rest of the graph.
 * The result is repeatable for the same input.
 */
export function layout(keys: string[], edges: GraphEdge[], previous: Map<string, Point>): Map<string, Point> {
  const set = new Set(keys);
  const links = edges.filter((e) => set.has(e.source) && set.has(e.target) && e.source !== e.target);
  const fresh = keys.filter((k) => !previous.has(k));
  const out = new Map<string, Point>();
  for (const k of keys) {
    const p = previous.get(k);
    if (p) out.set(k, p);
  }
  if (!fresh.length) return out;
  const anchorCount = new Map<string, number>();
  const nodes: Sim[] = keys.map((id, i) => {
    const p = previous.get(id);
    if (p) return { id, x: p.x, y: p.y, fx: p.x, fy: p.y };
    const anchor = links.map((e) => (e.source === id ? e.target : e.target === id ? e.source : null))
      .find((n): n is string => n !== null && previous.has(n));
    const base = anchor ? (previous.get(anchor) as Point) : { x: 0, y: 0 };
    const slot = anchorCount.get(anchor ?? "") ?? 0;
    anchorCount.set(anchor ?? "", slot + 1);
    const angle = (anchor ? slot : i) * 2.399963;
    const radius = anchor ? 260 + 18 * slot : 40 * Math.sqrt(i + 1);
    return { id, x: base.x + Math.cos(angle) * radius, y: base.y + Math.sin(angle) * radius };
  });
  const sim = forceSimulation<Sim>(nodes)
    .force("charge", forceManyBody<Sim>().strength(-500))
    .force("link", forceLink<Sim, { source: string; target: string }>(links.map((e) => ({ source: e.source, target: e.target }))).id((n) => n.id).distance(200).strength(0.5))
    .force("collide", forceCollide<Sim>(G_NODE_W * 0.72).strength(1).iterations(3))
    .stop();
  const ticks = fresh.length > 150 ? 150 : 260;
  for (let i = 0; i < ticks; i++) sim.tick();
  for (const n of nodes) if (!out.has(n.id)) out.set(n.id, { x: Math.round(n.x ?? 0), y: Math.round(n.y ?? 0) });
  return out;
}

/** Expanded nodes in the URL, as repeated `n` parameters. Invalid or extra keys are dropped. */
export function readGraphUrl(search: string): { expanded: string[]; selected: string | null } {
  const p = new URLSearchParams(search);
  const expanded = [...new Set(p.getAll("n").filter(isNodeKey))].slice(0, MAX_EXPANDED);
  const sel = p.get("sel");
  return { expanded, selected: sel && isNodeKey(sel) ? sel : null };
}

export function writeGraphUrl(search: string, expanded: Iterable<string>, selected: string | null): string {
  const p = new URLSearchParams(search);
  p.delete("n");
  p.delete("sel");
  for (const k of [...expanded].slice(0, MAX_EXPANDED)) p.append("n", k);
  if (selected) p.set("sel", selected);
  return p.toString();
}

/** How an edge reads in the side panel, with its count. */
export function edgeText(e: GraphEdge): string {
  return e.count > 1 ? `${e.kind} (${e.count.toLocaleString()})` : e.kind;
}
