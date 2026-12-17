"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Background, ConnectionMode, Controls, Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow,
  useNodesState, type Node, type NodeProps,
} from "@xyflow/react";
import {
  Cpu, FileWarning, Fingerprint, Globe, Hash, Link2, Check, Monitor, Plus, Route, Server, Trash2, User, X, type LucideIcon,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, type AssetSummary, type Page } from "@/lib/api";
import {
  commonNeighbours, edgeId, edgeText, emptyGraph, G_NODE_H, G_NODE_W, isNodeKey, layout, MAX_EXPANDED, merge, mergePath,
  neighbours, readGraphUrl, remove, typeOf, writeGraphUrl,
  type GraphEdge, type GraphExpansion, type GraphNode, type GraphNodeType, type GraphPath, type GraphState, type Point,
} from "@/lib/graph";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { RelationEdge, type RelationFlowEdge } from "@/components/map/overlays";

const ICONS: Record<GraphNodeType, LucideIcon> = {
  asset: Server, ip: Hash, account: User, process: Cpu, host: Monitor, domain: Globe, indicator: Fingerprint, finding: FileWarning,
};
const TYPE_TEXT: Record<GraphNodeType, string> = {
  asset: "Asset", ip: "Address", account: "Account", process: "Process", host: "Host name", domain: "Domain",
  indicator: "Indicator", finding: "Finding",
};

type GNodeData = { node: GraphNode; expanded: boolean; mark: "" | "path" | "common" | "dim" };
type GFlowNode = Node<GNodeData, "g">;

function GNode({ data, selected }: NodeProps<GFlowNode>) {
  const Icon = ICONS[data.node.type];
  return (
    <div
      className={`g-node type-${data.node.type} ${selected ? "selected" : ""} ${data.mark} ${data.expanded ? "expanded" : ""}`}
      title={data.node.key}
    >
      <Handle type="source" position={Position.Top} isConnectable={false} />
      <span className="glyph" role="img" aria-label={TYPE_TEXT[data.node.type]}><Icon size={14} /></span>
      <div className="name">{data.node.label}</div>
      <div className="meta">{data.node.detail || TYPE_TEXT[data.node.type]}</div>
    </div>
  );
}

const nodeTypes = { g: GNode };
const edgeTypes = { relation: RelationEdge };

function useExpand() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  return useCallback(
    (key: string) =>
      qc.fetchQuery({
        queryKey: ["graph-expand", ws.id, key],
        queryFn: () => api<GraphExpansion>(`/workspaces/${ws.id}/graph/expand`, { query: { node: key } }),
        staleTime: 60_000,
      }),
    [qc, ws.id],
  );
}

/** Candidates for a starting node from what the analyst typed: matching assets, then typed keys. */
function SeedSearch({ onPick }: { onPick: (key: string) => void }) {
  const ws = useWorkspace();
  const [q, setQ] = useState("");
  const term = q.trim();
  const assets = useQuery({
    queryKey: ["graph-seed-assets", ws.id, term],
    enabled: term.length >= 2,
    queryFn: () => api<Page<AssetSummary>>(`/workspaces/${ws.id}/assets`, { query: { q: term, limit: 6 } }),
  });
  const typed = useMemo(() => {
    if (!term) return [] as { key: string; text: string }[];
    if (isNodeKey(term)) return [{ key: term, text: term }];
    const ip = /^[0-9.]+$|^[0-9a-f:]+:[0-9a-f:]*$/i.test(term);
    const out: { key: string; text: string }[] = [];
    if (ip) out.push({ key: `ip:${term}`, text: `Address ${term}` });
    else {
      out.push({ key: `account:${term}`, text: `Account ${term}` });
      if (/\.exe$|\.dll$|\.ps1$|^[\w.-]+$/i.test(term)) out.push({ key: `process:${term}`, text: `Process ${term}` });
      if (term.includes(".")) out.push({ key: `domain:${term}`, text: `Domain ${term}` });
      out.push({ key: `host:${term}`, text: `Host name ${term}` });
    }
    return out;
  }, [term]);
  const pick = (key: string) => { onPick(key); setQ(""); };
  return (
    <div className="stack-sm">
      <input
        value={q}
        placeholder="Asset, address, account, process"
        aria-label="Add a node"
        maxLength={300}
        onChange={(e) => setQ(e.target.value)}
        onKeyDown={(e) => {
          const first = assets.data?.items[0] ? `asset:${assets.data.items[0].id}` : typed[0]?.key;
          if (e.key === "Enter" && first) pick(first);
        }}
      />
      {term && (
        <ul className="list g-seed" aria-label="Matches">
          {assets.data?.items.map((a) => (
            <li key={a.id}>
              <button className="ghost grow" onClick={() => pick(`asset:${a.id}`)}>
                <Server size={13} /> <span className="truncate">{a.name}</span>
              </button>
            </li>
          ))}
          {typed.map((t) => (
            <li key={t.key}>
              <button className="ghost grow" onClick={() => pick(t.key)}>
                <Plus size={13} /> <span className="truncate">{t.text}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function BasisBadge({ basis }: { basis: GraphEdge["basis"] }) {
  return <span className={`badge ${basis === "observed" ? "" : "assert"}`}>{basis}</span>;
}

function NodePanel({
  node, graph, onSelect, onExpand, onRemove, busy,
}: {
  node: GraphNode;
  graph: GraphState;
  onSelect: (key: string) => void;
  onExpand: (key: string) => void;
  onRemove: (key: string) => void;
  busy: boolean;
}) {
  const ws = useWorkspace();
  const value = node.key.slice(node.key.indexOf(":") + 1);
  const edges = [...graph.edges.values()].filter((e) => e.source === node.key || e.target === node.key);
  const truncated = graph.truncated.get(node.key) ?? [];
  const expanded = graph.expanded.has(node.key);
  const open =
    node.type === "asset" ? { href: `/w/${ws.id}?sel=${encodeURIComponent(`asset:${value}`)}`, text: "Show on map" }
    : node.type === "finding" ? { href: `/w/${ws.id}/findings/${value}`, text: "Open finding" }
    : node.type === "indicator" ? { href: `/w/${ws.id}/indicators?id=${value}`, text: "Open indicator" }
    : null;
  return (
    <div className="stack">
      <div>
        <div className="muted small">{TYPE_TEXT[node.type]}</div>
        <h3 className="m-0 text-[15px] font-semibold break-all">{node.label}</h3>
        {node.detail && <div className="muted small">{node.detail}</div>}
        <div className="mono small muted break-all">{node.key}</div>
      </div>
      <div className="row wrap">
        <button className="primary" disabled={busy} onClick={() => onExpand(node.key)}>
          {expanded ? "Reload neighbours" : "Expand"}
        </button>
        <button onClick={() => onRemove(node.key)}><Trash2 size={14} /> Remove</button>
        {open && <Link className="button-link" href={open.href}>{open.text}</Link>}
      </div>
      {truncated.length > 0 && (
        <p className="small muted" role="note">
          Showing the first 40 of each of: {truncated.join(", ")}. The busiest come first.
        </p>
      )}
      <div>
        <h4 className="g-h4">Edges on the canvas ({edges.length})</h4>
        {!expanded && <p className="small muted">Not expanded. Only edges from other nodes are shown.</p>}
        <ul className="list g-edges">
          {edges
            .sort((a, b) => a.kind.localeCompare(b.kind) || b.count - a.count)
            .map((e) => {
              const other = e.source === node.key ? e.target : e.source;
              const o = graph.nodes.get(other);
              const out = e.source === node.key;
              return (
                <li key={edgeId(e)}>
                  <button className="ghost grow g-edge-row" onClick={() => onSelect(other)}>
                    <span className="muted small">{out ? "" : "← "}{edgeText(e)}{out ? " →" : ""}</span>
                    <span className="truncate">{o?.label ?? other}</span>
                  </button>
                  <div className="g-edge-meta small muted">
                    <BasisBadge basis={e.basis} />
                    {e.last_seen && <span title="Last seen"><Time value={e.last_seen} /></span>}
                    {e.evidence_ids.length > 0 && (
                      <Link href={`/w/${ws.id}/evidence`} title={e.evidence_ids.join("\n")}>
                        {e.evidence_ids.length === 1 ? "1 evidence file" : `${e.evidence_ids.length} evidence files`}
                      </Link>
                    )}
                  </div>
                </li>
              );
            })}
        </ul>
      </div>
    </div>
  );
}

function GraphWorkbench() {
  const ws = useWorkspace();
  const fetchExpansion = useExpand();
  const flow = useReactFlow();
  const [graph, setGraph] = useState<GraphState>(emptyGraph);
  const [positions, setPositions] = useState<Map<string, Point>>(new Map());
  const [selection, setSelection] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [path, setPath] = useState<GraphPath | null>(null);
  const [pathFrom, setPathFrom] = useState("");
  const [pathTo, setPathTo] = useState("");
  const [depth, setDepth] = useState(4);
  const [pathNote, setPathNote] = useState("");
  const [copied, setCopied] = useState(false);
  const loaded = useRef(false);

  const place = useCallback((next: GraphState) => {
    setPositions((prev) => layout([...next.nodes.keys()], [...next.edges.values()], prev));
  }, []);

  const expandMany = useCallback(
    async (keys: string[], base?: GraphState) => {
      setBusy(true);
      setError("");
      let next = base ?? graph;
      for (const key of keys) {
        if (next.expanded.size >= MAX_EXPANDED && !next.expanded.has(key)) {
          setError(`Up to ${MAX_EXPANDED} expanded nodes. Remove some to expand more.`);
          break;
        }
        try {
          next = merge(next, await fetchExpansion(key));
        } catch (e) {
          setError(e instanceof ApiError && e.status === 404 ? `Nothing found for ${key}.` : (e as Error).message);
        }
      }
      const grew = next.nodes.size !== graph.nodes.size;
      setGraph(next);
      place(next);
      setBusy(false);
      // Bring new neighbours into view; React Flow needs a frame to measure them first.
      if (grew) window.setTimeout(() => void flow.fitView({ padding: 0.15, maxZoom: 1, duration: 200 }), 60);
      return next;
    },
    [fetchExpansion, flow, graph, place],
  );

  // Restore the expanded nodes from the URL once.
  useEffect(() => {
    if (loaded.current) return;
    loaded.current = true;
    const { expanded, selected } = readGraphUrl(window.location.search);
    if (!expanded.length) return;
    // Started from a promise so the state updates happen after this effect, not inside it.
    void Promise.resolve().then(() => expandMany(expanded, emptyGraph())).then(() => {
      if (selected) setSelection([selected]);
    });
  }, [expandMany]);

  const selected = selection.length === 1 ? selection[0] ?? null : null;
  useEffect(() => {
    if (!loaded.current) return;
    const qs = writeGraphUrl(window.location.search, graph.expanded, selected);
    const url = `${window.location.pathname}${qs ? `?${qs}` : ""}`;
    if (url !== `${window.location.pathname}${window.location.search}`) window.history.replaceState(null, "", url);
  }, [graph.expanded, selected]);

  const common = useMemo(
    () => (selection.length >= 2 ? commonNeighbours(graph.edges.values(), selection) : []),
    [graph.edges, selection],
  );
  const pathNodes = useMemo(() => new Set(path?.nodes.map((n) => n.key) ?? []), [path]);
  const pathEdges = useMemo(() => new Set(path?.edges.map(edgeId) ?? []), [path]);
  const focus = useMemo(() => {
    if (selected) return new Set([selected, ...neighbours(graph.edges.values(), selected)]);
    return null;
  }, [graph.edges, selected]);

  const nodes: GFlowNode[] = useMemo(
    () =>
      [...graph.nodes.values()].map((n) => {
        const p = positions.get(n.key) ?? { x: 0, y: 0 };
        const mark: GNodeData["mark"] = pathNodes.has(n.key) ? "path"
          : common.includes(n.key) ? "common"
          : focus && !focus.has(n.key) ? "dim" : "";
        return {
          id: n.key,
          type: "g",
          position: { x: p.x - G_NODE_W / 2, y: p.y - G_NODE_H / 2 },
          data: { node: n, expanded: graph.expanded.has(n.key), mark },
          selected: selection.includes(n.key),
        };
      }),
    [graph, positions, pathNodes, common, focus, selection],
  );
  const edges: RelationFlowEdge[] = useMemo(
    () =>
      [...graph.edges.values()].map((e) => {
        const id = edgeId(e);
        const onPath = pathEdges.has(id);
        const dim = !onPath && focus !== null && !(focus.has(e.source) && focus.has(e.target) && (e.source === selected || e.target === selected));
        return {
          id,
          source: e.source,
          target: e.target,
          type: "relation",
          data: { text: edgeText(e) },
          className: `g-edge basis-${e.basis} ${onPath ? "on-path" : ""} ${dim ? "dim" : ""}`,
          markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
        };
      }),
    [graph.edges, pathEdges, focus, selected],
  );

  // Selection is kept here, not in React Flow: a plain click selects one node, Ctrl, Cmd or Shift
  // click adds or removes one.
  // A second click on the same node within 400 ms expands it. Counted here rather than with
  // dblclick, because the first click re-renders the node and the browser can lose the pair.
  const lastClick = useRef({ id: "", at: 0 });
  const onNodeClick = useCallback((event: React.MouseEvent, n: GFlowNode) => {
    const many = event.ctrlKey || event.metaKey || event.shiftKey;
    const now = event.timeStamp;
    const twice = !many && lastClick.current.id === n.id && now - lastClick.current.at < 400;
    lastClick.current = { id: twice ? "" : n.id, at: now };
    setSelection((cur) => (many ? (cur.includes(n.id) ? cur.filter((k) => k !== n.id) : [...cur, n.id]) : [n.id]));
    if (twice) void expandMany([n.id]);
  }, [expandMany]);
  const [flowNodes, setFlowNodes, onNodesChange] = useNodesState<GFlowNode>([]);
  // Keep each node's measured size, so React Flow does not hide and re-measure every node on each
  // selection change (a hidden node swallows the second click of a double click).
  useEffect(() => {
    setFlowNodes((prev) => {
      const old = new Map(prev.map((n) => [n.id, n.measured]));
      return nodes.map((n) => {
        const measured = old.get(n.id);
        return measured ? { ...n, measured } : n;
      });
    });
  }, [nodes, setFlowNodes]);

  function selectOnly(key: string) {
    setSelection([key]);
    const p = positions.get(key);
    if (p) void flow.setCenter(p.x, p.y, { zoom: flow.getZoom(), duration: 200 });
  }

  function add(key: string) {
    if (graph.nodes.has(key)) { selectOnly(key); return; }
    void expandMany([key]).then((next) => { if (next.nodes.has(key)) setSelection([key]); });
  }

  function drop(key: string) {
    const next = remove(graph, key);
    setGraph(next);
    setSelection((s) => s.filter((k) => next.nodes.has(k)));
    if (path?.nodes.some((n) => n.key === key)) setPath(null);
  }

  async function findPath() {
    const from = pathFrom || selection[0] || "";
    const to = pathTo || selection[1] || "";
    if (!from || !to) return;
    setBusy(true);
    setPathNote("");
    try {
      const r = await api<GraphPath>(`/workspaces/${ws.id}/graph/path`, { query: { source: from, target: to, max_depth: depth } });
      if (r.found) {
        const next = mergePath(graph, r);
        setGraph(next);
        place(next);
        setPath(r);
        window.setTimeout(() => void flow.fitView({ nodes: r.nodes.map((n) => ({ id: n.key })), padding: 0.3, maxZoom: 1, duration: 200 }), 60);
        setPathNote(`${r.edges.length} ${r.edges.length === 1 ? "hop" : "hops"}, after looking at ${r.expanded} nodes.`);
      } else {
        setPath(null);
        setPathNote(
          `No path within ${depth} hops. The search stops after 150 nodes, so this does not prove there is no connection.`,
        );
      }
    } catch (e) {
      setPathNote((e as Error).message);
    }
    setBusy(false);
  }

  async function copyLink() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Could not copy. The address bar holds the link to this graph.");
    }
  }

  const options = [...graph.nodes.values()].sort((a, b) => a.label.localeCompare(b.label));
  const selectedNode = selected ? graph.nodes.get(selected) : undefined;

  return (
    <div className={`workbench map-workbench ${selectedNode || selection.length > 1 ? "" : "no-detail"}`}>
      <aside className="map-left g-left" aria-label="Graph controls">
        <h4 className="g-h4">Add a node</h4>
        <SeedSearch onPick={add} />

        <h4 className="g-h4 mt-4">Shortest path</h4>
        <div className="stack-sm">
          <select aria-label="From" value={pathFrom} onChange={(e) => setPathFrom(e.target.value)}>
            <option value="">From: first selected</option>
            {options.map((n) => <option key={n.key} value={n.key}>{n.label}</option>)}
          </select>
          <select aria-label="To" value={pathTo} onChange={(e) => setPathTo(e.target.value)}>
            <option value="">To: second selected</option>
            {options.map((n) => <option key={n.key} value={n.key}>{n.label}</option>)}
          </select>
          <div className="row">
            <select aria-label="Most hops" value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
              {[2, 3, 4, 5, 6].map((d) => <option key={d} value={d}>Up to {d} hops</option>)}
            </select>
            <button disabled={busy || !(pathFrom || selection[0]) || !(pathTo || selection[1])} onClick={() => void findPath()}>
              <Route size={14} /> Find
            </button>
          </div>
          {pathNote && <p className="small muted" role="status">{pathNote}{path && <> <button className="link" onClick={() => { setPath(null); setPathNote(""); }}>Clear</button></>}</p>}
        </div>

        <h4 className="g-h4 mt-4">On the canvas</h4>
        <p className="small muted m-0">
          {graph.nodes.size} nodes, {graph.edges.size} edges, {graph.expanded.size} expanded.
          {graph.nodes.size > 0 && <> <button className="link" onClick={() => { setGraph(emptyGraph()); setPositions(new Map()); setSelection([]); setPath(null); }}>Clear all</button></>}
        </p>
        <div className="row mt-1">
          <button className="ghost" onClick={() => void copyLink()} disabled={!graph.expanded.size}>
            {copied ? <Check size={14} /> : <Link2 size={14} />} {copied ? "Copied" : "Copy link"}
          </button>
        </div>

        <div className="g-legend small muted mt-4">
          <div><svg width="28" height="6" aria-hidden><line x1="0" y1="3" x2="28" y2="3" className="lg observed" /></svg> observed in records</div>
          <div><svg width="28" height="6" aria-hidden><line x1="0" y1="3" x2="28" y2="3" className="lg asserted" /></svg> asserted by an analyst</div>
          <div><svg width="28" height="6" aria-hidden><line x1="0" y1="3" x2="28" y2="3" className="lg inferred" /></svg> inferred</div>
          <p className="mt-2">
            Ctrl or Cmd click to select several nodes and see what they share. Common neighbours only count
            edges already loaded, so expand each selected node first.
          </p>
        </div>
      </aside>

      <section className="canvas map-canvas" aria-label="Investigation graph">
        {error && (
          <p className="map-error error" role="alert">
            {error} <button className="link" onClick={() => setError("")}>Dismiss</button>
          </p>
        )}
        {busy && <div className="map-hint" role="status">Loading neighbours</div>}
        {!graph.nodes.size && !busy && (
          <div className="g-empty muted">
            <p>Add an asset, address, account or process on the left to start.</p>
            <p className="small">
              Each expansion loads what the records connect it to: addresses, peers, accounts seen on a host,
              processes and their parents, DNS lookups, indicators and findings.
            </p>
          </div>
        )}
        <ReactFlow<GFlowNode, RelationFlowEdge>
          nodes={flowNodes}
          edges={edges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          nodesConnectable={false}
          connectionMode={ConnectionMode.Loose}
          deleteKeyCode={null}
          maxZoom={2}
          onNodeClick={onNodeClick}
          onNodesChange={onNodesChange}
          onNodeDragStop={(_, n) => setPositions((p) => new Map(p).set(n.id, { x: n.position.x + G_NODE_W / 2, y: n.position.y + G_NODE_H / 2 }))}
          onPaneClick={() => setSelection([])}
          multiSelectionKeyCode={null}
          selectionKeyCode={null}
          minZoom={0.1}
          proOptions={{ hideAttribution: true }}
        >
          <Background gap={24} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </section>

      <aside className="right" aria-label="Details" hidden={!selectedNode && selection.length < 2}>
        <button className="ghost icon detail-close" aria-label="Close details" onClick={() => setSelection([])}><X size={16} /></button>
        {selectedNode && (
          <NodePanel
            node={selectedNode}
            graph={graph}
            busy={busy}
            onSelect={selectOnly}
            onExpand={(k) => void expandMany([k])}
            onRemove={drop}
          />
        )}
        {selection.length > 1 && (
          <div className="stack">
            <h3 className="m-0 text-[15px] font-semibold">{selection.length} selected</h3>
            <div className="row wrap">
              <button
                className="primary"
                disabled={busy || selection.every((k) => graph.expanded.has(k))}
                onClick={() => void expandMany(selection.filter((k) => !graph.expanded.has(k)))}
              >
                Expand all
              </button>
            </div>
            <div>
              <h4 className="g-h4">Common neighbours ({common.length})</h4>
              {selection.some((k) => !graph.expanded.has(k)) && (
                <p className="small muted">Some selected nodes are not expanded, so this list may be short.</p>
              )}
              <ul className="list">
                {common.map((k) => {
                  const n = graph.nodes.get(k);
                  const Icon = ICONS[typeOf(k)];
                  return (
                    <li key={k}>
                      <button className="ghost grow" onClick={() => selectOnly(k)}>
                        <Icon size={13} /> <span className="truncate">{n?.label ?? k}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
              {!common.length && <p className="small muted">None among the loaded edges.</p>}
            </div>
          </div>
        )}
      </aside>
    </div>
  );
}

export default function GraphPage() {
  return (
    <ReactFlowProvider>
      <GraphWorkbench />
    </ReactFlowProvider>
  );
}
