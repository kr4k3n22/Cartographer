import { describe, expect, it } from "vitest";
import {
  commonNeighbours, edgeId, emptyGraph, isNodeKey, layout, merge, mergePath, readGraphUrl, remove, writeGraphUrl,
  type GraphEdge, type GraphExpansion, type GraphNode,
} from "./graph";

const node = (key: string, label = key): GraphNode => ({ key, type: key.split(":")[0] as GraphNode["type"], label, detail: "" });
const edge = (source: string, kind: string, target: string, basis: GraphEdge["basis"] = "observed"): GraphEdge => ({
  source, target, kind, basis, count: 1, first_seen: null, last_seen: null, evidence_ids: [],
});
const ex = (center: string, around: string[], kind = "seen on"): GraphExpansion => ({
  node: node(center),
  nodes: around.map((k) => node(k)),
  edges: around.map((k) => edge(k, kind, center)),
  truncated: [],
});

describe("graph state", () => {
  it("merges expansions without changing the old state", () => {
    const a = merge(emptyGraph(), ex("asset:1", ["account:alice", "process:cmd.exe"]));
    const b = merge(a, ex("account:alice", ["asset:2"]));
    expect(a.nodes.size).toBe(3);
    expect(b.nodes.size).toBe(4);
    expect([...b.expanded]).toEqual(["asset:1", "account:alice"]);
    expect(b.edges.has(edgeId(edge("asset:2", "seen on", "account:alice")))).toBe(true);
  });

  it("keeps truncation notes per expanded node", () => {
    const g = merge(emptyGraph(), { ...ex("ip:10.0.0.1", ["ip:10.0.0.2"]), truncated: ["talked to"] });
    expect(g.truncated.get("ip:10.0.0.1")).toEqual(["talked to"]);
  });

  it("removes a node and the leaves it brought in, keeping expanded ones", () => {
    let g = merge(emptyGraph(), ex("asset:1", ["account:alice", "process:cmd.exe"]));
    g = merge(g, ex("account:alice", ["asset:2"]));
    const r = remove(g, "asset:1");
    expect(r.nodes.has("asset:1")).toBe(false);
    expect(r.nodes.has("process:cmd.exe")).toBe(false);
    expect(r.nodes.has("account:alice")).toBe(true);
    expect(r.nodes.has("asset:2")).toBe(true);
    expect(r.expanded.has("asset:1")).toBe(false);
  });

  it("finds common neighbours among loaded edges", () => {
    let g = merge(emptyGraph(), ex("account:alice", ["asset:1", "asset:2", "asset:3"]));
    g = merge(g, ex("account:bob", ["asset:2", "asset:3", "asset:4"]));
    expect(commonNeighbours(g.edges.values(), ["account:alice", "account:bob"])).toEqual(["asset:2", "asset:3"]);
    expect(commonNeighbours(g.edges.values(), ["account:alice"])).toEqual([]);
  });

  it("adds a path without marking nodes expanded", () => {
    const g = mergePath(emptyGraph(), {
      found: true, expanded: 3, max_depth: 4,
      nodes: [node("account:alice"), node("asset:1")],
      edges: [edge("account:alice", "seen on", "asset:1")],
    });
    expect(g.nodes.size).toBe(2);
    expect(g.expanded.size).toBe(0);
  });
});

describe("layout", () => {
  it("keeps placed nodes still and puts new ones near their neighbour", () => {
    const prev = new Map([["asset:1", { x: 1000, y: 1000 }]]);
    const edges = [edge("account:a", "seen on", "asset:1"), edge("account:b", "seen on", "asset:1")];
    const out = layout(["asset:1", "account:a", "account:b"], edges, prev);
    expect(out.get("asset:1")).toEqual({ x: 1000, y: 1000 });
    for (const k of ["account:a", "account:b"]) {
      const p = out.get(k);
      expect(p).toBeDefined();
      expect(Math.hypot((p?.x ?? 0) - 1000, (p?.y ?? 0) - 1000)).toBeLessThan(800);
    }
    expect(out.get("account:a")).not.toEqual(out.get("account:b"));
  });

  it("is repeatable", () => {
    const edges = [edge("a:1", "x", "asset:2")];
    expect(layout(["asset:2", "ip:1.1.1.1"], edges, new Map())).toEqual(layout(["asset:2", "ip:1.1.1.1"], edges, new Map()));
  });
});

describe("graph URL", () => {
  it("round-trips expanded nodes and selection, dropping bad keys", () => {
    const qs = writeGraphUrl("other=1", ["asset:1", "account:corp\\alice"], "ip:10.0.0.1");
    const back = readGraphUrl(`?${qs}&n=bogus:1&n=asset:`);
    expect(back.expanded).toEqual(["asset:1", "account:corp\\alice"]);
    expect(back.selected).toBe("ip:10.0.0.1");
    expect(new URLSearchParams(qs).get("other")).toBe("1");
  });

  it("caps the number of expanded nodes", () => {
    const many = Array.from({ length: 50 }, (_, i) => `n=asset:${i}`).join("&");
    expect(readGraphUrl(`?${many}`).expanded).toHaveLength(30);
  });

  it("checks keys", () => {
    expect(isNodeKey("process:cmd.exe")).toBe(true);
    expect(isNodeKey("process:")).toBe(false);
    expect(isNodeKey("thing:1")).toBe(false);
  });
});
