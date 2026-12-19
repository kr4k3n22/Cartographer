import { describe, expect, it } from "vitest";
import type { AssetSummary, Relationship, Segment } from "@/lib/api";
import { applyFilter, assetLevel, bySegment, cluster, fitSegments, force, hierarchical, NO_FILTER, NODE_H, NODE_W, purdue, radial, tone } from "./views";

const asset = (id: string, extra: Partial<AssetSummary> = {}): AssetSummary => ({
  id, name: id, asset_type: "server", assessment_state: "unknown", lifecycle_state: "active", criticality: "medium",
  tags: [], source_kind: "manual", version: 1, updated_at: "", primary_ip: null, segment_ids: [], ...extra,
} as unknown as AssetSummary);
const rel = (id: string, s: string, t: string, rel_type = "connected_to"): Relationship =>
  ({ id, source_asset_id: s, target_asset_id: t, rel_type } as unknown as Relationship);
const seg = (id: string, purdue_level: Segment["purdue_level"] = null): Segment =>
  ({ id, name: id, kind: "vlan", cidr: null, vlan_id: null, parent_id: null, description: "", source_kind: "manual", version: 1, purdue_level } as unknown as Segment);

const ids = ["a", "b", "c", "d"];
const rels = [rel("r1", "a", "b"), rel("r2", "b", "c"), rel("r3", "a", "c", "rdp_connection")];

function overlaps(points: { x: number; y: number }[]): boolean {
  return points.some((p, i) => points.some((q, j) => i < j && Math.abs(p.x - q.x) < NODE_W * 0.9 && Math.abs(p.y - q.y) < 40));
}

describe("layouts", () => {
  it("hierarchical puts sources above targets and isolated assets below", () => {
    const r = hierarchical(ids, rels);
    expect(r.assets.size).toBe(4);
    expect(r.assets.get("a")!.y).toBeLessThan(r.assets.get("b")!.y);
    expect(r.assets.get("d")!.y).toBeGreaterThan(r.assets.get("c")!.y);
  });
  it("force is repeatable and spreads nodes out", () => {
    const one = force(ids, rels);
    const two = force(ids, rels);
    expect([...one.assets]).toEqual([...two.assets]);
    expect(overlaps([...one.assets.values()])).toBe(false);
  });
  it("radial puts the centre first and neighbours on the first ring", () => {
    const r = radial(ids, rels, "b");
    const c = r.assets.get("b")!;
    const dist = (id: string) => Math.hypot(r.assets.get(id)!.x - c.x, r.assets.get(id)!.y - c.y);
    expect(dist("a")).toBeCloseTo(dist("c"), 0);
    expect(dist("d")).toBeGreaterThan(dist("a"));
  });
  it("by segment places members inside their segment box", () => {
    const assets = [asset("a", { segment_ids: ["s1"] }), asset("b", { segment_ids: ["s1"] }), asset("c")];
    const r = bySegment(assets, [seg("s1")]);
    const box = r.segments.get("s1")!;
    for (const id of ["a", "b"]) {
      const p = r.assets.get(id)!;
      expect(p.x).toBeGreaterThanOrEqual(box.x);
      expect(p.x + NODE_W).toBeLessThanOrEqual(box.x + box.width);
      expect(p.y).toBeGreaterThan(box.y);
      expect(p.y).toBeLessThan(box.y + box.height);
    }
    expect(r.assets.get("c")!.y).toBeGreaterThan(box.y + box.height);
  });
  it("purdue orders rows from level 5 down, unlevelled last", () => {
    const segs = [seg("ent", "4"), seg("cell", "1"), seg("dmz", "3.5")];
    const assets = [asset("plc", { segment_ids: ["cell"] }), asset("erp", { segment_ids: ["ent"] }), asset("hist", { segment_ids: ["dmz"] }), asset("x")];
    const r = purdue(assets, segs);
    expect(r.bands.map((b) => b.label)).toEqual(["Level 4", "Level 3.5", "Level 1", "No Purdue level"]);
    expect(r.assets.get("erp")!.y).toBeLessThan(r.assets.get("hist")!.y);
    expect(r.assets.get("hist")!.y).toBeLessThan(r.assets.get("plc")!.y);
  });
});

describe("filters, colour and folding", () => {
  it("filters by type, criticality, tag, relationship type and isolation", () => {
    const assets = [asset("a", { criticality: "high", tags: ["ot"] }), asset("b", { asset_type: "plc" }), asset("c", { tags: ["OT"] }), asset("d")];
    expect(applyFilter(assets, rels, { ...NO_FILTER, hiddenTypes: ["plc"] }).assets.has("b")).toBe(false);
    expect([...applyFilter(assets, rels, { ...NO_FILTER, minCriticality: 3 }).assets]).toEqual(["a"]);
    expect([...applyFilter(assets, rels, { ...NO_FILTER, tag: "ot" }).assets].sort()).toEqual(["a", "c"]);
    const noRdp = applyFilter(assets, rels, { ...NO_FILTER, hiddenRelTypes: ["rdp_connection"] });
    expect(noRdp.relationships.has("r3")).toBe(false);
    expect(applyFilter(assets, rels, { ...NO_FILTER, hideIsolated: true }).assets.has("d")).toBe(false);
  });
  it("uses the highest Purdue level of an asset's segments", () => {
    const segs = new Map([["s1", seg("s1", "1")], ["s2", seg("s2", "3")]]);
    expect(assetLevel(asset("a", { segment_ids: ["s1", "s2"] }), segs)).toBe("3");
    expect(tone(asset("a", { segment_ids: ["s1"] }), "purdue", segs)).toBe("accent");
    expect(tone(asset("a", { assessment_state: "confirmed_compromise" }), "assessment", segs)).toBe("danger");
    expect(tone(asset("a"), "none", segs)).toBeNull();
  });
  it("folds segment members and merges their relationships with counts", () => {
    const assets = [asset("a", { segment_ids: ["s1"] }), asset("b", { segment_ids: ["s1"] }), asset("c")];
    const r = cluster(assets, [rel("r1", "a", "c"), rel("r2", "b", "c"), rel("r3", "a", "b")], ["s1"], new Set(["s1"]));
    expect([...r.hidden].sort()).toEqual(["a", "b"]);
    expect(r.members.get("s1")).toBe(2);
    expect(r.edges).toHaveLength(1);
    expect(r.edges[0]!.count).toBe(2);
    expect(r.touched.size).toBe(3);
  });
});

describe("segment boxes after a layout", () => {
  it("purdue groups a row by segment and boxes each group", () => {
    const segs = [seg("a-lan", "4"), seg("b-lan", "4")];
    const assets = [asset("x", { segment_ids: ["a-lan"] }), asset("y", { segment_ids: ["b-lan"] }), asset("z", { segment_ids: ["a-lan"] })];
    const r = purdue(assets, segs, ["a-lan", "b-lan"]);
    const a = r.segments.get("a-lan")!;
    const b = r.segments.get("b-lan")!;
    expect(a.x + a.width).toBeLessThan(b.x);
    for (const id of ["x", "z"]) expect(r.assets.get(id)!.x).toBeGreaterThanOrEqual(a.x);
  });
  it("fits boxes around members for relationship layouts", () => {
    const assets = [asset("a", { segment_ids: ["s"] }), asset("b", { segment_ids: ["s"] }), asset("c"), asset("d")];
    const r = fitSegments(hierarchical(ids, rels), assets, ["s"]);
    const box = r.segments.get("s")!;
    for (const id of ["a", "b"]) {
      const p = r.assets.get(id)!;
      expect(p.x).toBeGreaterThan(box.x);
      expect(p.y + NODE_H).toBeLessThan(box.y + box.height);
    }
  });
});
