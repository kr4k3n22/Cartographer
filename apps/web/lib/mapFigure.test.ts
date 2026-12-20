import { describe, expect, it } from "vitest";
import type { AdversaryPath, Annotation, AssetSummary, MapDetail, Relationship } from "./api";
import { ASSET_H, ASSET_W, buildFigure, clip, edgeBetween } from "./mapFigure";
import { fileStem, leadCount, paragraphs, severityLine } from "./reports";

const asset = (id: string, name: string): AssetSummary => ({
  id, name, asset_type: "server", assessment_state: "", lifecycle_state: "", criticality: "", tags: [],
  source_kind: "analyst_assertion", version: 1, updated_at: "", primary_ip: "10.0.0.1", segment_ids: [],
});
const rel = (id: string, s: string, t: string, kind: Relationship["source_kind"]): Relationship => ({
  id, source_asset_id: s, target_asset_id: t, rel_type: "connects", direction: "directed", label: "", protocol: "tcp",
  port: 445, description: "", confidence: "", verification: "", source_kind: kind, version: 1,
});

const detail: MapDetail = {
  map: { id: "m", name: "Plant", description: "", auto_built: false, version: 1 },
  nodes: [
    { id: "1", asset_id: "a", segment_id: null, x: 0, y: 0, width: null, height: null },
    { id: "2", asset_id: "b", segment_id: null, x: 400, y: 0, width: null, height: null },
    { id: "3", asset_id: null, segment_id: "s", x: -20, y: -40, width: 700, height: 200 },
    { id: "4", asset_id: "gone", segment_id: null, x: 9000, y: 9000, width: null, height: null },
  ],
  assets: [asset("a", "eng-ws-07"), asset("b", "a-very-long-file-server-name-01")],
  segments: [{ id: "s", kind: "subnet", name: "OT", cidr: "10.0.0.0/24", vlan_id: null, parent_id: null, description: "", source_kind: "analyst_assertion", version: 1 }],
  relationships: [rel("r1", "a", "b", "observation"), rel("r2", "b", "a", "analyst_assertion"), rel("r3", "a", "zz", "observation")],
};

const path: AdversaryPath = {
  id: "p", name: "Lateral", description: "", status: "supported", confidence: "", color: "danger", created_at: "",
  created_by: "", created_by_name: "", updated_at: null, version: 1,
  hops: [
    { id: "h1", seq: 1, source_asset_id: "a", target_asset_id: "b", source_name: "", target_name: "", technique: "", occurred_at: null, verification: "observed", note: "", evidence_ids: [], created_by_name: "", version: 1 },
    { id: "h2", seq: 2, source_asset_id: "b", target_asset_id: "x", source_name: "", target_name: "", technique: "", occurred_at: null, verification: "asserted", note: "", evidence_ids: [], created_by_name: "", version: 1 },
  ],
};

const arrow: Annotation = {
  id: "n", map_id: "m", layer: "", kind: "arrow", geometry: { x: 100, y: 300, w: 50, h: 50, points: [[0, 0], [80, 120]] },
  color: "accent", body: "", created_at: "", created_by: "", created_by_name: "", updated_at: null, version: 1, can_edit: true,
};

describe("map figure", () => {
  it("lays out what is on the map and counts what is not", () => {
    const f = buildFigure(detail, [arrow], [path], new Set(["b"]));
    expect(f.assets.map((a) => a.id)).toEqual(["a", "b"]);
    expect(f.assets[1]?.flagged).toBe(true);
    expect(f.assets[1]?.name.endsWith("…")).toBe(true);
    expect(f.relationships.map((r) => [r.id, r.observed])).toEqual([["r1", true], ["r2", false]]);
    expect(f.hops).toHaveLength(1);
    expect(f.offMap).toBe(1);
    // Bounds include the segment, the arrow's end point and padding.
    expect(f.x).toBe(-52);
    expect(f.y).toBe(-72);
    expect(f.legendY).toBe(300 + 120 + 32 + 8);
    expect(f.legend.map((l) => l.kind)).toEqual(["segment", "asset", "flagged", "observed", "asserted", "hop", "drawing"]);
  });

  it("drops disproven paths and handles an empty map", () => {
    const f = buildFigure({ ...detail, nodes: [] }, [], [{ ...path, status: "disproven" }]);
    expect(f.hops).toHaveLength(0);
    expect(f.legend).toEqual([]);
    expect(f.width).toBeGreaterThanOrEqual(480);
  });

  it("ends edges at the box borders", () => {
    const e = edgeBetween({ x: 0, y: 0 }, { x: 400, y: 0 });
    expect(e).toEqual({ x1: ASSET_W, y1: ASSET_H / 2, x2: 400, y2: ASSET_H / 2 });
    expect(clip("abcdef", 4)).toBe("abc…");
  });
});

describe("report helpers", () => {
  it("summarizes counts and names files", () => {
    expect(severityLine({ low: 2, critical: 1 })).toBe("1 critical, 2 low");
    expect(severityLine({})).toBe("none");
    expect(leadCount({ confirmed: 2, suspected: 1, inferred: 3 })).toBe(4);
    expect(fileStem("Weekly <b>report</b>")).toBe("Weekly-b-report-b");
    expect(fileStem("///")).toBe("report");
    expect(paragraphs("a\n\n\n b \n")).toEqual(["a", "b"]);
  });
});
