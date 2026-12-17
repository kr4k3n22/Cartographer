import { describe, expect, it } from "vitest";
import { byHop, hopTone, parseFacts, splitCitations, unknownCitations, type BlastRadius } from "./blast";

const radius: BlastRadius = {
  seeds: ["a"],
  depth: 2,
  start: "2026-12-01T00:00:00Z",
  end: "2026-12-08T00:00:00Z",
  assets: [
    { id: "a", name: "ws", asset_type: "workstation", criticality: "low", assessment_state: "not_assessed", hop: 0 },
    { id: "c", name: "db", asset_type: "server", criticality: "high", assessment_state: "not_assessed", hop: 2 },
    { id: "b", name: "jump", asset_type: "server", criticality: "medium", assessment_state: "not_assessed", hop: 1 },
  ],
  edges: [],
  notes: [],
};

describe("blast radius", () => {
  it("tones by hop and leaves the rest faint", () => {
    expect([0, 1, 2, 3].map(hopTone)).toEqual(["danger", "warn", "accent", "accent"]);
    expect(hopTone(undefined)).toBe("faint");
  });

  it("groups reached assets by hop without the seeds", () => {
    expect(byHop(radius).map(([h, list]) => [h, list.map((a) => a.name)])).toEqual([
      [1, ["jump"]],
      [2, ["db"]],
    ]);
  });
});

describe("explain selection", () => {
  const input = 'Explain this selection.\n{"facts":[{"id":"F1","text":"ws has 10.0.0.5"},{"id":"F2","text":"x"}]}';

  it("reads the facts back from what was sent", () => {
    expect(parseFacts(input)).toEqual([
      { id: "F1", text: "ws has 10.0.0.5" },
      { id: "F2", text: "x" },
    ]);
    expect(parseFacts("no json")).toEqual([]);
    expect(parseFacts('x {"facts": "nope"}')).toEqual([]);
  });

  it("splits citations and flags ones that were never sent", () => {
    const pieces = splitCitations("ws talks to db [F1, F2]. It is critical [F9].", new Set(["F1", "F2"]));
    expect(pieces).toEqual([
      { text: "ws talks to db " },
      { cite: "F1", known: true },
      { cite: "F2", known: true },
      { text: ". It is critical " },
      { cite: "F9", known: false },
      { text: "." },
    ]);
    expect(unknownCitations(pieces)).toEqual(["F9"]);
  });

  it("leaves text without citations alone", () => {
    expect(splitCitations("plain", new Set())).toEqual([{ text: "plain" }]);
    expect(splitCitations("[link](x) [G1]", new Set())).toEqual([{ text: "[link](x) [G1]" }]);
  });
});
