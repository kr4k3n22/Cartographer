import { describe, expect, it } from "vitest";
import { activity, bestCoverage, bucket, buildColumns, summary, type AttackCell, type AttackMatrix } from "./attack";

const cell = (technique: string, extra: Partial<AttackCell> = {}): AttackCell => ({
  technique, coverage: null, rules: [], views: [], hits: 0, findings: [], hypotheses: [], hunts: [], hops: [], ...extra,
});
const ref = { id: "1", title: "x", state: "open" };

const m: Pick<AttackMatrix, "tactics" | "techniques" | "cells"> = {
  tactics: [
    { id: "TA0006", name: "Credential Access", shortname: "credential-access", techniques: ["T1003", "T1558"] },
    { id: "TA0008", name: "Lateral Movement", shortname: "lateral-movement", techniques: ["T1021"] },
  ],
  techniques: [
    { id: "T1003", name: "OS Credential Dumping", parent: null, tactics: ["credential-access"], platforms: [] },
    { id: "T1003.006", name: "DCSync", parent: "T1003", tactics: ["credential-access"], platforms: [] },
    { id: "T1003.001", name: "LSASS Memory", parent: "T1003", tactics: ["credential-access"], platforms: [] },
    { id: "T1558", name: "Steal or Forge Kerberos Tickets", parent: null, tactics: ["credential-access"], platforms: [] },
    { id: "T1021", name: "Remote Services", parent: null, tactics: ["lateral-movement"], platforms: [] },
  ],
  cells: [
    cell("T1003.006", { coverage: "no_data", findings: [ref] }),
    cell("T1003.001", { coverage: "rule_with_data", hits: 3 }),
    cell("T1021", { coverage: "view_with_data" }),
  ],
};

describe("attack matrix helpers", () => {
  it("rolls sub-techniques up into their parent", () => {
    const cols = buildColumns(m);
    const cred = cols[0]?.rows.find((r) => r.technique.id === "T1003");
    expect(cred?.coverage).toBe("rule_with_data");
    expect(cred?.score).toBe(4);
    expect(cred?.children.map((c) => c.technique.id)).toEqual(["T1003.001", "T1003.006"]);
  });

  it("filters to techniques with coverage or activity, and by search", () => {
    expect(buildColumns(m, { onlyActive: true })[0]?.rows.map((r) => r.technique.id)).toEqual(["T1003"]);
    expect(buildColumns(m, { query: "dcsync" })[0]?.rows.map((r) => r.technique.id)).toEqual(["T1003"]);
    expect(buildColumns(m, { query: "t1021" })[0]?.rows).toEqual([]);
  });

  it("ranks coverage and buckets activity", () => {
    expect(bestCoverage("no_data", "view_with_data")).toBe("view_with_data");
    expect(bestCoverage(null, "no_data")).toBe("no_data");
    expect([0, 1, 3, 7, 40].map(bucket)).toEqual([0, 1, 2, 3, 4]);
    expect(activity(cell("x", { hits: 2, hops: [ref], hunts: [ref] }))).toBe(4);
  });

  it("summarises what is shown", () => {
    expect(summary(buildColumns(m))).toEqual({ covered: 2, active: 1, total: 3 });
  });
});
