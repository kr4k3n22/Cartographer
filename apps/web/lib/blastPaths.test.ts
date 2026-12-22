import { describe, expect, it } from "vitest";
import { aiStep, byRole, factIndex, pathLabel, reviewOf, type BlastPath, type BlastTechnique } from "./blastPaths";

const t = (id: string, role: BlastTechnique["role"]): BlastTechnique => ({
  id, name: id, tactic: "", role, why: "", check: "",
});

describe("lateral movement paths", () => {
  it("orders techniques as an attacker would need them", () => {
    const grouped = byRole([t("T1569.002", "follow_on"), t("T1021.002", "primary"), t("T1550.002", "precondition")]);
    expect(grouped.map(([role, list]) => [role, list.map((x) => x.id)])).toEqual([
      ["precondition", ["T1550.002"]],
      ["primary", ["T1021.002"]],
      ["follow_on", ["T1569.002"]],
    ]);
    expect(byRole([t("T1021.001", "primary")]).map(([r]) => r)).toEqual(["primary"]);
  });

  it("picks the AI techniques for a step and the review for a path", () => {
    const ai = {
      likelihood: "high" as const, reason: "", facts: [], checks: [],
      techniques: [
        { step: 1, technique: "T1021.001", name: "RDP", facts: ["F1"], reason: "", from_playbook: true },
        { step: 2, technique: "T1047", name: "WMI", facts: ["F2"], reason: "", from_playbook: false },
      ],
    };
    expect(aiStep(ai, 2).map((x) => x.technique)).toEqual(["T1047"]);
    expect(aiStep(undefined, 1)).toEqual([]);
    const reviews = [{ path_key: "P2", state: "rejected" as const, adversary_path_id: null, note: "", reviewed_by_name: "a", reviewed_at: "" }];
    expect(reviewOf({ reviews }, "P2")?.state).toBe("rejected");
    expect(reviewOf({ reviews }, "P1")).toBeUndefined();
    expect(factIndex([{ id: "F1", text: "x", paths: ["P1"] }]).get("F1")).toBe("x");
  });

  it("labels a path by its start and end", () => {
    const step = { source_name: "ws-07", target_name: "jump" };
    const p = { target_name: "db", steps: [step, { source_name: "jump", target_name: "db" }] } as unknown as BlastPath;
    expect(pathLabel(p)).toBe("ws-07 → db");
  });
});
