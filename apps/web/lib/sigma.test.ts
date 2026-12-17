import { describe, expect, it } from "vitest";
import { categoryText, fileProblem, isDirty, sortRules, type SigmaRule } from "./sigma";

const rule = (over: Partial<SigmaRule>): SigmaRule => ({
  id: "1", detection_rule: "sigma:1", title: "b", rule_uid: "", description: "", author: "", sigma_status: "",
  sigma_level: "medium", level: "medium", category: "process_creation", techniques: [], enabled: true, source: "x",
  sha256: "", error: "", created_at: "", created_by_name: "", updated_at: null, updated_by_name: "", version: 1,
  ...over,
});

describe("sigma helpers", () => {
  it("names categories and passes unknown ones through", () => {
    expect(categoryText("process_creation")).toContain("event 1");
    expect(categoryText("image_load")).toBe("image_load");
  });

  it("tracks unsaved edits", () => {
    expect(isDirty(null, "  ")).toBe(false);
    expect(isDirty(null, "title: x")).toBe(true);
    expect(isDirty(rule({ source: "a" }), "a")).toBe(false);
    expect(isDirty(rule({ source: "a" }), "b")).toBe(true);
  });

  it("lists broken rules first, then enabled, then by title", () => {
    const out = sortRules([
      rule({ id: "1", title: "c" }),
      rule({ id: "2", title: "a", enabled: false }),
      rule({ id: "3", title: "z", error: "bad" }),
      rule({ id: "4", title: "b" }),
    ]);
    expect(out.map((r) => r.id)).toEqual(["3", "4", "1", "2"]);
  });

  it("checks files before reading them", () => {
    expect(fileProblem("rule.yml", 10)).toBe("");
    expect(fileProblem("rule.YAML", 10)).toBe("");
    expect(fileProblem("rule.txt", 10)).toMatch(/yml/);
    expect(fileProblem("rule.yml", 70_000)).toMatch(/64 KiB/);
  });
});
