import { describe, expect, it } from "vitest";
import { parseReadiness } from "./readiness";

describe("parseReadiness", () => {
  it("accepts a well-formed payload", () => {
    expect(parseReadiness({ status: "ready", checks: { database: "ok" } })).toEqual({
      status: "ready",
      checks: { database: "ok" },
    });
  });

  it("rejects unknown states", () => {
    expect(parseReadiness({ status: "ready", checks: { database: "maybe" } })).toBeNull();
    expect(parseReadiness({ status: "fine", checks: {} })).toBeNull();
    expect(parseReadiness(null)).toBeNull();
    expect(parseReadiness("ready")).toBeNull();
  });
});
