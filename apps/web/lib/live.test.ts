import { describe, expect, it } from "vitest";
import { ago, arrived, bars, isRecent } from "./live";

describe("live helpers", () => {
  it("says how long ago", () => {
    const now = "2026-12-20T10:00:00Z";
    expect(ago("2026-12-20T09:59:18Z", now)).toBe("42 s ago");
    expect(ago("2026-12-20T09:57:00Z", now)).toBe("3 min ago");
    expect(ago("2026-12-20T07:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-12-17T10:00:00Z", now)).toBe("3 days ago");
    expect(ago("2026-12-20T10:00:05Z", now)).toBe("just now");
    expect(ago(null, now)).toBe("never");
  });

  it("scales bars to the row's peak with a floor", () => {
    expect(bars([0, 0])).toEqual([0, 0]);
    expect(bars([0, 1, 100])).toEqual([0, 0.12, 1]);
    expect(bars([2, 4])).toEqual([0.5, 1]);
  });

  it("marks only rows that arrived after the first load", () => {
    expect(arrived(null, [{ id: "a" }]).size).toBe(0);
    expect([...arrived(new Set(["a"]), [{ id: "a" }, { id: "b" }])]).toEqual(["b"]);
  });

  it("tells recent from older records", () => {
    expect(isRecent("2026-12-20T09:59:00Z", "2026-12-20T10:00:00Z")).toBe(true);
    expect(isRecent("2026-12-20T09:50:00Z", "2026-12-20T10:00:00Z")).toBe(false);
    expect(isRecent("2026-12-20T09:59:00Z", null)).toBe(false);
  });
});
