import { describe, expect, it } from "vitest";
import { dayLevel, ofTotal, ranked } from "./overview";

describe("overview helpers", () => {
  it("prints a count with its denominator", () => {
    expect(ofTotal(3, 12)).toBe("3 of 12 (25%)");
    expect(ofTotal(0, 12)).toBe("none of 12");
    expect(ofTotal(0, 0)).toBe("0 of 0");
    expect(ofTotal(1, 400)).toBe("1 of 400 (<1%)");
    expect(ofTotal(999, 1000)).toBe("999 of 1,000 (>99%)");
    expect(ofTotal(5, 5)).toBe("5 of 5 (100%)");
  });

  it("shades days relative to the busiest", () => {
    expect([0, 1, 30, 60, 100].map((n) => dayLevel(n, 100))).toEqual([0, 1, 2, 3, 4]);
    expect(dayLevel(5, 0)).toBe(0);
  });

  it("ranks counts, by a fixed order when given", () => {
    expect(ranked({ a: 1, b: 5, c: 0 })).toEqual([["b", 5], ["a", 1]]);
    expect(ranked({ low: 4, critical: 1 }, ["critical", "high", "low"])).toEqual([["critical", 1], ["low", 4]]);
  });
});
