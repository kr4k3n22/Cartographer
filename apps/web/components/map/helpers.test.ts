import { Position } from "@xyflow/react";
import { describe, expect, it } from "vitest";
import { floatingParams } from "./floating";
import { bytesText, colorVar, compact } from "./overlays";

function node(x: number, y: number, w: number, h: number) {
  // Only the fields floatingParams reads.
  return { internals: { positionAbsolute: { x, y } }, measured: { width: w, height: h } } as unknown as Parameters<
    typeof floatingParams
  >[0];
}

describe("floating edges", () => {
  it("attaches on the facing sides of two nodes in a row", () => {
    const p = floatingParams(node(0, 0, 100, 50), node(300, 0, 100, 50));
    expect(p.sx).toBeCloseTo(100);
    expect(p.sy).toBeCloseTo(25);
    expect(p.tx).toBeCloseTo(300);
    expect(p.sourcePos).toBe(Position.Right);
    expect(p.targetPos).toBe(Position.Left);
  });

  it("attaches top and bottom for stacked nodes", () => {
    const p = floatingParams(node(0, 0, 100, 50), node(0, 200, 100, 50));
    expect(p.sy).toBeCloseTo(50);
    expect(p.ty).toBeCloseTo(200);
    expect(p.sourcePos).toBe(Position.Bottom);
    expect(p.targetPos).toBe(Position.Top);
  });
});

describe("overlay formatting", () => {
  it("shortens counts and sizes", () => {
    expect(compact(950)).toBe("950");
    expect(compact(1234)).toBe("1.2k");
    expect(compact(56_000)).toBe("56k");
    expect(compact(2_500_000)).toBe("2.5M");
    expect(bytesText(512)).toBe("512 B");
    expect(bytesText(1536)).toBe("1.5 KB");
  });

  it("maps color tokens to theme variables only", () => {
    expect(colorVar("danger")).toBe("var(--danger)");
  });
});
