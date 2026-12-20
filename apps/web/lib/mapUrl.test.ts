import { describe, expect, it } from "vitest";
import { DEFAULT_MAP_URL_STATE, readMapUrl, writeMapUrl, type MapUrlState } from "./mapUrl";

const id = "0b7c3a1e-1111-4222-8333-944455556666";
const id2 = "1b7c3a1e-1111-4222-8333-944455556666";

describe("map view URL", () => {
  it("writes nothing for the default view and reads defaults back", () => {
    expect(writeMapUrl(DEFAULT_MAP_URL_STATE).toString()).toBe("");
    expect(readMapUrl(new URLSearchParams())).toEqual(DEFAULT_MAP_URL_STATE);
  });

  it("round-trips a full view", () => {
    const s: MapUrlState = {
      map: id, selected: `asset:${id2}`, hiddenLayers: ["Notes", "Phase, 2"], hiddenPaths: [id2],
      relationships: false, traffic: false, window: { start: 1765540800000, end: 1765627200000 },
      colorBy: "purdue", hiddenTypes: ["printer"], minCriticality: 3, tag: "ot", hiddenRelTypes: ["member_of"],
      hideIsolated: true, folded: [id], viewport: { x: -120, y: 48, zoom: 0.75 },
    };
    expect(readMapUrl(new URLSearchParams(writeMapUrl(s).toString()))).toEqual(s);
  });

  it("drops malformed or hostile values", () => {
    const p = new URLSearchParams(
      "map=../../etc&sel=asset:<script>&hp=nope&color=red&crit=9&from=5&to=1&ht=Bad%20Type&fold=x&v=1,2,abc&tag=" + "x".repeat(65),
    );
    const s = readMapUrl(p);
    expect(s.map).toBeNull();
    expect(s.selected).toBeNull();
    expect(s.hiddenPaths).toEqual([]);
    expect(s.colorBy).toBe("none");
    expect(s.minCriticality).toBe(0);
    expect(s.window).toBeNull();
    expect(s.hiddenTypes).toEqual([]);
    expect(s.folded).toEqual([]);
    expect(s.viewport).toBeNull();
    expect(s.tag).toBe("");
  });

  it("shows observed traffic by default and keeps an explicit off", () => {
    expect(readMapUrl(new URLSearchParams()).traffic).toBe(true);
    expect(readMapUrl(new URLSearchParams("traffic=0")).traffic).toBe(false);
    expect(writeMapUrl({ ...DEFAULT_MAP_URL_STATE, traffic: false }).toString()).toBe("traffic=0");
  });

  it("caps list lengths", () => {
    const p = new URLSearchParams();
    for (let i = 0; i < 500; i++) p.append("ht", `t${i}`);
    expect(readMapUrl(p).hiddenTypes).toHaveLength(200);
  });
});
