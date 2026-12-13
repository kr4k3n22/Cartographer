import { describe, expect, it } from "vitest";
import { bootScript, contrast, DEFAULT_THEME, isMode, isTheme, THEMES, themeStylesheet } from "./themes";

describe("themes", () => {
  it("has ten themes with unique ids", () => {
    expect(THEMES).toHaveLength(10);
    expect(new Set(THEMES.map((t) => t.id)).size).toBe(10);
    expect(isTheme(DEFAULT_THEME)).toBe(true);
  });

  for (const t of THEMES) {
    for (const mode of ["light", "dark"] as const) {
      const p = t[mode];
      it(`${t.name} ${mode} meets WCAG AA contrast`, () => {
        const pairs: [string, string, string, number][] = [
          ["text on bg", p.text, p.bg, 7],
          ["text on panel", p.text, p.panel, 7],
          ["text on raised", p.text, p.raised, 4.5],
          ["muted on panel", p.muted, p.panel, 4.5],
          ["muted on bg", p.muted, p.bg, 4.5],
          ["accent on panel", p.accent, p.panel, 4.5],
          ["accent text on accent", p.accentText, p.accent, 4.5],
          ["danger on panel", p.danger, p.panel, 4.5],
          ["warn on panel", p.warn, p.panel, 4.5],
          ["ok on panel", p.ok, p.panel, 4.5],
          ["border on panel", p.border, p.panel, 1.2],
        ];
        const failing = pairs
          .map(([name, fg, bg, min]) => ({ name, ratio: contrast(fg, bg), min }))
          .filter((r) => r.ratio < r.min)
          .map((r) => `${r.name} ${r.ratio.toFixed(2)} < ${r.min}`);
        expect(failing).toEqual([]);
      });
    }
  }

  it("emits a stylesheet that covers every theme and mode", () => {
    const css = themeStylesheet();
    for (const t of THEMES) {
      expect(css).toContain(`:root[data-theme="${t.id}"]`);
      expect(css).toContain(`:root[data-theme="${t.id}"][data-mode="dark"]`);
    }
    expect(css).toContain(":root:not([data-theme])");
    expect(css).not.toMatch(/url\(|@import/);
  });

  it("validates stored values before using them", () => {
    expect(isTheme("dusk")).toBe(true);
    expect(isTheme("javascript:alert(1)")).toBe(false);
    expect(isMode("dark")).toBe(true);
    expect(isMode("purple")).toBe(false);
    const script = bootScript();
    expect(script).toContain('"harbor"');
    expect(script).not.toContain("innerHTML");
  });
});
