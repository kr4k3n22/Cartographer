// Color themes. Each theme has a light and a dark palette; the mode picker chooses between them
// or follows the operating system. Every palette is checked for contrast in themes.test.ts.
// All values are plain hex so they can be checked without a browser.

export type Palette = {
  bg: string;
  panel: string;
  raised: string;
  border: string;
  text: string;
  muted: string;
  accent: string;
  accentText: string;
  danger: string;
  warn: string;
  ok: string;
  canvas: string;
};

export type Theme = { id: string; name: string; light: Palette; dark: Palette };

export const THEMES: readonly Theme[] = [
  {
    id: "harbor",
    name: "Harbor",
    light: {
      bg: "#f4f6f9", panel: "#ffffff", raised: "#eaeef4", border: "#d5dbe3", text: "#17202b",
      muted: "#56606d", accent: "#2459c9", accentText: "#ffffff", danger: "#b42318", warn: "#8a5d00",
      ok: "#1a7f37", canvas: "#eceff4",
    },
    dark: {
      bg: "#0e1217", panel: "#161b22", raised: "#1f2630", border: "#2c3440", text: "#e6e9ee",
      muted: "#9aa4b0", accent: "#6b9bf2", accentText: "#0b0d10", danger: "#ff7b72", warn: "#e3b341",
      ok: "#56d364", canvas: "#11161c",
    },
  },
  {
    id: "graphite",
    name: "Graphite",
    light: {
      bg: "#f3f3f2", panel: "#ffffff", raised: "#e9e9e7", border: "#d4d4d1", text: "#1c1c1b",
      muted: "#5c5c58", accent: "#3d4756", accentText: "#ffffff", danger: "#b3261e", warn: "#80590a",
      ok: "#2f7a3a", canvas: "#ebebe9",
    },
    dark: {
      bg: "#121212", panel: "#1b1b1b", raised: "#252525", border: "#333333", text: "#ececec",
      muted: "#a3a3a3", accent: "#c4cad3", accentText: "#121212", danger: "#f28b82", warn: "#e6c069",
      ok: "#81c995", canvas: "#161616",
    },
  },
  {
    id: "evergreen",
    name: "Evergreen",
    light: {
      bg: "#f2f6f3", panel: "#ffffff", raised: "#e5eee8", border: "#cfdcd3", text: "#14211a",
      muted: "#4f6157", accent: "#1d6b45", accentText: "#ffffff", danger: "#b42318", warn: "#855900",
      ok: "#1d6b45", canvas: "#e8efea",
    },
    dark: {
      bg: "#0c1410", panel: "#121d17", raised: "#1a2921", border: "#26392e", text: "#e3efe7",
      muted: "#93aa9c", accent: "#5cc98f", accentText: "#08120c", danger: "#ff8a80", warn: "#e8c15a",
      ok: "#5cc98f", canvas: "#0f1813",
    },
  },
  {
    id: "ember",
    name: "Ember",
    light: {
      bg: "#faf5f1", panel: "#ffffff", raised: "#f3e8df", border: "#e5d3c5", text: "#2a1a10",
      muted: "#6b5446", accent: "#a8420c", accentText: "#ffffff", danger: "#b3261e", warn: "#7d5700",
      ok: "#2b7a3d", canvas: "#f4ebe4",
    },
    dark: {
      bg: "#15100c", panel: "#1e1712", raised: "#2a2019", border: "#3b2d23", text: "#f3e9e1",
      muted: "#b29d8e", accent: "#f08a4b", accentText: "#160c05", danger: "#ff8a80", warn: "#efc35c",
      ok: "#7ccf8c", canvas: "#19130f",
    },
  },
  {
    id: "lagoon",
    name: "Lagoon",
    light: {
      bg: "#f0f6f7", panel: "#ffffff", raised: "#e1eef0", border: "#c9dde0", text: "#10222a",
      muted: "#4a636b", accent: "#0c6b77", accentText: "#ffffff", danger: "#b42318", warn: "#845a00",
      ok: "#1f7a43", canvas: "#e5eff1",
    },
    dark: {
      bg: "#0a1316", panel: "#101c20", raised: "#17282d", border: "#22383e", text: "#e0eef1",
      muted: "#8fabb2", accent: "#4fc6d3", accentText: "#061114", danger: "#ff8a80", warn: "#e8c15a",
      ok: "#6fd39a", canvas: "#0d171a",
    },
  },
  {
    id: "dusk",
    name: "Dusk",
    light: {
      bg: "#f6f4fa", panel: "#ffffff", raised: "#ece7f5", border: "#dad2e9", text: "#1d1630",
      muted: "#5e5675", accent: "#6438c0", accentText: "#ffffff", danger: "#b42318", warn: "#845a00",
      ok: "#1f7a43", canvas: "#eee9f6",
    },
    dark: {
      bg: "#110e19", panel: "#191523", raised: "#231d31", border: "#332a46", text: "#ebe6f5",
      muted: "#a69cbd", accent: "#a989f5", accentText: "#110a20", danger: "#ff8a80", warn: "#e8c15a",
      ok: "#6fd39a", canvas: "#141020",
    },
  },
  {
    id: "sandstone",
    name: "Sandstone",
    light: {
      bg: "#f7f3ea", panel: "#fffdf8", raised: "#efe8d9", border: "#ddd3bf", text: "#2b241a",
      muted: "#655a48", accent: "#7c5418", accentText: "#ffffff", danger: "#a8281e", warn: "#7a5300",
      ok: "#2f7136", canvas: "#f0eadd",
    },
    dark: {
      bg: "#16130e", panel: "#1f1b14", raised: "#2a251c", border: "#3b3427", text: "#f1eadb",
      muted: "#b3a68e", accent: "#dcae62", accentText: "#17120a", danger: "#ff8a80", warn: "#e8c15a",
      ok: "#8acb84", canvas: "#1a1611",
    },
  },
  {
    id: "glacier",
    name: "Glacier",
    light: {
      bg: "#eef4f9", panel: "#ffffff", raised: "#e0ebf4", border: "#c7d8e6", text: "#0f1e2b",
      muted: "#4a5f72", accent: "#1764a0", accentText: "#ffffff", danger: "#b42318", warn: "#845a00",
      ok: "#1f7a43", canvas: "#e3edf5",
    },
    dark: {
      bg: "#0b121a", panel: "#111a24", raised: "#182431", border: "#243344", text: "#e2edf7",
      muted: "#93a9bf", accent: "#7cc0f5", accentText: "#06111b", danger: "#ff8a80", warn: "#e8c15a",
      ok: "#6fd39a", canvas: "#0e1620",
    },
  },
  {
    id: "rosewood",
    name: "Rosewood",
    light: {
      bg: "#faf3f5", panel: "#ffffff", raised: "#f3e4e9", border: "#e5cfd6", text: "#2a1219",
      muted: "#6b4f58", accent: "#a91e4c", accentText: "#ffffff", danger: "#a3200f", warn: "#7d5700",
      ok: "#2b7a3d", canvas: "#f4e8ec",
    },
    dark: {
      bg: "#160c10", panel: "#1f1217", raised: "#2b1a21", border: "#3d2630", text: "#f5e6eb",
      muted: "#b899a3", accent: "#f27ca0", accentText: "#1a0910", danger: "#ff9a7a", warn: "#efc35c",
      ok: "#7ccf8c", canvas: "#1a0f13",
    },
  },
  {
    id: "contrast",
    name: "High contrast",
    light: {
      bg: "#ffffff", panel: "#ffffff", raised: "#f0f0f0", border: "#1a1a1a", text: "#000000",
      muted: "#333333", accent: "#0037a8", accentText: "#ffffff", danger: "#a00000", warn: "#6b4400",
      ok: "#005a1f", canvas: "#f5f5f5",
    },
    dark: {
      bg: "#000000", panel: "#000000", raised: "#1a1a1a", border: "#e6e6e6", text: "#ffffff",
      muted: "#d0d0d0", accent: "#ffd400", accentText: "#000000", danger: "#ff8f8f", warn: "#ffd27a",
      ok: "#7dffa3", canvas: "#0a0a0a",
    },
  },
];

export const DEFAULT_THEME = "harbor";
export const MODES = ["system", "light", "dark"] as const;
export type Mode = (typeof MODES)[number];

export const THEME_KEY = "cartographer.theme";
export const MODE_KEY = "cartographer.mode";

const VARS: Record<keyof Palette, string> = {
  bg: "--bg", panel: "--panel", raised: "--raised", border: "--border", text: "--text",
  muted: "--muted", accent: "--accent", accentText: "--accent-text", danger: "--danger",
  warn: "--warn", ok: "--ok", canvas: "--canvas",
};

function declarations(p: Palette, scheme: "light" | "dark"): string {
  const parts = (Object.keys(VARS) as (keyof Palette)[]).map((k) => `${VARS[k]}:${p[k]}`);
  return `color-scheme:${scheme};${parts.join(";")}`;
}

// The stylesheet for every theme. A theme applies through data-theme on <html>; data-mode is
// "light", "dark" or absent (follow the operating system).
export function themeStylesheet(themes: readonly Theme[] = THEMES): string {
  const out: string[] = [];
  for (const t of themes) {
    const sel = `:root[data-theme="${t.id}"]`;
    const isDefault = t.id === DEFAULT_THEME;
    const light = isDefault ? `:root:not([data-theme]),${sel}` : sel;
    const dark = isDefault ? `:root:not([data-theme])` : null;
    out.push(`${light}{${declarations(t.light, "light")}}`);
    const autoDark = [`${sel}:not([data-mode="light"])`, ...(dark ? [`${dark}:not([data-mode="light"])`] : [])];
    out.push(`@media (prefers-color-scheme: dark){${autoDark.join(",")}{${declarations(t.dark, "dark")}}}`);
    out.push(`${sel}[data-mode="dark"]${dark ? `,${dark}[data-mode="dark"]` : ""}{${declarations(t.dark, "dark")}}`);
  }
  return out.join("\n");
}

export function isTheme(id: string | null | undefined): id is string {
  return !!id && THEMES.some((t) => t.id === id);
}

export function isMode(value: string | null | undefined): value is Mode {
  return !!value && (MODES as readonly string[]).includes(value);
}

// Runs before first paint (see app/layout.tsx) so the saved theme shows without a flash.
// It reads only two short keys from localStorage and checks them against fixed lists.
export function bootScript(): string {
  const ids = JSON.stringify(THEMES.map((t) => t.id));
  return `(function(){try{var d=document.documentElement,t=localStorage.getItem(${JSON.stringify(THEME_KEY)}),m=localStorage.getItem(${JSON.stringify(MODE_KEY)});if(${ids}.indexOf(t)>=0)d.setAttribute("data-theme",t);if(m==="light"||m==="dark")d.setAttribute("data-mode",m);}catch(e){}})();`;
}

// WCAG 2.x relative luminance and contrast ratio.
function channel(v: number): number {
  const c = v / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

export function luminance(hex: string): number {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex);
  if (!m) throw new Error(`Not a #rrggbb color: ${hex}`);
  const [r, g, b] = [m[1], m[2], m[3]].map((x) => parseInt(x ?? "0", 16));
  return 0.2126 * channel(r ?? 0) + 0.7152 * channel(g ?? 0) + 0.0722 * channel(b ?? 0);
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}
