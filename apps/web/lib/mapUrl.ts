/**
 * The map's view state as URL search parameters, so a view can be bookmarked or sent to a
 * colleague. Reading is strict: anything malformed is dropped rather than trusted, and the
 * URL never carries data, only which records to show and how.
 */

export type ColorByValue = "none" | "assessment" | "criticality" | "purdue";

export type MapUrlState = {
  map: string | null;
  selected: string | null;
  hiddenLayers: string[];
  hiddenPaths: string[];
  relationships: boolean;
  traffic: boolean;
  /** Time window in epoch milliseconds. */
  window: { start: number; end: number } | null;
  colorBy: ColorByValue;
  hiddenTypes: string[];
  minCriticality: number;
  tag: string;
  hiddenRelTypes: string[];
  hideIsolated: boolean;
  folded: string[];
  /** Pan and zoom: x, y and zoom of the canvas. */
  viewport: { x: number; y: number; zoom: number } | null;
};

export const DEFAULT_MAP_URL_STATE: MapUrlState = {
  map: null,
  selected: null,
  hiddenLayers: [],
  hiddenPaths: [],
  relationships: true,
  traffic: true,
  window: null,
  colorBy: "none",
  hiddenTypes: [],
  minCriticality: 0,
  tag: "",
  hiddenRelTypes: [],
  hideIsolated: false,
  folded: [],
  viewport: null,
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SELECTION = /^(asset|segment|rel|ann|path):[0-9a-f-]{36}$/i;
const SLUG = /^[a-z0-9_]{1,64}$/;
const COLOR_BY: ColorByValue[] = ["none", "assessment", "criticality", "purdue"];
const MAX_LIST = 200;

const uuids = (values: string[]) => values.filter((v) => UUID.test(v)).slice(0, MAX_LIST);
const slugs = (values: string[]) => values.filter((v) => SLUG.test(v)).slice(0, MAX_LIST);

function finite(v: string | null, min: number, max: number): number | null {
  if (v === null || v.trim() === "") return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
}

export function readMapUrl(params: URLSearchParams): MapUrlState {
  const s: MapUrlState = { ...DEFAULT_MAP_URL_STATE };
  const map = params.get("map");
  if (map && UUID.test(map)) s.map = map;
  const sel = params.get("sel");
  if (sel && SELECTION.test(sel)) s.selected = sel;
  s.hiddenLayers = params.getAll("hl").filter((v) => v.length > 0 && v.length <= 64).slice(0, MAX_LIST);
  s.hiddenPaths = uuids(params.getAll("hp"));
  s.relationships = params.get("rel") !== "0";
  // Observed connections are shown unless turned off (ADR 0032).
  s.traffic = params.get("traffic") !== "0";
  const from = finite(params.get("from"), 0, 8.64e15);
  const to = finite(params.get("to"), 0, 8.64e15);
  if (from !== null && to !== null && to > from) s.window = { start: from, end: to };
  const color = params.get("color") as ColorByValue | null;
  if (color && COLOR_BY.includes(color)) s.colorBy = color;
  s.hiddenTypes = slugs(params.getAll("ht"));
  s.minCriticality = finite(params.get("crit"), 0, 4) ?? 0;
  const tag = params.get("tag") ?? "";
  s.tag = tag.length <= 64 ? tag : "";
  s.hiddenRelTypes = slugs(params.getAll("hr"));
  s.hideIsolated = params.get("iso") === "1";
  s.folded = uuids(params.getAll("fold"));
  const v = (params.get("v") ?? "").split(",");
  if (v.length === 3) {
    const [x, y, zoom] = [finite(v[0] ?? null, -1e7, 1e7), finite(v[1] ?? null, -1e7, 1e7), finite(v[2] ?? null, 0.01, 10)];
    if (x !== null && y !== null && zoom !== null) s.viewport = { x, y, zoom };
  }
  return s;
}

/** Only values that differ from the default are written, so a plain map has a short URL. */
export function writeMapUrl(s: MapUrlState): URLSearchParams {
  const p = new URLSearchParams();
  if (s.map) p.set("map", s.map);
  if (s.selected) p.set("sel", s.selected);
  for (const l of s.hiddenLayers) p.append("hl", l);
  for (const id of s.hiddenPaths) p.append("hp", id);
  if (!s.relationships) p.set("rel", "0");
  if (!s.traffic) p.set("traffic", "0");
  if (s.window) {
    p.set("from", String(Math.round(s.window.start)));
    p.set("to", String(Math.round(s.window.end)));
  }
  if (s.colorBy !== "none") p.set("color", s.colorBy);
  for (const t of s.hiddenTypes) p.append("ht", t);
  if (s.minCriticality > 0) p.set("crit", String(s.minCriticality));
  if (s.tag) p.set("tag", s.tag);
  for (const t of s.hiddenRelTypes) p.append("hr", t);
  if (s.hideIsolated) p.set("iso", "1");
  for (const id of s.folded) p.append("fold", id);
  if (s.viewport) {
    const r = (n: number, d: number) => String(Math.round(n * 10 ** d) / 10 ** d);
    p.set("v", `${r(s.viewport.x, 0)},${r(s.viewport.y, 0)},${r(s.viewport.zoom, 3)}`);
  }
  return p;
}
