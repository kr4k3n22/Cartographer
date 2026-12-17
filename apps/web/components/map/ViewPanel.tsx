"use client";

import { label, type AssetSummary, type Relationship } from "@/lib/api";
import { CRITICALITY_RANK, filterActive, LAYOUTS, NO_FILTER, type ColorBy, type LayoutKind, type MapFilter } from "./views";

const COLOR_BY: { value: ColorBy; text: string }[] = [
  { value: "none", text: "Asset type only" },
  { value: "assessment", text: "Compromise assessment" },
  { value: "criticality", text: "Criticality" },
  { value: "purdue", text: "Purdue level" },
];

const LEGEND: Record<Exclude<ColorBy, "none">, [string, string][]> = {
  assessment: [["danger", "confirmed compromise"], ["warn", "suspected compromise"], ["ok", "assessed or remediated"], ["muted", "not assessed"]],
  criticality: [["danger", "critical"], ["warn", "high"], ["accent", "medium"], ["muted", "low or unknown"]],
  purdue: [["ok", "levels 3 to 5"], ["warn", "level 3.5, industrial DMZ"], ["accent", "levels 0 to 2, control"], ["muted", "no level"]],
};

function toggle(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

/** Layout, filter, colour and folding controls for the map. */
export function ViewPanel({
  assets, relationships, shown, filter, onFilter, colorBy, onColorBy, canEdit, previewing, onPreview,
  segmentsOnMap, folded, onFoldAll, busy, largeMap,
}: {
  busy: boolean;
  largeMap: boolean;
  assets: AssetSummary[];
  relationships: Relationship[];
  shown: number;
  filter: MapFilter;
  onFilter: (f: MapFilter) => void;
  colorBy: ColorBy;
  onColorBy: (c: ColorBy) => void;
  canEdit: boolean;
  previewing: LayoutKind | null;
  onPreview: (k: LayoutKind) => void;
  segmentsOnMap: number;
  folded: number;
  onFoldAll: (fold: boolean) => void;
}) {
  const types = [...new Set(assets.map((a) => a.asset_type))].sort();
  const relTypes = [...new Set(relationships.map((r) => r.rel_type))].sort();
  const tags = [...new Set(assets.flatMap((a) => a.tags))].sort();
  return (
    <div className="stack view-panel">
      <div>
        <h4>Arrange</h4>
        <div className="layout-grid">
          {LAYOUTS.map((l) => (
            <button key={l.kind} type="button" title={l.hint} aria-pressed={previewing === l.kind} disabled={!assets.length || busy}
              onClick={() => onPreview(l.kind)}>
              {busy && previewing === l.kind ? "Arranging…" : l.text}
            </button>
          ))}
        </div>
        <p className="muted small mt-1 mb-0">
          {canEdit ? "Shows a preview first. Nothing moves until you keep it." : "A preview only; read-only access cannot save positions."}
        </p>
      </div>
      <label className="field">Color by
        <select value={colorBy} onChange={(e) => onColorBy(e.target.value as ColorBy)}>
          {COLOR_BY.map((c) => <option key={c.value} value={c.value}>{c.text}</option>)}
        </select>
      </label>
      {colorBy !== "none" && (
        <ul className="plain legend">
          {LEGEND[colorBy].map(([tone, text]) => (
            <li key={tone + text}><span className={`swatch-dot tone-${tone}`} aria-hidden="true" />{text}</li>
          ))}
        </ul>
      )}
      <div>
        <h4>Filter <span className="muted">· {shown} of {assets.length} assets</span></h4>
        <div className="stack" style={{ gap: 6 }}>
          <label className="field">Minimum criticality
            <select value={filter.minCriticality} onChange={(e) => onFilter({ ...filter, minCriticality: Number(e.target.value) })}>
              <option value={0}>Any</option>
              {(["low", "medium", "high", "critical"] as const).map((c) => <option key={c} value={CRITICALITY_RANK[c]}>{c} and above</option>)}
            </select>
          </label>
          {tags.length > 0 && (
            <label className="field">Tag
              <select value={filter.tag} onChange={(e) => onFilter({ ...filter, tag: e.target.value })}>
                <option value="">Any</option>
                {tags.map((t) => <option key={t}>{t}</option>)}
              </select>
            </label>
          )}
          <details>
            <summary className="small">Asset types ({types.length - filter.hiddenTypes.filter((t) => types.includes(t)).length} of {types.length})</summary>
            <ul className="plain checks">
              {types.map((t) => (
                <li key={t}><label><input type="checkbox" checked={!filter.hiddenTypes.includes(t)}
                  onChange={() => onFilter({ ...filter, hiddenTypes: toggle(filter.hiddenTypes, t) })} /> {label(t)}</label></li>
              ))}
            </ul>
          </details>
          {relTypes.length > 0 && (
            <details>
              <summary className="small">Relationship types ({relTypes.length - filter.hiddenRelTypes.filter((t) => relTypes.includes(t)).length} of {relTypes.length})</summary>
              <ul className="plain checks">
                {relTypes.map((t) => (
                  <li key={t}><label><input type="checkbox" checked={!filter.hiddenRelTypes.includes(t)}
                    onChange={() => onFilter({ ...filter, hiddenRelTypes: toggle(filter.hiddenRelTypes, t) })} /> {label(t)}</label></li>
                ))}
              </ul>
            </details>
          )}
          <label className="small row" style={{ gap: 6 }}>
            <input type="checkbox" checked={filter.hideIsolated} onChange={(e) => onFilter({ ...filter, hideIsolated: e.target.checked })} />
            Hide assets with no shown relationship
          </label>
          {filterActive(filter) && <div><button type="button" className="link small" onClick={() => onFilter(NO_FILTER)}>Clear filters</button></div>}
        </div>
      </div>
      {segmentsOnMap > 0 && (
        <div>
          <h4>Fold segments <span className="muted">· {folded} of {segmentsOnMap} folded</span></h4>
          <div className="row">
            <button type="button" disabled={folded === segmentsOnMap} onClick={() => onFoldAll(true)}>Fold all</button>
            <button type="button" disabled={folded === 0} onClick={() => onFoldAll(false)}>Unfold all</button>
          </div>
          <p className="muted small mt-1 mb-0">
            A folded segment hides its members and merges their relationships into one line with a count.
            {largeMap ? " This map has many assets, so its segments start folded." : ""}
          </p>
        </div>
      )}
    </div>
  );
}
