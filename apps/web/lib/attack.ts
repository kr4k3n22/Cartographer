/**
 * ATT&CK matrix: types for the API response and the pure helpers that turn it into columns,
 * scores and colour buckets. Kept free of React so it can be tested directly.
 */

export type AttackDomain = "enterprise" | "ics" | "mobile";
export type CoverageState = "rule_with_data" | "view_with_data" | "no_data";

export interface AttackTactic { id: string; name: string; shortname: string; techniques: string[] }
export interface AttackTechnique { id: string; name: string; parent: string | null; tactics: string[]; platforms: string[] }
export interface AttackRef { id: string; title: string; state: string }
export interface AttackCell {
  technique: string;
  coverage: CoverageState | null;
  rules: { id: string; title: string; data_present: boolean; hits: number }[];
  views: { id: string; title: string; data_present: boolean }[];
  hits: number;
  findings: AttackRef[];
  hypotheses: AttackRef[];
  hunts: AttackRef[];
  hops: AttackRef[];
}
export interface AttackMatrix {
  domain: AttackDomain;
  source: "loaded" | "builtin";
  set_name: string;
  version: string;
  available_domains: AttackDomain[];
  start: string;
  end: string;
  tactics: AttackTactic[];
  techniques: AttackTechnique[];
  cells: AttackCell[];
  unmatched: string[];
  attribution: string;
}

export type MatrixMode = "coverage" | "activity";
export const MATRIX_MODES: readonly MatrixMode[] = ["coverage", "activity"];
export const DOMAIN_TEXT: Record<AttackDomain, string> = { enterprise: "Enterprise", ics: "ICS", mobile: "Mobile" };

const RANK: Record<CoverageState, number> = { no_data: 1, view_with_data: 2, rule_with_data: 3 };
export const COVERAGE_TEXT: Record<CoverageState, string> = {
  rule_with_data: "Rule, data present",
  view_with_data: "Hunting view, data present",
  no_data: "Looked for, data missing",
};

/** Everything that points at a technique in this workspace: rule matches plus citations. */
export function activity(cell: AttackCell | undefined): number {
  if (!cell) return 0;
  return cell.hits + cell.findings.length + cell.hypotheses.length + cell.hunts.length + cell.hops.length;
}

/** The better of two coverage states. */
export function bestCoverage(a: CoverageState | null, b: CoverageState | null): CoverageState | null {
  if (!a) return b;
  if (!b) return a;
  return RANK[a] >= RANK[b] ? a : b;
}

/** Activity buckets 0 to 4 for colouring: none, 1, 2 to 4, 5 to 19, 20 and more. */
export const ACTIVITY_BUCKETS = [
  { min: 1, label: "1" },
  { min: 2, label: "2 to 4" },
  { min: 5, label: "5 to 19" },
  { min: 20, label: "20 or more" },
] as const;
export function bucket(score: number): number {
  let b = 0;
  ACTIVITY_BUCKETS.forEach((x, i) => { if (score >= x.min) b = i + 1; });
  return b;
}

export interface MatrixRow {
  technique: AttackTechnique;
  /** Own state, or for a parent the best of itself and its sub-techniques. */
  coverage: CoverageState | null;
  score: number;
  children: MatrixRow[];
}
export interface MatrixColumn { tactic: AttackTactic; rows: MatrixRow[] }

export function buildColumns(
  m: Pick<AttackMatrix, "tactics" | "techniques" | "cells">,
  opts: { onlyActive?: boolean; query?: string } = {},
): MatrixColumn[] {
  const cells = new Map(m.cells.map((c) => [c.technique, c]));
  const techs = new Map(m.techniques.map((t) => [t.id, t]));
  const subs = new Map<string, AttackTechnique[]>();
  for (const t of m.techniques) {
    if (t.parent) subs.set(t.parent, [...(subs.get(t.parent) ?? []), t]);
  }
  const q = (opts.query ?? "").trim().toLowerCase();
  const matches = (t: AttackTechnique) => !q || t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q);
  const leaf = (t: AttackTechnique): MatrixRow => {
    const c = cells.get(t.id);
    return { technique: t, coverage: c?.coverage ?? null, score: activity(c), children: [] };
  };
  return m.tactics.map((tactic) => {
    const rows: MatrixRow[] = [];
    for (const id of tactic.techniques) {
      const t = techs.get(id);
      if (!t) continue;
      const own = leaf(t);
      const children = (subs.get(id) ?? [])
        .filter((s) => s.tactics.length === 0 || s.tactics.includes(tactic.shortname))
        .sort((a, b) => a.id.localeCompare(b.id))
        .map(leaf);
      const row: MatrixRow = {
        technique: t,
        coverage: children.reduce<CoverageState | null>((acc, ch) => bestCoverage(acc, ch.coverage), own.coverage),
        score: own.score + children.reduce((n, ch) => n + ch.score, 0),
        children,
      };
      if (opts.onlyActive && !row.coverage && !row.score) continue;
      if (q && !matches(t) && !children.some((ch) => matches(ch.technique))) continue;
      rows.push(row);
    }
    rows.sort((a, b) => a.technique.name.localeCompare(b.technique.name));
    return { tactic, rows };
  });
}

/** Counts for the header: techniques with coverage, with activity, and in the matrix. */
export function summary(columns: MatrixColumn[]): { covered: number; active: number; total: number } {
  const seen = new Map<string, MatrixRow>();
  for (const c of columns) for (const r of c.rows) seen.set(r.technique.id, r);
  const rows = [...seen.values()];
  return {
    covered: rows.filter((r) => r.coverage === "rule_with_data" || r.coverage === "view_with_data").length,
    active: rows.filter((r) => r.score > 0).length,
    total: rows.length,
  };
}
