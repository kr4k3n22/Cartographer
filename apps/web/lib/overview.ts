/** Workspace overview: response types and small pure helpers for the page. */

export interface Overview {
  start: string;
  end: string;
  days: number;
  assets: {
    total: number;
    by_assessment: Record<string, number>;
    by_lifecycle: Record<string, number>;
    by_source: Record<string, number>;
    with_address: number;
    seen_in_window: number;
    unseen_examples: { id: string; name: string }[];
  };
  communications: { pairs: number; records: number; new_pairs: number | null };
  findings: {
    total: number;
    by_verification: Record<string, number>;
    open_by_severity: Record<string, number>;
    in_review: number;
    hypotheses: Record<string, number>;
  };
  detections: { matches: number; suppressed: number; by_rule: { id: string; title: string; count: number }[] };
  imports: {
    evidence_uploaded: number;
    jobs: Record<string, number>;
    recent_failures: { evidence_id: string; filename: string; error: string; at: string }[];
    pending_observations: number;
  };
  collection: {
    day_starts: string[];
    sources: { id: string; label: string; days: number[]; last: string }[];
    live_sources: { id: string; name: string; kind: string; last_seen_at: string | null; revoked: boolean }[];
    gaps: string[];
  };
}

export const OVERVIEW_DAYS = ["1", "7", "14", "30", "92"] as const;

/** "12 of 40 (30%)", or "none of 40" and "0 of 0" without a percentage. */
export function ofTotal(n: number, total: number): string {
  if (total === 0) return "0 of 0";
  if (n === 0) return `none of ${total.toLocaleString()}`;
  const pct = (100 * n) / total;
  const shown = pct < 1 ? "<1" : pct > 99 && n < total ? ">99" : String(Math.round(pct));
  return `${n.toLocaleString()} of ${total.toLocaleString()} (${shown}%)`;
}

/** Shade 0 (no records) to 4, relative to the busiest day of the same source. */
export function dayLevel(n: number, max: number): number {
  if (n <= 0 || max <= 0) return 0;
  const r = n / max;
  return r > 0.75 ? 4 : r > 0.4 ? 3 : r > 0.15 ? 2 : 1;
}

/** Entries of a count map, largest first, keeping a fixed order for ties. */
export function ranked(counts: Record<string, number>, order: readonly string[] = []): [string, number][] {
  const pos = (k: string) => { const i = order.indexOf(k); return i < 0 ? order.length : i; };
  return Object.entries(counts)
    .filter(([, n]) => n > 0)
    .sort((a, b) => (order.length ? pos(a[0]) - pos(b[0]) : 0) || b[1] - a[1] || a[0].localeCompare(b[0]));
}

export function words(s: string): string {
  return s.replace(/_/g, " ");
}
