import type { FindingVerification, Severity } from "./api";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational"];
/** Only these verification states are established; the rest are leads. */
export const ESTABLISHED: ReadonlySet<FindingVerification> = new Set(["confirmed", "observed"]);

export function severityLine(counts: Partial<Record<Severity, number>>): string {
  const parts = SEVERITY_ORDER.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
  return parts.length ? parts.join(", ") : "none";
}

export function leadCount(counts: Partial<Record<FindingVerification, number>>): number {
  return Object.entries(counts)
    .filter(([k]) => !ESTABLISHED.has(k as FindingVerification))
    .reduce((n, [, v]) => n + (v ?? 0), 0);
}

/** A safe file name from a report title, matching the API's export names. */
export function fileStem(title: string): string {
  return title.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "report";
}

/** Split analyst text into paragraphs for display; text is never parsed as markup. */
export function paragraphs(text: string): string[] {
  return text.split(/\n\s*\n/).map((p) => p.trim()).filter(Boolean);
}
