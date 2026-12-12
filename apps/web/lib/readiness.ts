export type CheckState = "ok" | "unavailable";

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, CheckState>;
}

/** Validate the API's /ready payload instead of trusting its shape. */
export function parseReadiness(value: unknown): Readiness | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  if (record.status !== "ready" && record.status !== "unavailable") return null;
  const checks = record.checks;
  if (typeof checks !== "object" || checks === null) return null;
  const parsed: Record<string, CheckState> = {};
  for (const [name, state] of Object.entries(checks)) {
    if (state !== "ok" && state !== "unavailable") return null;
    parsed[name] = state;
  }
  return { status: record.status, checks: parsed };
}
