/** Helpers for the live traffic view (ADR 0038). */

/** How long before `now` something happened, in plain words ("42 s ago", "3 min ago"). */
export function ago(when: string | null, now: string | number): string {
  if (!when) return "never";
  const ms = (typeof now === "number" ? now : Date.parse(now)) - Date.parse(when);
  if (!Number.isFinite(ms)) return "";
  if (ms < 0) return "just now";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

/** Bar heights (0..1) for an activity row, scaled to its own peak so quiet pairs still show
 * their shape. A slice with any traffic is never drawn below a visible floor. */
export function bars(activity: readonly number[]): number[] {
  const peak = Math.max(0, ...activity);
  if (peak === 0) return activity.map(() => 0);
  return activity.map((n) => (n === 0 ? 0 : Math.max(0.12, n / peak)));
}

/** Ids in `next` that were not in `prev`: rows that arrived since the last refresh. Nothing is
 * marked on the first load. */
export function arrived(prev: ReadonlySet<string> | null, next: readonly { id: string }[]): Set<string> {
  if (prev === null) return new Set();
  return new Set(next.filter((x) => !prev.has(x.id)).map((x) => x.id));
}

/** Whether a record last seen at `last` counts as current, given the newest record in view. */
export function isRecent(last: string, newest: string | null, seconds = 120): boolean {
  if (!newest) return false;
  return Date.parse(newest) - Date.parse(last) <= seconds * 1000;
}
