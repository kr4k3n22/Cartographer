/**
 * Showing and reading times in the user's chosen time zone.
 *
 * Everything the API stores and returns is UTC. The UI converts at the edge: instants are shown
 * in the chosen zone with its abbreviation, and the date-and-time fields read what the analyst
 * types as wall-clock time in that zone, then send UTC. Formats are fixed (YYYY-MM-DD HH:mm:ss,
 * 24-hour) so a time reads the same for every analyst in a shared report.
 */

export const UTC = "UTC";

/** The zone the browser runs in, or UTC if it does not say. */
export function browserZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || UTC;
  } catch {
    return UTC;
  }
}

/** True when this browser knows the zone name. */
export function isKnownZone(zone: string): boolean {
  if (!zone) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** The zone to show times in: the saved choice when this browser knows it, else the browser's. */
export function effectiveZone(preference: string): string {
  return preference && isKnownZone(preference) ? preference : browserZone();
}

/** Every zone this browser can show, UTC first. */
export function zoneOptions(): string[] {
  let zones: string[] = [];
  try {
    const intl = Intl as unknown as { supportedValuesOf?: (key: string) => string[] };
    zones = intl.supportedValuesOf?.("timeZone") ?? [];
  } catch {
    zones = [];
  }
  return [UTC, ...zones.filter((z) => z !== UTC && z !== "Etc/UTC")];
}

interface Wall {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
}

const partsCache = new Map<string, Intl.DateTimeFormat>();

function partsFormatter(zone: string): Intl.DateTimeFormat {
  let f = partsCache.get(zone);
  if (!f) {
    f = new Intl.DateTimeFormat("en-US", {
      timeZone: zone,
      hourCycle: "h23",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    partsCache.set(zone, f);
  }
  return f;
}

function wallClock(ms: number, zone: string): Wall {
  const get: Record<string, number> = {};
  for (const p of partsFormatter(zone).formatToParts(new Date(ms))) {
    if (p.type !== "literal") get[p.type] = Number(p.value);
  }
  return {
    year: get.year ?? 1970,
    month: get.month ?? 1,
    day: get.day ?? 1,
    hour: (get.hour ?? 0) % 24,
    minute: get.minute ?? 0,
    second: get.second ?? 0,
  };
}

/** Minutes the zone is ahead of UTC at that instant (New York in winter: -300). */
export function offsetMinutes(ms: number, zone: string): number {
  const w = wallClock(ms, zone);
  const asUtc = Date.UTC(w.year, w.month - 1, w.day, w.hour, w.minute, w.second);
  return Math.round((asUtc - Math.floor(ms / 1000) * 1000) / 60000);
}

function pad(n: number, width = 2): string {
  return String(n).padStart(width, "0");
}

/** "UTC-05:00" style offset. */
export function offsetText(minutes: number): string {
  const sign = minutes < 0 ? "-" : "+";
  const m = Math.abs(minutes);
  return `UTC${sign}${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
}

/** Short name of the zone at that instant, such as "EST", or the offset when there is none. */
export function zoneAbbreviation(ms: number, zone: string): string {
  if (zone === UTC) return UTC;
  try {
    const name = new Intl.DateTimeFormat("en-US", { timeZone: zone, timeZoneName: "short" })
      .formatToParts(new Date(ms))
      .find((p) => p.type === "timeZoneName")?.value;
    if (name && !/^GMT[+-]/.test(name)) return name;
  } catch {
    // fall through to the offset
  }
  return offsetText(offsetMinutes(ms, zone));
}

/** The zone's short name right now, for field labels such as "From (EST)". */
export function currentAbbreviation(zone: string): string {
  return zoneAbbreviation(Date.now(), zone);
}

/** Minutes the zone is ahead of UTC right now. */
export function currentOffset(zone: string): number {
  return offsetMinutes(Date.now(), zone);
}

/** "America/New_York (EST, UTC-05:00)" for the selector and headings. */
export function zoneLabel(zone: string, ms: number = Date.now()): string {
  if (zone === UTC) return "UTC";
  const abbr = zoneAbbreviation(ms, zone);
  const offset = offsetText(offsetMinutes(ms, zone));
  return abbr === offset ? `${zone} (${offset})` : `${zone} (${abbr}, ${offset})`;
}

function parse(value: string | number | Date | null | undefined): number | null {
  if (value === null || value === undefined || value === "") return null;
  const ms = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

/** "2026-12-12 23:07:31 EST". Empty for a missing time; the raw text if it cannot be read. */
export function formatInstant(
  value: string | number | Date | null | undefined,
  zone: string,
  opts: { seconds?: boolean; zoneName?: boolean } = {},
): string {
  const ms = parse(value);
  if (ms === null) return value === null || value === undefined ? "" : String(value);
  const w = wallClock(ms, zone);
  const time = `${pad(w.hour)}:${pad(w.minute)}${opts.seconds === false ? "" : `:${pad(w.second)}`}`;
  const text = `${pad(w.year, 4)}-${pad(w.month)}-${pad(w.day)} ${time}`;
  return opts.zoneName === false ? text : `${text} ${zoneAbbreviation(ms, zone)}`;
}

/** The calendar date in the zone, "2026-12-12". */
export function formatDate(value: string | number | Date | null | undefined, zone: string): string {
  const ms = parse(value);
  if (ms === null) return value === null || value === undefined ? "" : String(value);
  const w = wallClock(ms, zone);
  return `${pad(w.year, 4)}-${pad(w.month)}-${pad(w.day)}`;
}

const INPUT = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/;

/**
 * A date-and-time field value ("2026-12-12T23:07") read as wall-clock time in the zone, as a
 * UTC ISO string for the API. A time that does not exist (skipped by a daylight saving change)
 * moves forward with the clock; one that happens twice takes the earlier instant.
 */
export function wallToUtc(value: string, zone: string): string {
  const m = INPUT.exec(value);
  if (!m) return "";
  const [y, mo, d, h, mi, s] = m.slice(1).map((x) => Number(x ?? 0)) as [number, number, number, number, number, number];
  const wall = Date.UTC(y, mo - 1, d, h, mi, s);
  // Try the offsets in force a day either side; take the earliest instant that shows this wall time.
  const candidates = [offsetMinutes(wall - 86_400_000, zone), offsetMinutes(wall + 86_400_000, zone)];
  const exact = candidates
    .map((off) => wall - off * 60000)
    .filter((t) => offsetMinutes(t, zone) * 60000 === wall - t)
    .sort((a, b) => a - b);
  // In a skipped hour, the pre-change offset puts the time just after the jump.
  const instant = exact[0] ?? wall - Math.min(...candidates) * 60000;
  return new Date(instant).toISOString().replace(".000Z", "Z");
}

/** A UTC instant as a date-and-time field value in the zone ("2026-12-12T23:07"). */
export function utcToWall(value: string | null | undefined, zone: string): string {
  const ms = parse(value);
  if (ms === null) return "";
  const w = wallClock(ms, zone);
  return `${pad(w.year, 4)}-${pad(w.month)}-${pad(w.day)}T${pad(w.hour)}:${pad(w.minute)}`;
}
