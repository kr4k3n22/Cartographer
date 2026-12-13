import { describe, expect, it } from "vitest";
import {
  formatDate,
  formatInstant,
  offsetMinutes,
  offsetText,
  utcToWall,
  wallToUtc,
  zoneAbbreviation,
  zoneLabel,
  zoneOptions,
  effectiveZone,
  isKnownZone,
} from "./time";

const NY = "America/New_York";

describe("formatInstant", () => {
  it("shows the instant in the zone with its abbreviation", () => {
    expect(formatInstant("2026-12-13T04:07:31Z", NY)).toBe("2026-12-12 23:07:31 EST");
    expect(formatInstant("2026-07-01T12:00:00Z", NY)).toBe("2026-07-01 08:00:00 EDT");
    expect(formatInstant("2026-12-13T04:07:31Z", "UTC")).toBe("2026-12-13 04:07:31 UTC");
    expect(formatInstant("2026-12-13T04:07:31Z", "Asia/Kolkata")).toBe("2026-12-13 09:37:31 UTC+05:30");
    expect(formatInstant("2026-12-13T04:07:31Z", NY, { seconds: false })).toBe("2026-12-12 23:07 EST");
  });
  it("leaves missing values empty and unreadable ones as given", () => {
    expect(formatInstant(null, NY)).toBe("");
    expect(formatInstant(undefined, NY)).toBe("");
    expect(formatInstant("not a time", NY)).toBe("not a time");
  });
  it("dates follow the zone, not UTC", () => {
    expect(formatDate("2026-12-13T04:07:31Z", NY)).toBe("2026-12-12");
    expect(formatDate("2026-12-13T04:07:31Z", "UTC")).toBe("2026-12-13");
  });
});

describe("offsets and names", () => {
  it("knows daylight saving", () => {
    expect(offsetMinutes(Date.parse("2026-01-15T00:00:00Z"), NY)).toBe(-300);
    expect(offsetMinutes(Date.parse("2026-07-15T00:00:00Z"), NY)).toBe(-240);
    expect(offsetText(-300)).toBe("UTC-05:00");
    expect(offsetText(330)).toBe("UTC+05:30");
    expect(zoneAbbreviation(Date.parse("2026-01-15T00:00:00Z"), NY)).toBe("EST");
    expect(zoneLabel(NY, Date.parse("2026-01-15T00:00:00Z"))).toBe("America/New_York (EST, UTC-05:00)");
    expect(zoneLabel("UTC")).toBe("UTC");
  });
  it("falls back to the browser zone for unknown names", () => {
    expect(isKnownZone("Nowhere/Special")).toBe(false);
    expect(effectiveZone("Nowhere/Special")).toBe(effectiveZone(""));
    expect(effectiveZone("Europe/Berlin")).toBe("Europe/Berlin");
    expect(zoneOptions()[0]).toBe("UTC");
    expect(zoneOptions()).toContain(NY);
  });
});

describe("date-and-time fields", () => {
  it("reads what the analyst typed as time in the zone", () => {
    expect(wallToUtc("2026-12-12T23:07", NY)).toBe("2026-12-13T04:07:00Z");
    expect(wallToUtc("2026-07-01T08:00:30", NY)).toBe("2026-07-01T12:00:30Z");
    expect(wallToUtc("2026-12-12T23:07", "UTC")).toBe("2026-12-12T23:07:00Z");
    expect(wallToUtc("", NY)).toBe("");
  });
  it("handles the daylight saving changes", () => {
    // 02:30 does not exist on 8 March 2026 in New York; it moves forward to 03:30 EDT.
    expect(wallToUtc("2026-03-08T02:30", NY)).toBe("2026-03-08T07:30:00Z");
    // 01:30 happens twice on 1 November 2026; the earlier (EDT) instant is used.
    expect(wallToUtc("2026-11-01T01:30", NY)).toBe("2026-11-01T05:30:00Z");
  });
  it("round-trips", () => {
    expect(utcToWall("2026-12-13T04:07:31Z", NY)).toBe("2026-12-12T23:07");
    expect(wallToUtc(utcToWall("2026-07-01T12:00:00Z", NY), NY)).toBe("2026-07-01T12:00:00Z");
  });
});
