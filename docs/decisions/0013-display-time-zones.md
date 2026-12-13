# ADR 0013: Display time zones

- Status: accepted for the time zone PR (2026-12-13).

## Context

The UI showed times with the browser's locale formatting, and the date-and-time fields on
Traffic, Baselines, Detections and Hunting were read as UTC. An analyst working in New York
had to convert in their head in both directions, and two analysts in different zones read the
same screen differently. Analysts asked for a time zone selector with every time shown in it.

## Decisions

**Storage stays UTC.** The database, the API and evidence keep UTC. The zone is a display
choice only; nothing on the server converts times with it.

**The choice is saved on the account** (`users.time_zone`, migration `0013_user_time_zone`), so
it follows the analyst to another browser. Themes stay per browser because they only change
colors; a time zone changes what a time means on screen, so it should not differ between the
analyst's machines. Empty means "this browser's zone", which is the default. Changing it goes
through `PUT /api/v1/auth/me/preferences` and is audited as `user.preferences_changed`.

**The server checks the shape, the browser checks the name.** Browsers and the Python tz
database disagree on some older alias names (Chrome reports `Asia/Calcutta`, which the tzdata
package in the image does not list). The API accepts an IANA-shaped name up to 64 characters
and the web UI falls back to the browser's zone, with a visible note, if it does not know the
saved name.

**One fixed format with the zone named.** Times show as `2026-12-12 23:07:31 EST`: 24-hour,
year first, seconds kept, and the zone's abbreviation (or `UTC+05:30` style offset where the
zone has none). The `<time>` element keeps the UTC value, shown on hover. Dates alone
(baseline training windows, role assessment windows) are the calendar date in the chosen zone.

**Date-and-time fields are read in the chosen zone** and sent as UTC. A wall time skipped by a
daylight saving change moves forward with the clock; one that happens twice takes the earlier
instant. Field labels name the zone ("From (EST)").

**Hour-of-week baseline buckets stay UTC** (ADR 0008), so baselines do not shift when daylight
saving changes. The UI shows the UTC hour and the same hour in the chosen zone at today's
offset: `Wed 03:00 UTC (Tue 22:00 EST)`.

## Consequences

- Downloaded evidence is the original file and is never rewritten. The asset CSV export has no
  time columns, so it is unchanged. Future exports with times write UTC ISO 8601 and say so.
- Text the server writes into hunt snapshots holds no times today. If it ever does, it should
  carry UTC with the zone named.
- A local hour shown next to a UTC bucket uses today's offset, which is an hour off for weeks on
  the other side of a daylight saving change. The UTC hour is always shown first for that reason.
