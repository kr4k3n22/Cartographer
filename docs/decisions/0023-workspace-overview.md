# ADR 0023: Workspace overview

- Status: accepted (2026-12-16).

## Context

A lead opening a workspace wants to know where things stand: how many assets, how many are
assessed as compromised, what talked that had not talked before, open findings, recent imports and
whether collection has holes. Dashboards often show numbers without saying what they count, which
invites misreading.

## Decisions

- One read-only endpoint, `GET /workspaces/{id}/overview?days=` (1 to 92), and a page under Map.
  The window is whole UTC days ending with the day of the newest stored connection, protocol or
  Sysmon record (or today when there are none), so an imported historical dataset shows its own
  period rather than an empty last week.
- Every number is a count of stored rows, and the page prints its denominator next to it:
  - Assets: total, by analyst assessment, lifecycle and source; how many with a current address
    appear in a connection record in the window, with up to ten that do not. Retired assets are
    left out of the "seen" count.
  - New communicating pairs: address pairs in the window with no connection record before it.
    When there are no earlier records the value is "n/a", not zero.
  - Findings by verification, open (not disproven) findings by severity, findings in review, and
    hypotheses by status. These are all-time, not windowed.
  - Detection matches from the built-in rules in the window, after suppressions, top six rules.
  - Imports: evidence stored and import jobs created in the window by status, the last five
    failures, and host observations waiting for review.
  - Collection: records per UTC day for connections, each protocol log type and Sysmon, the last
    record of each, and live sources with their last batch.
- Collection gaps are rules, not guesses: a source with no records in the last 24 hours of the
  window, days with no records for a source that has records on other days, a source with no
  records in the window but some before it, and live sources that never sent or went quiet. The
  per-day strip has a table view with the exact counts.
- `CanRead`, workspace-filtered queries, no audit event (a read).

## Consequences

- The overview runs the detection rules for the window on each load, like the coverage view. On
  the 2,000-asset test workspace it returned in about 0.2 s; very large record tables were not
  measured.
- A day with no records is shown as a gap even if nothing happened that day on the network. The
  page says "no records", not "no activity".
