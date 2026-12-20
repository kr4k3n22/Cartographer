# ADR 0035: Live conversations between devices, and baselines that follow new data

- Status: accepted (2026-12-20).

## Context

With a live Zeek source or a folder source, connection records arrive every few seconds. The
Traffic page and the map could show them, but only as totals over a chosen time range: there was
no view of what is happening now, no quick way from a pair of devices to its individual
connections, and a baseline was a fixed snapshot of a training window. To keep it current an
analyst had to build a new one by hand and recompute everything.

ADR 0031 also left a gap: baselines, hunting views, the overview and server roles read both
records of a connection that Sysmon and the sensor both recorded.

## Decisions

**Live view.** `GET /workspaces/{id}/traffic/live` returns the newest stretch of connection
records (5 minutes to 24 hours) ending at the newest record in scope, not at the current time,
so a quiet sensor still shows its last traffic, and the response says how old that is
(`newest_record`, `newest_batch`). It returns device pairs (originator to responder, with asset
names, services, counts, bytes and activity in 30 slices of the window), the newest individual
connections, and the ten newest imports in scope. `host` and `peer` narrow it to one device or
one pair. It reuses the Traffic scope rules: one evidence item or one live source, derived
evidence left out, matched Sysmon records left out across sources. The Traffic page has a Live
tab that refreshes every 5 seconds (pausable) and marks rows that arrived since the last refresh.
The map's traffic layer has a Live switch: the activity endpoint takes `last_minutes`, the map
refreshes every 10 seconds, and only pairs active in the last two minutes of the window keep
moving. Selecting a traffic line lists its individual connections, linked to the session detail.

The web refreshes by polling. Server-sent events would save requests, but the web proxy and the
API would both need streaming support, and a 5-second poll of an indexed, bounded query is cheap
at the scale this targets. Revisit if many analysts watch at once.

**Comparison with a baseline.** The live view can mark each pair known or new against a chosen
baseline (`peer_out` entries). That is a fact about the baseline's rows, nothing more.

**Following baselines.** A baseline can follow new data (`baselines.follows_new_data`). It is
computed once from its start time over every import finished so far, and each of those imports
is recorded in `baseline_updates` with `initial` set. The facet queries read only records of
those imports, so an import that finishes during the computation is not half-counted. After
that, each import that finishes is read into the same entries, one import per transaction,
under an advisory lock per baseline, as the baseline's creator (row-level security applies; if
the creator can no longer edit the workspace, nothing is read). New values are inserted, known
ones get their count added and first/last seen widened, and a row in `baseline_updates` says
what changed. The worker is asked to do this 5 seconds after each import (shared by imports
that finish together) and every `CARTOGRAPHER_BASELINE_FOLLOW_SECONDS` (60) as a catch-up. The
periodic run finds following baselines through a SECURITY DEFINER function that returns only
ids and creators.

Entries of a fixed baseline stay as computed: a trigger refuses updates to entries of a baseline
that does not follow new data, and keys can never be changed. Stopping is immediate and keeps
what was learned. Starting again recomputes from the start time.

A following baseline has also read the window an analyst compares with it. For deviations, only
entries first seen before the window starts count as known, so something new still shows as new
in the window it appeared in and becomes normal after it.

**Each connection counts once.** Baselines (fixed and following), hunting views, the overview
and server role inference leave out Sysmon records matched to a sensor record. When a sensor
record arrives after a following baseline has already read the Sysmon record it pairs with, that
Sysmon record's contribution is subtracted again (entries whose count reaches zero are removed),
and the update records how many were taken out (`unpaired`).

## Consequences

- A following baseline's counts are not reduced when evidence is deleted; recompute it (stop and
  start following) to rebuild from what is stored. Peer-group entries are worked out again from
  the address entries only when those gain or lose values, or when the baseline is computed.
- First and last seen are not narrowed when a paired Sysmon record is taken out.
- Facets at the 200,000-entry cap keep counting known values and stop adding new ones; the facet
  is listed as truncated.
- Live is a poll of stored records. It shows what has been imported, which for folder sources is
  delayed by the settle time and scan interval (ADR 0030).
- A following baseline's training window has no 366-day limit, since it grows anyway.
