# ADR 0005: Historical imports, lineage and window comparison

- Status: accepted for M4 part 1 (2026-12-13)

## Context

Analysts arrive with history that was collected before Cartographer: Zeek logs from a sensor,
Splunk searches over firewall and proxy data, flow exports. The spec asks for an SPL and Zeek
template library, reusable mapping profiles, correlation across sources without double counting
(demo step 6) and comparison of time intervals with deduplication of derived evidence (step 10).

## Decisions

**One traffic model.** Zeek logs and flow CSVs are turned into the same Zeek-shaped records the
packet analyzer returns and stored by the same code (`zeek_capture.ingest`) in `conversations`
and `protocol_events`. Hosts from every source go through the Review queue. A record from a
source without Zeek's local flags counts an address as local when it is in a private, reserved
or link-local range. A responder counts as answering when Zeek's state says so or, for sources
without a state, when it sent bytes or packets.

**Aggregates stay aggregates.** A row from `stats count by ...` is stored once with its
`record_count` and, when the export has them, first and last times (`ts`, `last_ts`). Counts in
every view are sums of `record_count`. Aggregated rows are never expanded into fake sessions.

**Mapping profiles.** A profile maps Cartographer's flow fields (start time, source, destination,
ports, protocol, bytes, packets, count and others) to CSV columns. Built-in profiles list several
candidate column names per field and are detected from the header; saved profiles are
per-workspace, one column per field. The mapping used is copied into the job, so a later change
to a profile does not change what a past import meant.

**Templates are text.** The SPL library is a set of queries an analyst copies, adapts and runs in
their own Splunk with their own access. Each names the profile that reads its output.
Cartographer has no Splunk connector and makes no network calls for this.

**Lineage instead of fuzzy deduplication.** Evidence can be marked as derived from other evidence
in the same workspace (a Splunk export of logs already uploaded, Zeek logs from a capture already
uploaded). Views over all sources leave out records from derived evidence once the parent has
been imported, report how many records were left out, and list the sources behind each count.
Selecting the derived evidence on its own still shows its records. Cartographer does not guess
that two sources overlap: matching sessions across tools by time and address is unreliable
(different clocks, sampling, NAT), and a wrong guess would silently hide real traffic.

**Window comparison.** Pairs are (originator, responder, protocol, responder port). A record is in
a window when its time range overlaps the window, so an aggregated row can count in both. The
result lists pairs new in B, pairs not seen in B, and pairs whose records or bytes at least doubled
or halved (ignoring differences under 5 records and 64 KiB), with the sources that cover each
window. The UI says plainly that a pair missing from a window was not recorded by those sources,
which is not proof the communication stopped.

## Consequences

- Re-importing a CSV with a different mapping after a successful import is refused, as for other
  evidence; upload a corrected export instead.
- Lineage is set by the analyst. Overlap between sources that are not marked is counted twice and
  the per-source counts show it.
- Windows of different lengths are compared on raw counts; the UI warns when lengths differ.
- Entity resolution (merge candidates, manual merge and split) is M4 part 2.
