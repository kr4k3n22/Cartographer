# ADR 0031: Matching endpoint and network sensor records of the same connection

- Status: accepted (2026-12-19).

## Context

Cartographer has to work with one source and get better with more. Zeek alone gives the map:
hosts, services and who talks to whom. Sysmon alone gives processes, accounts and the
connections each process made. With both, the same connection is recorded twice: once by the
sensor on the wire and once by the host. Until now those were two unrelated rows. Counts across
sources were inflated, and the analyst could not see which process was behind a session Zeek
recorded without searching for it by hand.

ADR 0005 chose not to guess overlap between sources, because matching flows across tools by time
and address is unreliable in general (different clocks, sampling, NAT, aggregation). That still
holds for flow exports and aggregated data. A Sysmon event 3 and a Zeek conn record are a narrower
case: both name the two addresses, both ports and the protocol, and the originator's ephemeral
port is not reused for minutes. A match on all five plus a short time window is specific enough
to be useful, as long as it is shown as an inference and refuses to pick when there is a choice.

## Decisions

**Rule.** An endpoint (Sysmon) connection record is linked to a network record (capture, Zeek
log, flow export) when they have the same protocol, the same two addresses and the same two ports
(as recorded or with the ends swapped, since a host may log an inbound connection with its own
address first), their start times are within `CARTOGRAPHER_FLOW_MATCH_SECONDS` (5 by default),
the network record stands for a single connection (`record_count = 1`, so no aggregated export
rows), and the pair is unique: no other unmatched record fits either side. Anything ambiguous is
left unmatched.

**When.** At the end of each import, in the same transaction, for the records that just arrived,
in either order: Sysmon after Zeek or Zeek after Sysmon. The query runs under the importing
user's row-level security and only within one workspace. It is one set-based statement per
orientation, using a new index on `(workspace_id, orig_h, orig_p, resp_h, resp_p, ts)`. The job's
results show how many pairs were matched (`matched_flows`).

**What is stored.** The Sysmon row gets `matched_conversation_id` (the network row) and
`match_delta_ms` (its start minus the sensor's start). Nothing is deleted or merged; both records
stay, each linked to its own evidence.

**How views use it.**

- Traffic views over all sources, and the map's observed-traffic layer, leave out matched
  Sysmon rows, so a connection both saw is counted once, from the sensor. The summary says how
  many were left out and why. A view of a single evidence item or a single live source shows
  everything that source recorded.
- The session detail of a network record lists the matched endpoint records with the host,
  process image, command line (from the process creation event, when it was collected), account
  and time difference, labelled inferred with the rule. The detail of a matched Sysmon record
  shows its own process and links to the sensor's record.

## Consequences

- Behind NAT, on segments the sensor does not see, or when a forwarder drops the source port,
  nothing matches and both records are kept and counted as before.
- Baselines, hunting views and the overview still read both records. That does not change which
  values are new, but connection counts there can include both sides of a matched pair.
  (Closed by ADR 0038: they now leave matched Sysmon records out as well.)
- Records imported before this change are not matched retroactively. Re-importing is refused
  (same bytes), so older pairs stay unmatched.
- The window is a setting because clock skew between hosts and the sensor varies by site; a
  larger window makes ambiguous candidates more likely, and those are left unmatched.
