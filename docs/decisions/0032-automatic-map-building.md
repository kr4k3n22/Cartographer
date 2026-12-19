# ADR 0032: Building the map automatically, with inferred segments and gateways

- Status: accepted (2026-12-19). Changes parts of ADR 0029.

## Context

ADR 0029 added "Map it": one button that accepted what a capture or log proposed and placed the
assets on a map in a grid grouped by /24. In use that was not enough. After an Nmap scan or a
Zeek import the analyst still had to press a button, the result was a loose grid with no segment
boxes and no sense of which host is the way out of a network, and a scan (which has no traffic)
produced no edges at all because the traffic layer was off unless the link turned it on.

The request was for the tool to build the map itself: segments from subnets, hosts inside them,
gateways where there is evidence for them, and connections drawn, after every scan or import,
including live and folder sources, with inferred items marked as inferred.

## Decisions

**Automatic by default, per workspace.** `workspaces.auto_map` (migration `0024_auto_map`,
default true). When it is on, every successful import job that proposed hosts or carried
connection records runs the build right after the import is committed: uploads, scan results,
live batches and folder files alike, since they all go through the same import job. It runs as
the account that created the job (the uploader, the analyst who ran the scan, or the live
source's service account), under row-level security, and only while that account still has the
edit permission. A failure is written to the job's warnings and never fails the import. Builds in
one workspace take an advisory lock so parallel batches do not create the same segment twice.
The result is stored on the job under `stats.auto_map`. Workspace admins can turn it off on the
Evidence or Live sources page; then imports wait in Review as before and Map it still works.

**One map per workspace.** The first build creates "Network map" with `topology_maps.auto_built`
set. Later builds add to the oldest such map. Analysts can rename it, move things, and build
their own maps; Map it can still target any map.

**Review rules are unchanged.** The same table as ADR 0029: new hosts are accepted, a single
strong-identifier match (MAC, host name, FQDN, serial, cloud id) is linked, and address-only or
name-only matches stay in Review. The review code moved to `core/review.py` so the API and the
worker share it.

**Segments.** An asset that is already in a segment stays there. Otherwise it goes in the
narrowest existing segment whose CIDR holds its address. Failing that a /24 (IPv4) or /64 (IPv6)
segment is created, named after the range, with `source_kind = inference` and a description that
says it was inferred from addresses and is not a recorded subnet or VLAN boundary. The map shows
an "inferred" badge on its box. An analyst who records the real VLAN or subnet first (say a /16)
gets that used instead, and can edit or delete the inferred ones. This replaces ADR 0029's "no
segments from address ranges": a box labelled as inferred is more useful than a grid and is not
presented as fact.

**Gateways only from next-hop MACs.** When connection records carry Ethernet addresses (packet
captures through the bundled analyzer, which loads Zeek's `mac-logging` policy, or Zeek logs with
`orig_l2_addr`/`resp_l2_addr`), traffic from a segment to addresses outside it is grouped by the
destination MAC, which on a routed network is the next hop. A segment gets a gateway when:

- one MAC carries at least 90% of that outbound traffic,
- to at least 3 different destinations,
- and exactly one address inside the segment uses that MAC in the same records.

That address's asset is the gateway. Each host seen sending traffic out through it gets a
`routes_through` relationship to it, labelled "gateway (inferred)", with `verification = inferred`,
`source_kind = inference`, moderate confidence, and the rule, counts, MAC and evidence ids in its
description. Existing relationships are not duplicated. Inferred relationships are drawn dashed.

Nothing is guessed from address patterns such as ".1" or ".254", and Nmap results give no gateway:
scans run from a container behind Docker's NAT so they carry no MACs, and the bundled scan
profiles do not run traceroute (it needs raw sockets and is not part of the safe profiles). A
gateway from a scan has to be set by hand or come from a capture of the same network.

**Layout.** Each new segment is a box with its members in a four-column grid, gateway first, then
by address. Boxes are placed to the right of what is already on the map. A box that is already on
the map grows downwards to fit new members. Hosts with no address go in a loose grid.

**Connections.** Host-to-host connections stay on the observed-traffic layer, which reads the
records every time (ADR 0017, ADR 0031). That layer is now on by default (`traffic=0` in the URL
turns it off), so a map built from Zeek or a capture shows its edges as soon as it opens. Only
the gateway links above are written as relationships, because they are a conclusion about the
topology rather than a record of a conversation.

## Consequences

- After an upload or a scan, the map is there without any clicks. Hosts that only matched by
  address still need a decision in Review, and the evidence page says so.
- A scan alone gives segments and hosts but no edges; a capture or Zeek conn.log gives edges, and
  with MACs, gateways.
- Inferred segments can be wrong when the real network is larger or smaller than /24. Recording
  the real segment with its CIDR fixes later builds; existing members are not moved automatically.
- Each import is built on its own. Gateway evidence spread thinly across many small live batches
  may not reach the thresholds in any one batch; running Map it on the whole source looks at all
  of it together.
- At most 5,000 proposals are handled per build, and at most 200,000 MAC-carrying records are read
  for gateway inference. The job warns when the first limit is hit.
