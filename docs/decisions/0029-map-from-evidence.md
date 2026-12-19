# ADR 0029: Building a map from evidence in one step

- Status: accepted (2026-12-19). Placement and segments changed by ADR 0032.

## Context

A packet capture or a Zeek conn.log on its own is enough to draw a useful network map: which
local hosts exist, which of them answer on which ports, and who talks to whom. Until now getting
there took several manual steps: accept every proposed host in Review, then press Place for each
asset on the map. With a few hundred hosts that is the slowest part of the job, and it is the
part an analyst does the same way almost every time.

The rules still apply: observations stay apart from accepted records, inference is not shown as
fact, and every change is audited.

## Decisions

**One endpoint, `POST /workspaces/{id}/maps/from-evidence`.** It takes evidence ids or a live
source (all of its batches), and either an existing map or a name for a new one. It needs the
edit permission, like reviewing and placing by hand.

**What it accepts.** For each pending host proposal from that evidence:

| Proposal | Outcome |
| --- | --- |
| no existing asset matches | accepted as a new asset ("Accept as new") |
| exactly one asset shares a MAC, host name, FQDN, serial or cloud id | linked to it ("Accept suggested") |
| an asset matches only by IP address or name, or more than one asset matches | left in Review |

An address alone does not show two records are the same device (DHCP, NAT, reuse), and a capture
label usually comes from a DNS answer, which says what a name resolved to, not what the host calls
itself. Those stay for the analyst, and the result says how many. The asset that currently holds
the address is still placed, because the traffic layer draws connections by current address.
Each accept or link goes through the same code as the Review page, so identifiers keep the
evidence as their source and the same audit events are written. At most 5,000 proposals are
handled per request; the rest stay in Review and the result says so.

**Placement.** Assets that are not on the map yet are placed to the right of what is already
there, grouped by /24 (IPv4) or /64 (IPv6) network and sorted by address, four per row. This is
only a starting layout. Grouping by network is a display choice, not a segment record:
Cartographer does not create segments from address ranges.

**No relationships are written.** Connections stay on the observed-traffic layer
(`/maps/{id}/activity`, ADR 0017), which reads the connection records every time. The interface
opens the map with that layer on. Writing a `communicates_with` relationship per pair would turn
observed records into asserted facts and would go stale as evidence arrives.

**Interface.** "Map it" on the Evidence tab (formats that propose hosts) and on the Live sources
page. The panel explains what will be accepted and what will be left, then shows the counts with a
link that opens the map with the traffic layer on.

## Consequences

- Hosts that arrive in later batches of a live source are not placed automatically. Run "Map it"
  again; it only adds what is new and reports what was already on the map.
- The starting layout is a grid. The existing layouts (ADR 0019) can rearrange it.
- An analyst who prefers to review every host by hand still can; nothing here changes Review.
