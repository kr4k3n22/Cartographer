# ADR 0008: Baselines and deviations

- Status: accepted for the baseline engine PR (2026-12-13). ASN/country and TLS fingerprint
  profiles wait on licensing decisions (see the end).

## Context

Living-off-the-land activity uses normal tools and protocols, so it rarely matches a signature.
What gives it away is change: a workstation that starts answering on a new port, an account that
logs on to a computer it never used, a host active at 3 a.m. for the first time. The roadmap asks
for per-host and peer-group profiles, time patterns, service and TLS drift, DNS, external
ASN/country, account-to-host, snapshots that can be compared, and analyst tuning with an audit
trail. The core rules apply: inference is never shown as fact, everything links to evidence,
the core stays offline, and workspace isolation is enforced in the database.

## Decisions

**A baseline is a snapshot, computed once.** An analyst names a training window. The worker
computes the baseline as that analyst (so row-level security applies) from records already stored:
sessions, protocol events and endpoint events. Evidence derived from other imported evidence is
left out, as on the Traffic tab. The result is a set of rows `(facet, subject, value, count,
first seen, last seen)`. Rows are never updated (the application role has no UPDATE on them); a
newer view of normal is a new baseline. Snapshots can be compared directly (entries only in A,
only in B).

**Facets.**

| Facet | Subject | Value | Source |
| --- | --- | --- | --- |
| peer_out | address | address it started sessions to | sessions |
| port_out | address | destination port/protocol | sessions |
| service_in | address | port/protocol it answered on (no-reply and rejected states excluded) | sessions |
| hour | address | hour of week (Monday 00:00 UTC = 0) it started sessions in | sessions |
| dns | address | name looked up | Zeek dns, Sysmon 22 |
| tls_sni | address | TLS server name | Zeek ssl |
| tls_version | address | TLS version | Zeek ssl |
| kerberos | client principal | service principal | Zeek kerberos |
| account_host | account | computer it ran processes on | Sysmon |
| process_port | computer | process image and destination port | Sysmon 3 |
| port_out_group, service_in_group | peer group | port, with the number of group members that used it | derived |

**Peer groups come from the inventory.** An address belongs to the group named by the asset type
of the asset that currently holds it as an IP identifier. Addresses with no asset, an unknown
type, or assets of two types have no group. Groups are something an analyst recorded, not
something Cartographer infers.

**Deviations are computed on request.** For a window of up to 92 days, Cartographer lists every
(facet, subject, value) in the window that the baseline does not contain, with counts, first and
last time, and up to five evidence ids. An address absent from the baseline's session facets is
reported once as a new address rather than once per value. Hour-of-week differences are only
reported when the training window is at least 7 days and the address started at least 20
sessions in it, since a short or quiet baseline says little about time of day.

**What is fact and what is heuristic.** That a value is new is read straight from the stored
records. Each deviation also carries an attention level (low, medium, high) and, for ports, a
note when other members of the same peer group did the same thing in training, which lowers the
level by one. Those two are heuristics. The API documents them as such, and the UI labels every
deviation "inferred" with the rule that produced it.

**Analyst tuning.** An analyst can mark a difference as expected with a required reason and an
optional expiry. A rule names a facet plus a subject, a value or both; a whole facet cannot be
hidden. Rules apply to all baselines in the workspace. Matching deviations are hidden by default,
counted, and can be shown again. Creating and removing rules writes audit events.

**Limits.** At most 200,000 entries per facet are kept per baseline, most frequent first. If a
facet is cut, the baseline says so, because rarer values left out can later appear as new.
Deviations are listed up to 5,000 per facet per request.

## Consequences

- A baseline only knows what was imported. Gaps in collection during training show up later as
  deviations; analysts should pick training windows with steady collection.
- Hours are UTC. A site in another time zone sees its working day shifted, which does not change
  which hours are new.
- Computing is done with SQL aggregates over indexed columns. Very large workspaces may take
  minutes; the job runs in the worker and the page polls its status.

## Waiting on licensing decisions

- **External ASN and country baselines** need an IP-to-ASN/country database. Options put to the
  project owner: operator-loaded database (DB-IP Lite, CC BY 4.0; IPtoASN, PDDL; or their own
  GeoLite2), bundled IPtoASN, or leaving it out.
- **TLS fingerprints**: JA3 and JA4 (TLS client, BSD-3) are candidates. The other JA4+ methods
  (JA4S, JA4H, JA4X and so on) are under the FoxIO License 1.1, which limits commercial use. The
  facet will be added once that choice is made.
