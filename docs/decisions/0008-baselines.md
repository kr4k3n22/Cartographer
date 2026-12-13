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
  which hours are new. The UI also shows each hour in the analyst's chosen zone (ADR 0013).
- Computing is done with SQL aggregates over indexed columns. Very large workspaces may take
  minutes; the job runs in the worker and the page polls its status.

## ASN, country and TLS fingerprints (decided 2026-12-13)

The project owner chose:

- **ASN and country: the operator loads the database.** Cartographer ships no IP database and
  never downloads one. The operator puts a file in the reference folder (Compose mounts
  `CARTOGRAPHER_REFERENCE_PATH`, default `./reference`, read-only into the API and worker) and a
  system administrator loads it on the "ASN and country data" page. Supported: MaxMind DB files
  (GeoLite2-ASN/Country/City, DB-IP Lite MMDB), the IPtoASN TSV (PDDL) and DB-IP Lite CSV
  (CC BY 4.0, attribution required). The worker copies the networks into
  `ip_reference_networks` (CIDR with a GiST index) so lookups run inside baseline queries, as the
  analyst, under row-level security: every signed-in user can read reference data, and only
  system administrators can change it, enforced by database policy. MMDB files are read with the
  `maxminddb` library (Apache-2.0).
  - Facets `asn_out` (address to "AS<number>") and `country_out` (address to country code) cover
    destinations outside internal address space only. A loaded set replaces any active set whose
    data it fully covers; administrators can switch sets on and off.
  - A baseline built with no data loaded leaves these facets out rather than recording them as
    empty, and comparisons skip facets the baseline does not have (this also stops new facets
    from flooding comparisons against older baselines). Each baseline records which sets it used;
    a comparison after the data changed is flagged.
  - Deviations state that the value is who the address space is registered to, not who used it
    or where the host is.
- **TLS fingerprints: JA3 and JA4 only.** The Zeek parser keeps `ja3`, `ja3s` (Salesforce JA3,
  BSD-3) and `ja4` (FoxIO JA4, BSD-3) from ssl.log when a sensor-side package adds them, after a
  strict format check. JA4S, JA4H, JA4X and the other JA4+ methods (FoxIO License 1.1) are never
  read. Facets: `tls_ja3` and `tls_ja4` per client address, `tls_ja3s` per server address. The
  bundled packet analyzer does not compute fingerprints yet; captures analysed there carry none.

## Device and network views (added 2026-12-13)

- `GET /workspaces/{id}/assets/{asset}/profile` returns the asset's part of a baseline (the
  newest ready one unless `baseline_id` is given): host facets for its current IP identifiers,
  `process_port` and `account_host` entries matching its host names (also by first label, since
  Sysmon may log the short or full name). It also lists accounts seen on the device: Sysmon user
  names from events logged by its computer names, and Kerberos clients that sent requests from
  its addresses. Sysmon does not record logon sessions, so the interface calls these accounts
  seen in records, not signed-in users. Built-in and computer accounts are marked.
- `GET /workspaces/{id}/baselines/{baseline}/summary` gives, per facet, the number of entries
  and subjects and the ten values shared by the most subjects. It is the network-wide view on
  the Baselines tab.
- Both read under the requesting user's row-level security, like every other baseline query.
