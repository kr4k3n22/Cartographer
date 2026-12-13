# ADR 0009: Detection rules for living-off-the-land activity

- Status: accepted for the detections PR (2026-12-13).

## Context

The roadmap's hunting set asks for LOLBin network activity, suspicious process chains, credential
access signals and proxy or tunnel detection, each mapped to MITRE ATT&CK. Live ingestion (ADR
0007) now stores Sysmon events 1, 3, 10, 11, 13 and 22 and Zeek kerberos and dce_rpc records, and
baselines (ADR 0008) cover "what changed". Detections cover the other half: activity that is worth
a look the first time it appears, whether or not a baseline exists. The core rules apply:
inference is never shown as fact, every result links to the record it came from, nothing leaves
the machine, and workspace isolation is enforced in the database.

## Decisions

**Fixed rules in code, run on request.** Rules are Python functions over the endpoint and protocol
event tables, not a rule language. Each rule has an id, title, ATT&CK technique ids, a default
level and the data it needs. `GET /workspaces/{id}/detections?start&end` runs them over a window
(at most 92 days) as the requesting user, so row-level security applies. Nothing is stored:
results always match the current records and the current suppressions. A stored, scheduled
version can come later if analysts need alerting.

| Rule | ATT&CK | Level | Needs |
| --- | --- | --- | --- |
| Built-in Windows tool made a network connection | T1105, T1218 | medium, high if the destination is outside private address space | Sysmon 3 |
| Built-in tool run with download or execution arguments | T1105, T1218, T1059.001, T1027 | high | Sysmon 1 |
| Office application started a shell or script host | T1204.002, T1566.001, T1059 | high | Sysmon 1 |
| Server process (IIS, SQL Server, Tomcat and similar) started a shell | T1505.003, T1059 | high | Sysmon 1 |
| Process opened LSASS memory (PROCESS_VM_READ), outside a short list of system processes | T1003.001 | high | Sysmon 10 |
| Credential store copied or exported (ntdsutil ifm, reg save of SAM/SYSTEM/SECURITY, shadow copies, ntds.dit) | T1003.002, T1003.003 | high | Sysmon 1 and 11 |
| Directory replication (DRSGetNCChanges) requested by an address not recorded as a domain controller | T1003.006 | high | Zeek dce_rpc |
| Five or more distinct services requested with RC4 tickets by one client | T1558.003 | high | Zeek kerberos |
| netsh portproxy configured | T1090.001 | high | Sysmon 1 and 13 |
| SSH client started with -L, -R or -D forwarding | T1572, T1090 | medium | Sysmon 1 |
| Service or scheduled task created over the network (svcctl, atsvc, ITaskSchedulerService) | T1569.002, T1053.005, T1021.002 | medium | Zeek dce_rpc |

"Outside private address space" is decided from an explicit list (RFC 1918, CGNAT, loopback,
link-local, multicast, IPv6 ULA and link-local). Python's `is_private` was not used because it
also treats documentation ranges as private.

**A match is labelled as inferred.** The API returns the rule, its techniques, a one-line summary
built only from the record's own fields, the evidence id and the record id. The interface shows
every match with an "inferred" badge and says that a match means the records fit the rule, not
that an attack happened. Levels are set by the rule and shown as such.

**Rules say when they cannot work.** `GET /detections/rules` reports, per rule, whether the
workspace has any of the data the rule needs. The interface states "none collected yet, so this
rule cannot match" instead of showing an empty result as if it meant "clean". DCSync matches note
when no domain controllers are recorded in the inventory, since every caller then counts as a
non-DC.

**Tuning reuses baseline suppressions.** "Mark as expected" writes a row to
`baseline_suppressions` with facet `rule:<rule id>`, subject = host (computer name or address,
matched without regard to case) and value = process file name (empty for any). The table already
has row-level security, an optional expiry, a required reason and audit events, so no new table or
migration is needed. The API accepts `rule:` facets only for known rule ids. The Baselines tab
hides rule suppressions and the Detections tab lists only those.

**Process chains.** `GET /traffic/process-tree?process_guid=` returns the process-create event for
a Sysmon process GUID, its ancestors as far as their creation events were collected (up to 8), its
children (up to 200) and everything else it did (up to 500 events). When a parent was not
collected the response says so; the chain is never completed by guessing. It is shown from a
match and from any endpoint event on the Traffic tab.

**Limits.** Each rule reads at most 50,000 candidate records and returns at most 2,000 matches per
window; a rule that stops early is listed in `truncated_rules` and the interface asks for a shorter
window. Command lines are matched with fixed regular expressions; obfuscation (caret insertion,
string concatenation, renamed binaries) defeats them. Rules see only what Sysmon and Zeek recorded:
a host without Sysmon, or a Sysmon configuration that filters event 10, produces no matches.
Kerberoasting needs Zeek to see the TGS exchange in clear (it does on standard Kerberos over
TCP/UDP 88). There are no Windows Security log rules yet.

## Alternatives considered

- **Sigma rules.** Sigma's rule format is open (Detection Rule License for the public rules
  repository), but evaluating it well needs field mappings per log source and a backend, and the
  public rule set's licence needs review before we ship any of it. Fixed rules cover the roadmap
  list now; Sigma import is a candidate for the hunting views work.
- **Storing results as alerts.** Would need a lifecycle (new, triaged, closed), scheduling and
  retention. Deferred until analysts ask for it; on-request results cannot go stale.

## Consequences

- No new tables, dependencies or containers. The new code is `core/detections.py` and
  `api/routes_detections.py`; the web adds a Detections tab and a process chain panel.
- Rules change with the code. Each change belongs in the CHANGELOG with its technique ids.
