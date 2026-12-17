# ADR 0026: Identity view and BloodHound import

- Status: accepted (2026-12-17).

## Context

Analysts want to see which accounts used which hosts and which hosts an account could reach,
so they can scope a compromised credential. The records hold use (Sysmon process starts, Zeek
Kerberos requests). Directory collectors such as BloodHound's SharpHound hold rights and group
membership, which describe what an account could do, not what it did. Mixing the two would
present potential access as fact. The investigation graph also showed `corp\alice` (Sysmon) and
`alice@corp.test` (Kerberos) as unrelated accounts.

## Decisions

- BloodHound collector JSON (SharpHound versions 4 to 6; users, groups, computers and domains
  files) is a new evidence format, `bloodhound`. Files go through the normal evidence store and
  import job. The parser reads JSON only, caps lengths, and keeps identities (SID, type, name,
  domain, sAMAccountName, enabled, adminCount) and edges: `MemberOf`, `AdminTo`, `CanRDP`,
  `CanPSRemote`, `ExecuteDCOM` and `HasSession`. Other file types (GPOs, OUs, containers) are
  refused with a message. Zip archives are not read; load the JSON files one by one.
- Tables `identity_objects` and `identity_edges` (migration 0021) with row-level security, each
  row tied to its evidence item and import job.
- `GET /workspaces/{id}/identities?days=` returns, per account:
  - Observed use in the window: Sysmon process starts by host, Kerberos ticket requests by
    client address, Kerberos service tickets by service host, and sessions the collector saw.
    Each carries counts, first and last record, and evidence ids.
  - Potential access, not windowed: rights held directly or through nested groups (up to 10
    levels), with the group path in "through".
  - Rows are per asset when host names or addresses resolve to exactly one asset, otherwise per
    name. Machine accounts, built-in service accounts and krbtgt are left out.
- Names are joined by a key of short domain and user. `CORP\alice` and `alice@CORP.TEST` share a
  key only by assuming the NetBIOS domain is the first label of the DNS realm. When an identity
  has names from both naming systems, the join is reported as inferred with that reason.
- The Identities page lists accounts (filter: all, with access never seen used, with observed
  use), and for one account shows a figure with solid lines for observed use and dashed lines
  for potential access, and a table with the basis of every row. The graph keeps its separate
  account nodes; the page links to all of an identity's names in the graph.

## Consequences

- The NetBIOS-to-realm assumption can be wrong where a domain was renamed or its NetBIOS name
  differs. The page says the join is inferred; there is no manual alias table yet.
- Collector data is a snapshot at collection time. Re-importing newer files adds to the old
  ones; nothing is expired. Delete the old evidence to remove its rows.
- ACL-based paths from BloodHound (GenericAll, WriteDacl and similar) and Azure data are not read.
- No collection is started by Cartographer; it only reads files an operator brings.
