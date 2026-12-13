# ADR 0011: Hunting views

- Status: accepted for the hunting views PR (2026-12-13).

## Context

Living-off-the-land intrusions use built-in tools and normal protocols, so single records rarely
stand out. The detection rules (ADR 0009) match specific records. Analysts also need views that
group many records and surface leads: administrative access between hosts, internet-facing
hosts and edge devices, destinations almost nobody uses, and connections on a steady clock. The
core rules apply: leads are not findings, every row links to evidence, nothing leaves the
network, and isolation is enforced in the API and database.

## Decisions

**Read-only views over `conversations`.** `core/hunting.py` reads connection records in a window
(default: the week up to the newest stored connection, at most 92 days, at most 200,000 records,
with a `truncated` flag) and groups them in Python. No new tables, no migration. Refused or
unanswered attempts (`REJ`, `S0` and similar) are left out.

**Admin protocols.** Answered TCP connections to SSH, Telnet, RPC endpoint mapper, SMB, RDP,
VNC and WinRM, grouped by source, target and port. A pair is marked new when it did not occur in
the window of the same length just before; when that earlier window has no admin records,
nothing is marked new. Sources reaching five or more hosts are listed as fan-out. Sources outside
private address space are flagged.

**Edge exposure.** Internal hosts that answered outside sources, with the number of distinct
sources. Assets typed as router, firewall, VPN concentrator, load balancer, proxy or security
appliance are edge devices; the view lists connections they started to outside addresses and
internal hosts that reached their management ports (admin protocols, 80, 443, SNMP, NETCONF).
"Outside" uses the same internal-range list as the detection rules.

**Rare and periodic.** Outside destinations contacted by one internal host. Periodic flows: one
internal source to one outside address and port, at least 8 single-record connections over at
least two hours, whose gaps have a coefficient of variation of at most 0.25. Regularity is shown
as 1 minus that value. Aggregated flow rows (record_count > 1) are left out of periodicity
because their individual times are unknown. The UI says that update checks, monitoring and time
sync also look like this.

**ATT&CK coverage.** A static table of the technique IDs and names the rules and views refer
to, each filed under one tactic. For each technique: the rules and views that look for it,
whether the workspace holds the records they read, and rule matches in the window. The page
says that coverage means a rule or view looks for the technique, not that it would catch it.
Technique names are from MITRE ATT&CK and carry MITRE's copyright notice in the UI and in
THIRD_PARTY_NOTICES.md. The full ATT&CK dataset is not bundled.

## Consequences

- No new data or permissions; any workspace member can read the views.
- Thresholds are fixed constants for now. Tuning per workspace, saving a view as a hunt and
  hunt notebooks follow in a later PR (needs a migration).
- Large windows are capped at 200,000 records; the UI asks for a narrower window when hit.
