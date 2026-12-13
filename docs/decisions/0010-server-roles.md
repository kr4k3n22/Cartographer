# ADR 0010: Server role inference

- Status: accepted for the server roles PR (2026-12-13).

## Context

Analysts want to see, for any device, how likely it is to be a server and what kind (web,
database, VoIP and so on). The data is already stored: sessions with who answered on which port,
protocol records where a host was the responder, and open ports from scans. The core rules apply:
inference is never shown as fact or applied silently, every claim links to evidence, the core
stays offline, and isolation is enforced in the database. Ollama refinement belongs to M6.

## Decisions

**Fixed, explainable rules.** `core/roles.py` holds a table of roles, each with weighted
port/protocol signatures: web, database, domain controller, DNS, DHCP, file, mail, VoIP call
control (SIP, SCCP, H.323, IAX2), time, proxy, printing, log collection, industrial/OT (Modbus,
S7, DNP3, EtherNet/IP, BACnet, OPC UA) and remote administration (SSH, RDP, WinRM; weak, since
workstations answer these too).

**Signals and scores.** For each of an asset's current addresses, in a window (default: the 30
days up to the newest stored session, at most 92 days):

- services answered: sessions where the asset was the responder and the connection state shows
  an answer, with the number of distinct clients. Strength = log2(1 + clients) / log2(11),
  capped at 1, so one busy client counts for little and ten clients saturate.
- protocol records as responder (HTTP, TLS, DNS, DHCP, Kerberos, SMB, directory replication, RDP,
  SSH), strength saturating at 20 records.
- open ports from imported scans with no matching traffic count at half strength: something is
  listening, but nothing shows it is used.

A role's score is 1 - exp(-sum(weight * strength)). The server score adds all non-weak role sums,
30 percent of the weak ones, and a term for the number of distinct inbound clients. Both are
heuristic scores for ranking and review. They are labelled "inferred" and the interface says they
are not measured probabilities. No records means no score, never "not a server".

**Review before change.** Running an assessment stores a `role_assessments` row per asset with
every signal, its client and record counts and up to three evidence ids. If the top role scores at
least 0.5 (and the server score too), or the server score alone is at least 0.6, the row suggests
an asset type and waits on the Review tab. Otherwise, or if the asset already has that type, it
is kept for reference only. A generic "server" never replaces a specific recorded type. Accepting
sets the asset type as the analyst's decision (optionally a different type), bumps the asset
version and writes an `asset.updated` audit event naming the assessment. Rejecting is audited and
the same type is not suggested again for that asset. A new run supersedes older pending rows.

**Storage and access.** Table `role_assessments` (migration 0011) with the usual member RLS
policy and a trigger that keeps the asset in the same workspace. Running and deciding need edit
rights; reading needs read rights.

## Consequences and limits

- Port-based: a service on a non-standard port is missed, and a shared port (8080) can point to
  more than one role. Signals are shown so an analyst can judge.
- Only sessions inside the window count; a quiet server scores low.
- Encrypted or unparsed protocols only show as ports.
- Assessments of an asset are deleted with it, including when it is merged into another asset.
