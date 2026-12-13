# ADR 0006: Entity resolution

- Status: accepted for M4 part 2 (2026-12-13)

## Context

Once inventory exports, scans, captures and historical logs are imported, the same device often
ends up as more than one asset: a scan names it by IP, the CMDB by hostname, a Zeek log by MAC.
The spec asks for merge candidates with supporting and conflicting evidence, confidence and a
rationale; manual merge, reject and split; reversibility and audit history; and it rules out
merging on an IP address alone. Observations and accepted attributes must stay distinct.

## Decisions

**Nothing merges on its own.** Candidates are computed when asked for and are only proposals.
Every merge and split is an analyst action with a required reason.

**How candidates are found and weighed.** Two assets in the same workspace are a candidate pair
when they share a current identifier (valid_to not set) of a known kind, or the same name. Each
pair is evaluated from the identifiers on both sides:

- Supporting evidence: each shared identifier kind, with the values and who recorded them
  (analyst, inventory import, or the evidence reference of an observation), and a shared name.
- Conflicting evidence: both sides have MACs, serials, cloud IDs or host names and none match,
  or the asset types differ (types such as unknown or other are ignored). A MAC difference is
  marked as possibly a second interface.
- Confidence: high for a shared MAC, serial or cloud ID with nothing against it; moderate for
  the same with conflicts, or for a shared host name, FQDN, NetBIOS name or asset name with
  nothing against it; low otherwise. A pair that shares only IP addresses is always low, flagged
  `ip_only`, and the rationale says to check other evidence. These rules are written in
  `core/resolution.py` and are deliberately simple so an analyst can predict them.

**"Not the same" decisions** are stored per pair (`resolution_decisions`, ordered ids, one row
per pair) with a reason. A dismissed pair is hidden from the candidate list until the decision is
removed. Decisions are deleted with either asset.

**Merge removes the source row and keeps a record.** The alternative was to keep merged assets
as hidden rows with a `merged_into_id`. That would require every query in the product (lists,
maps, relationships, search, traffic, review suggestions, exports, and everything after M4) to
filter them, and a missed filter would show a duplicate as if it were real. Instead, a merge:

1. moves every row that points at the source onto the target: identifiers (all of them, even
   when the same value is already on the target, so each keeps its own source), relationships,
   map positions, segment links, linked host and service observations, and review suggestions;
2. drops what cannot move: relationships between the two assets (they would become loops) and a
   second map position on a map that already shows the target, storing a snapshot of each;
3. adds the source's tags and segments to the target, recording which ones were added;
4. keeps the target's own name, type, states and notes. The source's values are in the record
   and the audit event; they are not copied over the analyst's accepted values;
5. writes a `resolution_actions` row with the source snapshot and the ids of everything moved,
   then deletes the source row.

**Undo** restores the source with its original id and values, moves back each recorded row that
still points at the target, re-creates dropped relationships, map positions and decisions where
nothing has taken their place, and removes the tags and segments the merge added. Rows that
later work has moved or deleted are left alone and listed in the response, so undo never
overwrites newer analyst work. If the kept asset was itself merged or deleted later, undo refuses
and says to undo that first. Actions are never deleted (the application role has no DELETE on
the table); an undone action is marked with who undid it and when.

**Split** creates a new asset (an analyst assertion, same type unless given) and moves the chosen
identifiers and linked observations, with their services, onto it. Undo of a split is allowed
only while the new asset holds nothing the split did not give it; otherwise the analyst merges it
back, which is itself recorded and reversible.

**Audit.** A merge writes `asset.merged` on the target and `asset.merged_away` on the source,
with the source snapshot; split writes `asset.split` and `asset.created`; undo writes
`asset.merge_undone` or `asset.split_undone` on both assets; decisions write
`resolution.not_same` and `resolution.not_same_removed`. All tables are workspace-scoped with row
level security, and a trigger checks that both assets of a decision are in its workspace.

## Consequences

- Links to a merged asset's id return 404 until the merge is undone. The history on the
  Resolution tab shows where it went.
- Identifier rows can repeat on one asset after a merge. That is intended: each row is a claim
  with its own source.
- Candidate search compares exact normalized values only. A hostname that matches the first
  label of an FQDN, or names that differ in punctuation, are not proposed yet; the manual merge
  form covers them.
- Historical identifiers (with valid_to set) are not used, so an address that moved between
  assets over time does not produce a candidate.
