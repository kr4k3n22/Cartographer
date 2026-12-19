# ADR 0018: Findings, hypotheses and indicators

- Status: accepted (2026-12-16).

## Context

Milestone M7 asks for an investigation layer on top of the evidence model: written conclusions
that point at the records behind them, ideas being tested, and the values an analyst is watching
for. The spec is strict that inference must never read as fact, and that a confirmed conclusion
needs review and evidence. This ADR covers the first part of M7. The investigation graph, the
ATT&CK matrix, the timeline and reports build on these records later.

## Decisions

**Three record types and one link table.** `findings`, `hypotheses` and `indicators` are
workspace records (migration 0017_findings). `investigation_links` connects a finding or a
hypothesis to an asset, evidence item, indicator, adversary path, hypothesis, finding or
relationship, with a role: affected, supporting, contradicting or related, and an optional
note. Links are polymorphic, so the database cannot hold a foreign key to the target; the API
checks that the target exists in the same workspace before it stores a link, and a link whose
target was later deleted is shown as "(no longer exists)" rather than hidden. The same pair and
role can be linked only once.

**Verification is separate from review.** A finding has a verification value (observed,
inferred, suspected, confirmed, disproven, unresolved) and a review state (draft, in review,
approved, changes requested). The rules, enforced in the API and partly in the database:

- A new finding cannot start as confirmed.
- It can be set to confirmed only when it is approved and it has at least one supporting
  evidence link, or the analyst wrote down why there is none (`evidence_exception`). A check
  constraint also refuses confirmed without approved.
- Only a lead analyst or a workspace admin who is not the author can approve or request
  changes.
- A confirmed finding cannot be edited, deleted, or lose its last supporting evidence link.
  Moving it off confirmed unlocks it and sends it back to review. Editing what an approved
  finding says also sends it back to review.

**Hypotheses stay hypotheses.** A hypothesis has a statement, the collection still needed, a
conclusion, and a state (open, supported, refuted, inconclusive). A lead analyst or admin can
turn one into a finding; the result is a draft finding with verification "inferred", carrying
copies of the hypothesis links (asset links become "affected") and a "related" link back to the
hypothesis. The hypothesis is marked converted and keeps its own history.

**Indicators are normalized on the way in.** Values are stored in one canonical form per type:
defanged input (`10[.]0[.]0[.]1`, `hxxp`, `[@]`) is accepted, IPs are parsed, domains and hashes
are lower-cased, hash lengths are checked. A workspace holds each type and value once. Bulk
import takes CSV text (`type,value[,disposition[,description]]`), always runs as a dry run first
in the interface, skips rows that already exist and never changes them. Export writes CSV with
any cell that starts with `=`, `+`, `-` or `@` prefixed with a quote, so a spreadsheet does not
run it as a formula.

**Matching is a lead, not a verdict.** For IP, domain, URL, hash, file name, path, registry key
and account indicators, the API searches stored connection, protocol and endpoint records with
parameterized queries and returns where the value appears, capped at 200 per indicator. The
interface says that a match shows where to look. Matching never changes an indicator's
disposition, never creates a finding, and never calls out to any external service.

**Everything is audited and isolated.** Each table has row-level security on workspace
membership, every change writes an audit event, link changes are recorded against the finding
or hypothesis they belong to, and deleting a finding or hypothesis stores its links in the
audit record.

## Consequences

- Assets, indicators and evidence can show the findings and hypotheses that cite them (the
  asset panel does this now).
- Merging assets does not yet move investigation links that point at the merged-away asset;
  those links show as "(no longer exists)". Moving them on merge, as hops already do, is a
  follow-up.
- Matching scans stored records on request. It is fine at lab scale; a large deployment will
  need an index or a background sweep.
- No external threat intelligence feeds. Indicators come from analysts, CSV, and (later) STIX.
