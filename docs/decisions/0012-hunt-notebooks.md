# ADR 0012: Hunt notebooks

- Status: accepted for the hunt notebooks PR (2026-12-13).

## Context

The hunting views (ADR 0011) show leads for a window. Analysts need somewhere to keep a
hypothesis, what they looked at, what they ruled out and what they concluded, so a later reader
can follow the reasoning and check it against the records. The core rules apply: analyst
writing is an assertion with an author and time, nothing is presented as fact that was not
observed, isolation is enforced in the database, and every change is audited.

## Decisions

**Two tables** (migration `0012_hunts`): `hunts` (title, hypothesis, ATT&CK technique IDs,
status open or concluded, outcome, conclusion, author and times, version) and `hunt_entries`.
Both have the usual member-access row-level security policy. A trigger keeps an entry in its
hunt's workspace.

**Entries are append-only.** An entry is either a note or a saved view. Once written, its
content never changes; the same trigger rejects any update except setting the retraction
fields on an unretracted entry, so this holds even outside the API. A wrong entry is retracted
with a reason and stays visible, struck through in the UI. There is no delete route for
hunts or entries; the application role has no DELETE grant on either table.

**Saved views are computed by the server.** Saving sends the view name and window, never rows.
The API runs the same computation as the Hunting page over the stored records and keeps up to
25 rows as short text lines, with their counts and evidence IDs, plus the record count and
whether the record limit was hit. The notebook therefore shows what the view showed at the time,
even after more records arrive, and every line links to its evidence. The text lines are plain
text built from stored values and are never rendered as HTML.

**Who can do what.** Any member can read. Analysts and above can start hunts and add entries.
A hunt's author, a lead analyst or a workspace administrator can edit, conclude or reopen it, and
retract an entry; reviewers cannot write. Concurrent edits are caught by the version number.
Concluding needs an outcome (nothing found, activity explained, escalated) and a conclusion;
reopening clears the outcome, and the earlier conclusion stays in the audit log.

## Consequences

- A notebook is a record of analyst work. It does not change assets, findings or detections.
- Saved views keep 25 rows; the full view can be rebuilt from the window if the records remain.
- Escalation to an investigation (M7) will link from a concluded hunt; not built yet.
