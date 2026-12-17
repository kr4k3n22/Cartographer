# ADR 0025: Sigma rules written by analysts

- Status: accepted (2026-12-17).

## Context

The built-in detections are fixed. Analysts want to add their own in a standard format and share
them with other tools. Sigma is the common format for that. Running someone else's rule text on
the server must not open a path to code execution, SQL injection or a query that runs forever,
and a rule must never run with a meaning different from what its author wrote.

## Decisions

- Own parser, no pySigma. pySigma is LGPL and built around converting rules to other query
  languages; what is needed here is a small, strict evaluator over our own tables. PyYAML (MIT)
  reads the rule with `safe_load`, so YAML tags cannot build Python objects.
- Supported subset, checked when a rule is saved and again every time it runs:
  - Log sources: `product: windows` with the Sysmon categories `process_creation`,
    `network_connection`, `process_access`, `file_event`, `registry_set` / `registry_event` and
    `dns_query`, mapped to the stored endpoint record kinds. Fields are mapped per category to
    stored columns; an unknown field is refused and the message lists the ones that exist.
  - Values: Sigma wildcards, case-insensitive by default; modifiers `contains`, `startswith`,
    `endswith`, `all`, `re` (with `i` and `m`), `cidr`, `windash`, `base64`, `base64offset`,
    `wide`/`utf16le` (with base64) and `exists`; null means an empty field.
  - Conditions: named selections with `and`, `or`, `not`, parentheses, and `1 of` / `all of`
    over a name pattern or `them`.
  - Refused with a reason: other products and services, keyword (field-less) searches,
    aggregations and `near`, correlation and `timeframe`, `expand` and the comparison modifiers,
    rule collections.
- A rule compiles to a SQLAlchemy expression. Every value is a bound parameter; nothing from the
  rule becomes SQL text. Regular expressions run in PostgreSQL and are checked by PostgreSQL when
  the rule is saved. Each rule runs inside a savepoint with a 10 second statement timeout, so a
  slow rule stops on its own and is reported as "could not run" without breaking the other rules.
- Storage: table `sigma_rules` (migration 0020) per workspace, with row-level security like other
  workspace tables. The YAML is kept as written; title, level, category and ATT&CK techniques
  (from `attack.tNNNN` tags) are copied into columns for listing. Sigma levels map to ours:
  informational and low to low, critical to high. Create, change, turn on/off and delete need
  edit permission and write audit events with the full prior rule.
- Saved, enabled rules run inside the detection engine with id `sigma:<uuid>`. That makes them
  appear wherever detections are used: the Detections page (marked "Sigma"), the overview,
  ATT&CK coverage and the matrix, suppressions ("Expected") and the facts sent to AI. The
  suppression facet column was widened to 64 characters for these ids.
- The Sigma rules page offers Check (validate only), Test (run over the last 1 to 92 days of
  Sysmon records without saving, with a sample of matches linked to evidence) and Save. Rule text
  is shown as text; references are not turned into links.

## Consequences

- Rules for file and registry events see only what the Sysmon parser keeps: credential-store
  files and a few watched registry keys. The page says so for those categories.
- Fields Sysmon records that Cartographer does not store (for example `Company`, `Product`,
  `Description`, `ParentUser`) cannot be used yet.
- Rules are scanned per run over the window (up to 50,000 records per rule), like the built-in
  rules. Very large windows with many rules were not measured.
- No rule pack is shipped. Operators bring their own, or SigmaHQ rules under their licence.
