# ADR 0022: ATT&CK matrix and Navigator export

- Status: accepted (2026-12-16).

## Context

The hunting page's coverage tab is a long table of the techniques the built-in rules and views
look for. Analysts think in the ATT&CK matrix: tactics as columns, techniques under them, and a
colour that says where they stand. They also want to take that picture into MITRE's Navigator.
Cartographer has never bundled the ATT&CK dataset (ADR 0011), so the full matrix needs a way to
bring the data in without a download.

## Decisions

- **Operator-loaded data.** A system administrator loads MITRE's STIX 2.1 bundle
  (enterprise-attack.json, ics-attack.json, mobile-attack.json) from the reference folder that
  already holds the ASN and country files, on the same admin page. Loading parses the file in the
  API process (about 0.5 s for the 55 MB enterprise bundle; the whole file is read into memory) and
  stores one row per bundle in `attack_sets` (migration 0019), with the matrix as JSONB.
- **Only what the matrix needs.** Tactic IDs, names and short names in matrix order; technique
  IDs, names, tactic membership, sub-technique parent and platforms. Descriptions, references,
  groups, software and relationships are dropped. Revoked and deprecated objects are skipped.
  Every value is checked against ATT&CK's shapes (`T1234`, `T1234.001`, `TA0001`, lowercase short
  names) and cut to a fixed length. The domain is taken from the kill chain names, and a file that
  mixes domains is refused.
- **One active set per domain**, enforced by a partial unique index. Loading a new bundle switches
  the old one off with its own audit event; the old set stays until deleted. Loads, switches and
  deletes are audited without the matrix body. Reads are open to any signed-in user (row-level
  security, as for the IP reference tables); changes need a system administrator.
- **Without a bundle** the enterprise matrix falls back to the built-in list of techniques the
  rules and views refer to, grouped by the tactic names in that list, and the page says so.
- **What a cell shows.** `GET /workspaces/{id}/attack/matrix?domain=&days=` joins, per
  technique: coverage from the existing coverage computation (a rule with its data present, a
  hunting view with data present, or looked for but data missing), rule matches in the window, and
  citations from this workspace's findings, hypotheses, hunts and adversary path hops (up to 25 of
  each). Technique IDs that are cited or used by rules but absent from the active set are listed
  as unmatched, not dropped. Coverage applies to the enterprise domain only, since the rules are
  written for it.
- **Two colourings.** Coverage uses three states with a legend. Activity sums matches and
  citations into four buckets (1, 2 to 4, 5 to 19, 20 or more). A parent technique shows the best
  coverage and the summed activity of itself and its sub-techniques; the sub-techniques open
  under it. By default only techniques with coverage or activity are shown.
- **Navigator export.** `GET /workspaces/{id}/attack/navigator?layer=coverage|activity` returns a
  layer file in Navigator's format 4.5 with the loaded ATT&CK version, a fixed colour per
  coverage state or a score per technique, and comments listing the rules or counts. It is a
  download for use in a local Navigator; Cartographer does not link to or call any MITRE site.
- The page keeps domain, colouring, window, filter and selected technique in the URL (ADR 0020).

## Consequences

- Coverage still means "a rule or view looks for this and its records are here", not "this would
  be detected". The page, the panel and the layer description all say so.
- ATT&CK v20 split and renamed some tactics (Stealth, Defense Impairment). The built-in list keeps
  its older tactic names; with a bundle loaded, tactics come from the bundle and techniques are
  placed by their IDs, so the rule definitions did not need to change.
- ICS technique IDs cited in a workspace show as unmatched on the enterprise matrix and appear on
  the ICS matrix when that bundle is loaded.
