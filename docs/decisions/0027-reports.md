# ADR 0027: Report builder and exports

- Status: accepted (2026-12-17).

## Context

Analysts need to hand their work to two audiences: managers who want the state of an incident on
a page or two, and other analysts or tools that want indicators, evidence and paths. The
records already hold findings with verification and review state, indicators, evidence, paths
and map drawings. A report should present those records, not a copy of them that drifts, and
must never make a suspected finding read as established.

## Decisions

- A report (`reports` table, migration 0022, row-level security) stores only the selection:
  title, template (`executive` or `technical`), summary and recommendations written by the
  analyst, chosen finding ids (empty means every finding not disproven), an optional map, and a
  detections window of 1 to 92 days. Content is built from the workspace each time it is read or
  exported, so a finding's current verification and review state always shows.
- `GET .../reports/{id}/content` returns the structure the browser renders. The executive
  template has counts, findings, techniques and assets. The technical template adds indicators,
  evidence with SHA-256, adversary paths with each hop's verification, open hypotheses, and
  detection match counts in the window (labelled as leads).
- Exports:
  - Markdown, built on the server. All analyst and imported text is escaped so it cannot add
    links, images, emphasis or HTML. Indicator values sit in code spans.
  - STIX 2.1 bundle: an identity for the workspace, attack-patterns with `mitre-attack`
    external ids, indicators with STIX patterns for ipv4, ipv6, domain, url, email, md5, sha1,
    sha256 and filename, one note per finding with `verification:` and `severity:` labels,
    `indicates` relationships from indicators to the finding's techniques, and a report object.
    Ids are UUIDv5 under a fixed namespace, so the same report exports the same ids. Indicator
    types with no STIX pattern (mutex, registry key, file path and others) are left out and the
    export's audit record lists them. Tests validate bundles with the `stix2` library
    (BSD-3-Clause, dev dependency only).
  - PDF through the browser's print dialog, with print CSS that hides the app shell and forces a
    light palette. No PDF library is added and nothing leaves the browser.
  - Map figure as SVG or PNG, drawn in the browser from the map's nodes, relationships, path
    hops and analyst drawings, with a legend that says which marks are observed, asserted or
    analyst drawings. Assets named in the report's findings get a red outline. The figure uses
    the light Harbor palette whatever the screen theme, and colors are written into the file.
- Every export writes a `report.exported` audit event with the format, since it takes data out
  of Cartographer. Create, update and delete are audited as `report.*`. Readers can view and
  export; reviewers cannot edit.

## Limitations

- The map figure is a static layout from saved positions. Live map views (Purdue bands,
  grouping, folding) are not applied; it draws what the map stores.
- PDF quality depends on the browser's print engine. The figure stays one block and can be
  scaled down on narrow paper.
- Disproven paths are not drawn. Path hops whose assets are not on the chosen map are counted in
  the figure caption, not drawn.
- STIX export carries findings as notes, not as STIX `incident` objects, since the 2.1 incident
  object is a stub without agreed properties.
