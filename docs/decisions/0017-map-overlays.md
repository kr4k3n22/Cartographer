# ADR 0017: Map overlays: drawings, adversary paths and activity over time

- Status: accepted (2026-12-16).

## Context

Analysts want to work on the network map itself: circle a group of hosts, leave a note next to
a device, sketch how an adversary moved from host to host, and see which connections were
active at a given time. The spec (sections 6, 17 and 18) asks for an adversary-activity layer,
a hypothetical intrusion path kept apart from the authoritative network view, graph-linked
timeline playback, and a clear line between observed, asserted and inferred.

## Decisions

**Drawings are their own records, per map.** `map_annotations` holds rectangles, ellipses,
text, notes, arrows and freehand strokes in map coordinates (`geometry`: x, y, w, h, plus
points relative to x, y for arrows and strokes). They belong to one map, not to an asset, so
they never change entity records. Each has a named layer that the map can hide or show, a body
of plain text (2,000 characters at most), an author, a version for optimistic concurrency, and
an audit event for every change. Like asset notes, only the author, a lead analyst or a
workspace administrator may change or delete one. A map holds at most 2,000 drawings, and a
freehand stroke has at most 2,000 points.

**Colors are tokens.** A drawing or path stores `accent`, `danger`, `warn`, `ok`, `muted` or
`text`, and the browser maps them to theme variables. No CSS value from the database ever
reaches a style attribute, and drawings follow the selected theme.

**Adversary paths are workspace records with ordered hops.** `adversary_paths` has a name, a
description, a status (hypothesis, supported, confirmed, disproven) and a confidence level.
`adversary_path_hops` has the source and target asset, an optional ATT&CK technique ID
(Enterprise or ICS, checked by pattern), an optional time, a verification value, a note, and
links to evidence in the same workspace. A path is shown on every map that holds both ends of a
hop. The interface labels paths as analyst assertions. A hypothesis or an asserted or
suspected hop is drawn dashed, a disproven one dotted and grey.

**Hops follow entity resolution.** Merging an asset moves its hops to the kept asset, and
undoing the merge moves them back. Undoing a split is refused if the split-off asset has gained
hops since.

**Activity is computed, not stored.** `GET /maps/{id}/activity` reads the connection records
(`conversations`: Zeek logs, flows, captures, live Zeek) whose addresses are current IP
identifiers of assets on the map. It returns a histogram over the whole period, bucketed in the
database, and, for a chosen window, edges between pairs of map assets and a per-asset count. An
address held by two assets on the same map is left out and listed, so a connection is never
drawn on the wrong asset. The interface labels this layer as observed in collected records
only, and says that a quiet period can mean nothing was collected.

**Isolation.** All three tables carry `workspace_id` and use the same row-level security policy
as the other workspace tables. A trigger checks that an annotation's map, and a hop's path and
assets, are in the same workspace.

**Interface.** A floating toolbar picks the tool (V, R, O, A, P, T, N, H; Esc goes back to
selecting) and the color. The left panel lists layers and paths with visibility toggles. The
right panel opens only when something is selected. A time scrubber under the map appears when
the observed-traffic layer is on: drag to choose a window, drag the edges to resize it, or press
play to step through time. Paths and traffic are drawn from border to border between nodes.

## Rejected

- **tldraw or Excalidraw as the drawing surface.** tldraw needs a production license key.
  Excalidraw is MIT, but it would be a second canvas with its own coordinates, beside React
  Flow's, so drawings would not stay attached to the map as it pans and zooms.
- **Storing activity snapshots.** The records are already stored and indexed by address; a
  snapshot would go stale as evidence arrives.

## Limitations

- Drawings and hops do not yet link to findings (M7) or show up in the audit view as anything
  more than JSON snapshots.
- Activity uses connection records only, not endpoint events (Sysmon network connections).
- Undo and redo cover node moves, not drawings.
