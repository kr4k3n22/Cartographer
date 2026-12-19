# ADR 0019: Map views, automatic layouts and scale

- Status: accepted (2026-12-16).

## Context

Until now a map had one manual layout. Placing assets one by one stops working past a few dozen,
OT networks are usually read by Purdue level, and the map should stay usable with thousands of
assets. Spec sections 6 and 18 ask for multiple views over the same authoritative data.

## Decisions

**Views do not change data.** Filtering, colouring, folding segments and previewing a layout are
display state in the browser. They never change assets, relationships or segments, and only a
layout that the analyst chooses to keep changes the saved node positions of that map, through
the existing layout endpoint (audited like any other move). A kept layout goes on the same undo
stack as dragging.

**Five layouts, preview first.** Hierarchical (dagre, MIT), force-directed (d3-force, ISC), radial
(rings by hop count from the selected or most connected asset), by segment (each segment as a box
with its members in a grid), and Purdue levels (one row per level, grouped by segment within a
row). Layouts run on the assets currently shown, so a filter narrows what gets arranged. After a
relationship-driven layout, segment boxes on the map are fitted around their members so a box
still holds what it holds; they can overlap when the layout mixes members. Layouts run in a web
worker so the page stays responsive. Force-directed uses a fixed starting spiral and a fixed
number of ticks, so the same input gives the same result.

**Purdue level is an analyst-set segment attribute.** Migration 0018 adds `segments.purdue_level`
(`0` to `5`, or `3.5` for the industrial DMZ), set on the Segments page. An asset takes the highest
level among its segments. Cartographer does not guess levels from addresses or asset types; an
asset in no levelled segment shows as "No Purdue level".

**Folding.** A folded segment is drawn as one node with a member count. Its members are hidden
and every relationship that touches them is re-pointed at the segment and merged into one line
per pair, labelled with the number of relationships it stands for. Maps with more than 800 assets
open with their segments folded.

**Scale.** Large maps use React Flow's visible-elements-only rendering, nodes drop detail when
zoomed out (compact below 50 percent, a dot below 22 percent), and relationship labels are hidden
when zoomed out. Measured on a production build with 2,000 assets and about 1,900 relationships in
one map (headless Chromium, this container): the map opens folded in about 1 second, unfolding
takes about 1 second, and previews take 2 to 6 seconds, of which hierarchical is the slowest.
Larger maps were not measured.

**Colour by** compromise assessment, criticality or Purdue level marks the left edge of each node
(and the whole dot when zoomed out) with a theme colour token, with a legend. Purdue colouring
avoids red and amber for control levels, since those mean risk elsewhere on the map.

## Consequences

- No separate L2 or L3 topology view: relationship types can be filtered instead (for example
  only `connected_to` for a physical view, or only `routes_through`).
- Undoing a kept layout restores positions but not segment box sizes.
- A WebGL renderer for maps far beyond a few thousand assets is still open.
- Fixed an older bug found while testing: editing a segment that had a CIDR failed because the
  audit snapshot could not store the network value. Audit snapshots now store IP and network
  values as text.
