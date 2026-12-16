# ADR 0020: View state in the URL

- Status: accepted (2026-12-16).

## Context

Analysts hand each other views: "look at the OT cells, folded, coloured by compromise, between
02:00 and 03:00". That should be a link, not a list of instructions.

## Decisions

- The map page keeps its view in the query string: map, selection, hidden drawing layers and
  adversary paths, relationship and traffic layers, the time window, colouring, filters, folded
  segments and the viewport (x, y, zoom). Defaults are left out, so a plain map has a short URL.
  The findings, hypotheses and indicators lists keep their filters and selection the same way.
- The URL is written with `history.replaceState`, so changing a filter does not add a browser
  history entry per click. A "Copy a link to this view" button sits next to the map picker.
- The URL only says which records to show and how. It never carries data, and opening a link
  still goes through the normal session and workspace checks: a link to a workspace the reader
  cannot access shows nothing from it.
- Reading is strict (`lib/mapUrl.ts`, `lib/urlState.ts`): ids must be UUIDs, enumerations must be
  known values, numbers must be finite and in range, and lists are capped at 200 entries.
  Anything else is dropped.
- Not stored on the server. Named, shared views stored per workspace can come later if links turn
  out not to be enough.

## Consequences

- Links include record ids. They are only meaningful inside this Cartographer instance, but they
  should be treated like any other internal link when pasted into tickets or chat.
- A layout preview, the drawing tool and an open text edit are not part of the URL.
- Other list pages (detections, traffic, baselines) do not keep their filters in the URL yet.
