# ADR 0016: Interface foundation

- Status: accepted (2026-12-16).

## Context

The web app grew page by page with one hand-written stylesheet and about 200 inline style
objects. It works and is accessible, but it reads as an admin panel: no icons, no shared
primitives for menus and dialogs, no keyboard way to move around, and a map that looks like
plain text boxes. The next features (a drawing layer and adversary paths on the map, a time
scrubber, an investigation graph, charts) need a shared visual language first.

The product rules still hold: everything runs offline (no CDN, no external fonts), the ten
themes and their contrast checks stay, and the spec asks for a dense SOC interface, not a
decorative one.

## Decisions

**Tailwind CSS v4, compiled at build time.** It runs as a PostCSS plugin during `next build`;
the output is a static stylesheet served by the web app. The theme palette variables from
`lib/themes.ts` are mapped to Tailwind color tokens (`bg-panel`, `text-muted`, `border-line`,
`bg-accent-soft` and so on), so every utility follows the selected theme. Existing class names
keep working: element styles live in `@layer base`, shared classes in `@layer components`, so
utilities override both. `table.grid` was renamed `table.data` because `grid` is a Tailwind
utility.

**Radix primitives, styled in the repo.** Menus and dialogs use `@radix-ui/react-dropdown-menu`
and `@radix-ui/react-dialog` for focus handling, keyboard support and dismissal. The styled
wrappers live in `components/shell/` rather than in a generated component library, so there is
one place to change them.

**cmdk for the command palette.** Ctrl K / Cmd K opens it. It lists pages, workspaces and
appearance actions, and queries the existing `GET /workspaces/{id}/search` endpoint, so search
results stay workspace-scoped and authorized on the server. Matching is a plain substring match.

**Lucide icons and the Geist fonts.** Lucide (ISC) gives one icon per navigation item and per
asset type; icons sit next to text, not in place of it. Geist Sans and Geist Mono (SIL OFL 1.1)
are bundled through `next/font/local` via the `geist` package. OFL-1.1 is not in the license
allowlist because it is a font license, so `geist` has an entry in the REVIEWED list of
`scripts/check_licenses.py`.

**Workspace shell.** The top bar inside a workspace is replaced by a side navigation with a
workspace switcher at the top and the account menu at the bottom. It collapses to a 52 px icon
rail; the choice is kept in `localStorage`. Pages outside a workspace keep a slim top bar.

**Style rules.** Restrained and dense: no gradients, glows or decorative charts; one accent
color; borders over shadows; motion only for menus opening. `prefers-reduced-motion` turns
transitions off.

## Rejected

- **A full component kit (MUI, Chakra, Mantine).** Heavier, with their own theming that would
  fight the ten existing themes.
- **tldraw for the later drawing layer.** Since v4 the SDK needs a production license key, which
  fails our license policy.

## Consequences

- Pages are restyled through the shared classes; their inline styles are replaced gradually as
  each page is reworked.
- The web image grows by the font files (about 140 KB of variable woff2) and the new libraries.
