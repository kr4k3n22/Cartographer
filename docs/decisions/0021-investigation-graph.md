# ADR 0021: Investigation graph

- Status: accepted (2026-12-16).

## Context

The network map is a drawing the team curates: assets an analyst placed, relationships they
asserted. During an investigation the question is different: "what does this account touch,
which processes ran there, where did they connect, and how does it link to that address?" The
answer is in the records (Sysmon, Kerberos, Zeek, DNS, indicators, findings), not on the map, and
it changes as evidence arrives. Spec section 17 asks for expand, common neighbours, shortest path
and pivots between hosts, accounts, processes and indicators.

## Decisions

- A separate page, `/w/{id}/graph`, read-only. Nothing on it is saved; the expanded nodes and the
  selection are kept in the URL (`n=` repeated, `sel=`) so a graph can be shared as a link and
  rebuilt from current records when it is opened.
- Node keys are `type:value`: `asset:<uuid>`, `ip:<address>`, `account:<name>`,
  `process:<image basename>`, `host:<computer name>`, `domain:<name>`, `indicator:<uuid>`,
  `finding:<uuid>`. Account, process, host and domain values are lowercased. The server parses
  and validates every key; an unknown type, bad UUID or bad address is a 404.
- `GET /workspaces/{id}/graph/expand?node=` returns the node, its neighbours and the edges
  between them. What each type expands to:
  - asset: relationships, addresses, accounts seen on it and processes it ran (Sysmon, matched
    by computer name), findings that cite it.
  - ip: assets that hold it, conversation peers with ports, DNS lookups, Kerberos clients,
    matching indicators.
  - account: hosts it was seen on, processes it ran, Kerberos source addresses.
  - process: hosts, accounts, parent processes and network destinations.
  - host: a computer name from records that no single asset claims; accounts and processes.
  - domain: who looked it up and what it resolved to.
  - indicator and finding: their targets and links.
- A computer name resolves to an asset only when exactly one asset has that host name, FQDN or
  NetBIOS name (or its first label). Two claimants leave it as a `host:` node rather than guess.
- Every edge carries a basis: `observed` (from imported records, with count, first and last seen
  and up to three evidence IDs), `asserted` (an analyst relationship, identifier or link) or
  `inferred`. The UI draws them solid, dashed and dotted, with a legend, and the side panel
  lists the basis and evidence for each edge. The graph does not create inferred edges of its
  own yet; the AI layer (feature 13) will, labelled as such.
- At most 40 neighbours per edge kind per expansion, busiest first. Kinds that hit the limit are
  listed in the response (`truncated`) and shown in the panel.
- `GET /workspaces/{id}/graph/path?source=&target=&max_depth=` runs a breadth-first search over
  the same expansions, ignoring direction, up to `max_depth` hops (1 to 6, default 4) and at most
  150 expansions. "Not found" says it is limited to that search, not proof that no connection
  exists.
- Common neighbours are computed in the browser from the edges already loaded, and the panel says
  so when a selected node has not been expanded.
- The browser keeps up to 30 expanded nodes. New nodes are placed next to a neighbour and a short
  force simulation runs with existing nodes pinned, so expanding does not move what the analyst
  is looking at.
- Authorization: `CanRead` on the workspace; every query filters by workspace ID, and row-level
  security applies as everywhere else. Reading the graph writes no audit event, like other reads.

## Consequences

- No new tables or migration. Expansions are aggregate queries over existing records, so they get
  slower as those tables grow. The per-kind limit keeps responses small; query cost on very
  large workspaces has not been measured yet.
- Account names are compared as stored after lowercasing: `corp\alice` from Sysmon and
  `alice@corp.test` from Kerberos are separate nodes. Joining them is the identity view's job
  (feature 14).
- Process nodes are image basenames, so every `powershell.exe` in the workspace is one node.
  That is what an analyst pivots on; the per-host detail is in the edges.
