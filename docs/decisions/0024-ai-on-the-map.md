# ADR 0024: Blast radius and AI explanations on the map

- Status: accepted (2026-12-17).

## Context

An analyst looking at a compromised host wants two things from the map: where an attacker on it
could go next, and a short account of what the workspace knows about a host, a relationship, a
segment or an adversary path. The first must not be mistaken for observed movement. The second
comes from a language model, so it must be tied to stored records and checked against them.

## Decisions

- Blast radius is computed by rules on the server, not by the model:
  `GET /workspaces/{id}/blast-radius?asset=&depth=1..3&days=1..92&kind=`. From the seed assets it
  follows, hop by hop:
  - `admin`: answered connections (not S0, REJ or OTH) on the admin ports used by the hunting
    views (SMB, RDP, WinRM, SSH and others) to an address held by exactly one asset. Basis
    "observed", with the ATT&CK technique, counts, first and last record and evidence ids.
  - `relationship`: recorded relationships. Basis "observed" when verification is observed or
    confirmed, otherwise "analyst assertion".
  - `account`: a Sysmon account seen on a reached host and on another host that resolves to an
    asset (T1078). Basis "inferred". Built-in service accounts and machine accounts (ending in `$`)
    are left out.
  - Limits: 3 hops, 300 assets, 400 edges per hop. Destination addresses that belong to no single
    asset are counted in a note rather than guessed.
- The result is labelled everywhere as potential reach worked out from records, not observed
  movement. On the map it takes over node colours (seeds, hop 1, further hops, everything else
  faint) until cleared; a bar above the map says what is shown.
- `POST /workspaces/{id}/ai/explain-selection` (edit permission, 202) explains up to 40 assets
  and 40 relationships, optionally with their 2-hop blast radius. The server builds plain-sentence
  facts numbered F1..Fn (assets and identifiers, relationships, up to 20 observed connection
  pairs, detection matches, findings citing the assets, reach). The system prompt allows only
  those facts, requires a citation such as [F3] for every claim, and repeats the untrusted-data
  rules. A selection may name a segment or adversary path so earlier answers are listed with it.
- The web page reads the facts back from the stored request, links each citation to its fact, and
  marks any citation to a fact that was never sent as unsupported. The answer stays plain text
  with the "AI suggestion, not verified" label, and the facts sent are shown under it.
- Explain is offered on the asset, relationship, segment and adversary path panels. Blast radius
  is offered on the asset and segment panels. Both use existing audit and RLS paths: blast radius
  is a read; each explanation is an AI request with its audit event.

## Consequences

- Shared-account reach depends on Sysmon coverage; hosts without it show no account edges.
- Times inside the facts are UTC, since they are text sent to the model.
- A segment explanation covers only the segment's assets that are on the current map, up to 40.
- Citation checks catch references to facts that do not exist. They cannot tell whether a cited
  fact actually supports the sentence; the reader still checks that.
