# ADR 0034: AI proposals for the map's structure

- Status: accepted (2026-12-20).

## Context

The automatic map (ADR 0032) places every host in an inferred segment and draws inferred
gateways, and device identification (ADR 0033) says what many devices probably are. The result
is still a map of addresses: segments called `192.168.1.0/24`, assets called `host-20` or
`pve`, and the observed-traffic layer shows connections without saying which of them matter.
An analyst turning that into a useful map names the segments, says what each server does,
groups related devices and draws the few dependencies that explain the network (clients use
the Pi-hole for DNS, Plex reads media from the NAS, Proxmox backs up to the NAS over NFS).

A language model can do a good first pass at this from the same records, if it is given the
records rather than asked to remember or guess, and if what it says is checked and reviewed
before it touches the inventory. The AI gateway (ADR 0015) already provides the relay, the
three switches, the call log and the untrusted-data rules. ADR 0024 added numbered facts and
citation checks for explanations.

## Decisions

- **Retrieval, then the model.** `core/mapai.py` gathers, for the assets and segments on one
  map (the automatic map by default), what is stored about them in a window (30 days up to the
  newest connection by default):
  - each segment's name, CIDR, VLAN, whether Cartographer inferred it, its members and its
    inferred gateway;
  - each asset's name, addresses, MAC, host names and tags;
  - the rule-based device identification (computed fresh, not only the last stored run);
  - the services it answered (port, clients, sessions), ports open in scans, and the server-role
    scores;
  - the DNS and TLS names it looked up, counted per registered domain;
  - observed connections between assets on the map (answered only, Sysmon records matched to a
    sensor record counted once), and per asset a summary of its traffic to public addresses;
  - relationships already recorded between them.

  Each becomes a plain sentence with an id (F1, F2, ...) and the short handles it mentions (S1
  for a segment, A3 for an asset). Handles keep UUIDs out of the prompt, which small models copy
  badly. Assets whose every address is public are not described one by one; they are counted in
  the local assets' facts.

  This is retrieval over structured records, not vector search. The records are already
  indexed by address and asset, the questions are about known entities, and embeddings would
  need a second model and still lose the counts. Nothing leaves the database except the facts.

- **Chunks.** Facts are grouped per segment (12 assets at most per chunk until ADR 0035 sized chunks from the context window; slices for larger
  segments; only the first slice proposes the segment itself), with up to 60 connection facts ranked by record count and a one-line fact for each
  peer outside the chunk, capped at about 26,000 characters (about 7,500 tokens) so a chunk fits
  a 16k context with room for the answer. Each chunk is one AI request in the call log, with the
  exact system prompt and data sent. Runs cover at most 400 assets; the rest are left out and
  the run says so. Chunks are sent one at a time: the API queues the first, and the worker
  queues the next when one finishes. Sent together, they waited on each other inside a
  single-slot Ollama and the wait counted against each request's timeout (the first real run
  on a CPU failed that way).

- **Answer format.** The model answers with one JSON object: `segments` (name, role from a
  fixed list), `assets` (role in words, asset type from the fixed list, a new name only when the
  recorded one is an address or a generic label), `groups` (two or more assets and a name) and
  `relationships` (two assets, a type from a fixed list, protocol and port). Every item has
  `facts`, `reason` (written before the conclusion, so the model reasons first) and
  `confidence`. The relay forwards a JSON schema as `response_format` with `strict: true`, which
  Ollama, vLLM, llama.cpp and OpenAI-compatible hosted APIs use to constrain the output. The
  relay's answer limit rises to 16,384 tokens; map proposals ask for up to 8,000.

- **Checks.** The answer is checked by code before anything is stored as a suggestion:
  - a JSON object is found even inside a Markdown fence or surrounding words;
  - every cited fact must exist and have been sent in that chunk;
  - segment and asset items must be about something the chunk covered, and a cited fact must
    mention it; a relationship needs a cited fact that mentions both ends; every group member
    must be mentioned by a cited fact;
  - types must come from the fixed lists; a port not seen between the two assets is dropped
    with a note, and the protocol is taken from the record;
  - text is cut to length and stripped of control and text-direction characters. It is only
    ever shown as text.

  Items that fail are stored as `discarded` with the reason and listed under the run, so the
  analyst can see what the model got wrong. Items that pass are `pending`.

- **Review, not application.** Pending suggestions are drawn on the map as a separate layer in
  the warning colour used for "AI suggestion, not verified": a tagged line under an asset, a
  tag on a segment box, dotted edges for relationships. The right panel shows the suggestion,
  the model, the reason and the full text of each cited fact, and lets the analyst edit the
  values before accepting. Accepting:
  - a segment: renames it and adds the role to its description;
  - an asset: sets the asset type, renames it if a name was given, adds the role to its
    description;
  - a group: tags each member `group:<name>`;
  - a relationship: records it as the analyst's assertion.

  Each description gets a line naming the model, the facts and who accepted it, and the audit
  event carries the suggestion id. Rejecting keeps the row with the analyst's note. A new run
  supersedes suggestions about the same thing that are still pending.

- **Permissions and isolation.** Asking, accepting and rejecting need edit permission and AI
  available for the workspace (operator switch, provider, workspace opt-in). Reading needs read
  permission. Both new tables (`ai_map_runs`, `ai_map_suggestions`, migration 0026) have
  row-level security by workspace membership and a trigger that keeps every record a suggestion
  points at in its own workspace.

- **Models.** The recommendation and the measurements behind it are in `docs/ai-setup.md`,
  "Choosing a model". In short: a model that runs fully in GPU memory and follows a JSON schema
  well (Qwen 3.5 9B or Gemma 4 12B on 12 to 16 GB; Qwen 3.6 27B or gpt-oss 20B on 24 GB; Qwen 4
  35B-A3B on 48 GB or more), or a hosted model through the remote option for teams that allow
  it. `apps/api/scripts/ai_map_eval.py` scores any OpenAI-compatible model on the home-lab test
  data (`apps/api/tests/homelab.py`) with the same checks the product uses.

## Consequences

- The model sees host names, DNS names and user agents copied from the network. A planted name
  can still sway an answer (the home-lab data includes a DHCP name written as an instruction),
  but the answer cannot act: it is checked, shown as a suggestion and applied only by an
  analyst.
- The citation checks prove that a cited fact exists and mentions the right records. They
  cannot prove that the fact supports the claim; the panel shows the facts so the analyst can
  judge.
- On a CPU-only Ollama a chunk takes 15 to 30 minutes with a 9B model. The operator raises `CARTOGRAPHER_AI_TIMEOUT` and
  `OLLAMA_CONTEXT_LENGTH` (`CARTOGRAPHER_OLLAMA_CONTEXT`, 16,384 by default in Compose).
- The device identification rules have known weak spots, for example port 9100 is both a
  printer port and the Prometheus node exporter. The prompt says rule outputs are hints and
  asks the model to say when facts disagree; the rules themselves are unchanged here.
- Groups are tags, not drawn regions. Drawing accepted groups as boxes on the map is a possible
  follow-up.
