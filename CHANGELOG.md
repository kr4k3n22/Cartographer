# Changelog

## Unreleased

### Changed
- Rewrote copy that read as terse or machine-written. The README's status paragraph is now a
  "What it does today" section split by area, the roadmap states are brought up to date, and the
  install guide's troubleshooting table uses full sentences. In the app, empty states and short
  messages now say what is missing (for example "No ASN or country file is loaded" instead of
  "Nothing loaded", and "The API is not answering" instead of "API unreachable"). The map's AI
  button reads **Ask the model to suggest structure** and uses a plain grid icon instead of the
  sparkles icon. A few short API error messages were written out in full ("The start time must
  be before the end time."). No behavior changed.

### Fixed
- The asset panel gave the split form and the edit form the same React key, which React warned
  about in development.
- Editing a segment that had a CIDR failed with a server error (the audit record could not hold
  the network value). Present since M1.

### Changed
- Baselines, hunting views, the overview and server role inference count a connection that both
  Sysmon and the network sensor recorded once, from the sensor (the gap left by ADR 0031). Build
  baselines again to get counts without the duplicates.

### Added
- Likely lateral movement paths in the blast radius (ADR 0036, migration
  0028_blast_assessments). For each reached asset the panel shows the strongest route from the
  starting assets, each step mapped by a fixed playbook to the ATT&CK techniques it would need
  first, the move itself and what usually follows, with the record that would confirm each one.
  Steps cite the connections, relationships, shared accounts or directory rights behind them,
  process starts on the target that fit a technique (WMI, WinRM, service and RDP patterns) and
  detection matches on either end, and carry a rule-based confidence with the reasons in words.
  Paths can be kept for review and, with AI on, sent to the model as numbered facts for a second
  opinion in a fixed JSON schema; answers that cite facts not sent, name unknown techniques or
  steps, or cite facts from another path are dropped with the reason. Accepting a path saves it
  as an adversary path with status "hypothesis" and inferred hops; rejecting keeps a note. Every
  step is audited.
- Blast radius follows directory rights from BloodHound files (`kind=directory`): an account
  with a session or processes on a reached host carries its local admin, remote desktop,
  PowerShell remoting and DCOM rights, directly or through groups.
- Map proposals scale with the model (ADR 0035, migration 0027_ai_context_window). The AI
  provider page has a context window setting; parts, facts per request and the answer limit are
  worked out from it (4 assets per request at 8K, 11 at 16K, 25 at 32K, 54 at 64K and more). A
  switch turns off `response_format` for servers that reject it; the schema is then sent in the
  request instead.
- Accepting an AI-proposed group moves its members next to each other inside their segment's box
  and draws a labelled box around them on a "Groups" layer. Later accepts keep earlier groups'
  boxes around their members.
- `docs/ai-setup.md` has the map proposals guide: how proposals work, part sizes by context
  window, a model table by GPU size (Qwen 3.6 27B with a 32K context for a 32 GB card) and the
  results of the prompt runs on the home-lab test data.
- Live traffic (ADR 0038). The Traffic page has a **Live** tab: the newest 5 minutes to 24 hours
  of connection records, refreshed every 5 seconds, as device pairs (asset names, services,
  counts, bytes, activity over the window) and as individual connections, newest first. Click a
  pair for its connections and a connection for its detail. Rows that arrived since the last
  refresh are marked; updates can be paused. The header says how old the newest record and the
  last batch are. Each pair can be marked new or known against a chosen baseline. API:
  `GET /workspaces/{id}/traffic/live`.
- The map's Observed traffic layer has a **Live** switch (last 5, 15 or 60 minutes, refreshed
  every 10 seconds; only recently active pairs keep moving). Selecting a traffic line lists its
  individual connections, linked to the session detail. The activity endpoint takes
  `last_minutes`; `traffic/conversations` takes `newest_first`.
- Baselines that keep learning (ADR 0038, migration 0030_following_baselines). Tick **Keep
  learning from new data** when building a baseline, or use **Follow new data** on an existing
  one (it is recomputed from its start). Each import that finishes is then read into the
  baseline within about a minute, and the baseline page lists what each one added. Compared with
  a window, only what it had seen before the window counts as known. Entries of fixed baselines
  can no longer be changed in the database at all. New setting
  `CARTOGRAPHER_BASELINE_FOLLOW_SECONDS` (60).
- AI map proposals (ADR 0034, migration 0026_ai_map_proposals). On the map, **Propose structure
  with AI** sends numbered facts about the map's segments and assets (identity, device
  identification, services, looked-up names, connections between assets, recorded relationships)
  to the configured model in parts of up to 12 assets. The model proposes segment names and
  roles, asset types and names, groups and likely relationships, each citing the facts it used,
  in a fixed JSON schema. The API discards proposals that cite facts it was not sent, name assets
  outside the part, or use ports and protocols not in the facts, and keeps the reason. The rest
  show as a dotted amber layer on the map. Nothing changes until an analyst accepts a
  suggestion; accepted relationships are analyst assertions with the model's confidence and a
  provenance note. Every request is in the AI request log, and every accept and reject writes an
  audit event.
- The AI relay passes a JSON schema (`response_format`) to the model and allows answers up to
  16,384 tokens. `CARTOGRAPHER_AI_REASONING_EFFORT` (for example `none`) is sent as
  `reasoning_effort` to turn model thinking off.
- `CARTOGRAPHER_OLLAMA_CONTEXT` sets the bundled Ollama's context window (default 16384).
- `docs/ai-setup.md` has a model guide by hardware, with measured results on the home-lab test
  data, and `apps/api/scripts/ai_map_eval.py` scores a model's map proposals against it.
- The map builds itself (ADR 0032, migration 0024_auto_map). After every import, scan result, live
  batch or folder file, new hosts are accepted (strong-identifier matches linked, address-only
  matches left in Review), put in a segment, and placed on the workspace's "Network map" inside
  that segment's box. Where no recorded segment holds an address, a /24 or /64 segment is created
  and marked inferred. Where records carry MAC addresses (captures, Zeek with mac-logging), a
  segment's gateway is inferred from the next-hop MAC its outbound traffic uses, and hosts get a
  dashed "gateway (inferred)" routes-through link to it. Workspace admins can turn this off on the
  Evidence or Live sources page. Map it uses the same code and now also creates segments and
  gateways.
- The map's observed-traffic layer is on by default; `traffic=0` in the URL turns it off.
- The README, install guide and `.env.example` explain that the UI only answers on the server by
  default and how to open it on the LAN with `CARTOGRAPHER_BIND_ADDRESS`, with commands to check
  where it listens.
- `scripts/init-env.sh` creates `.env` from `.env.example` with generated database and queue
  passwords, and never changes a password that is already set. The README and install guide
  quick start use it, so following them as written no longer stops with "required variable
  CARTOGRAPHER_QUEUE_PASSWORD is missing a value".
- Device identification (ADR 0033, migration 0025_device_identifications): each asset gets an
  inferred operating system, OS version, device class, vendor and model (for example "Sony
  PlayStation 5", "Samsung Q80 Series (55-inch) TV, Tizen 6.0", "Windows computer"), each with a
  score, a level, any disagreement between sources, and the recorded values and evidence behind
  it. Signals: MAC vendors from the IEEE registry (bundled offline through netaddr), DHCP host
  names and vendor classes, mDNS announcements and TXT model fields, HTTP user agents, DNS and
  TLS names, answered and scanned ports, Nmap banners, service hints, CPE names and OS guesses,
  Sysmon events and SSH banners. Randomized MAC addresses are noted and not looked up. Shown on
  the asset panel ("What this device is"), as a column on Assets, and on the map as a dashed
  icon for assets with no recorded type plus an italic label line. Assets recorded as unknown get
  a suggested type on the Review tab; accepting sets the type as the analyst's decision and is
  audited. Identification also runs about 30 seconds after each successful import.
- Asset types `tv`, `game_console`, `media_player` and `camera`, with icons.
- The Nmap parser keeps each service's `ostype`, `devicetype`, `hostname` and CPE names; the Zeek
  DHCP reader keeps `client_fqdn` and the vendor class (`client_software`). The packet analyzer
  loads Zeek's `policy/protocols/dhcp/software` so imported captures log the vendor class.
- Zeek and Sysmon records of the same connection are linked (ADR 0031): same protocol, addresses
  and ports, start times within `CARTOGRAPHER_FLOW_MATCH_SECONDS` (5), and only when the pair is
  unique. Traffic views across sources and the map's traffic layer count the connection once, and
  a Zeek session shows the process, command line and account behind it, marked as inferred.
- Folder sources (ADR 0030, migration 0023_folder_sources): read Zeek or Sysmon logs already on
  the host, in place, from a folder mounted read-only with `CARTOGRAPHER_LOG_FOLDER`. Rotated
  files are hashed and recorded as evidence that points at the file, then parsed like a live
  batch; open logs under `current/` and files still changing are left alone. The worker now runs
  the Celery scheduler (`-B`) to scan every minute. Files read in place are re-checked against
  their hash before every parse or download and are not included in backups.
- Storage locations can be chosen: `CARTOGRAPHER_POSTGRES_DATA`, `CARTOGRAPHER_EVIDENCE_DATA`,
  `CARTOGRAPHER_QUEUE_DATA`, `CARTOGRAPHER_PACKETS_SCRATCH` and `CARTOGRAPHER_OLLAMA_MODELS` take
  a host directory in place of the named volume. The readiness check now includes
  `evidence_store`, which fails when the evidence directory is missing or not writable.
- Map it (ADR 0029): build or extend a map from a capture, a Zeek log, any other evidence that
  proposes hosts, or a whole live source in one step. New hosts are accepted, hosts that share a
  MAC, host name, FQDN or serial with one asset are linked, and address-only or name-only matches
  stay in Review. Assets are placed grouped by network and the map opens with the
  observed-traffic layer on. No relationships are created.
- Backup, restore and offline installation (ADR 0028). `scripts/backup.sh` writes the database and
  every evidence file into one tar with a manifest of hashes and checks it before reporting
  success; `scripts/restore.sh` verifies a backup, restores into a temporary database and swaps it
  in, keeping the previous database. `scripts/offline-bundle.sh` and `scripts/offline-install.sh`
  move the images, compose file and docs to a host with no internet access, checked by SHA-256.
  The smoke test now runs a backup and restore round trip.
- Report builder (ADR 0027, migration 0022_reports): executive and technical reports over the
  workspace's findings, read fresh each time so verification and review state always show.
  Exports to Markdown (escaped), STIX 2.1 (validated in tests), PDF through the print dialog, and
  the chosen map as an SVG or PNG figure with a legend. Every export is audited.
- Identity view (ADR 0026, migration 0021_identity): accounts with the hosts they used (Sysmon,
  Kerberos, collector sessions) and the hosts they could reach (BloodHound rights, directly or
  through nested groups), kept apart in a figure and a table with the basis of every row.
  BloodHound collector JSON files (SharpHound 4 to 6) are a new evidence format. Sysmon and
  Kerberos names for the same account are joined and the join is marked as inferred.
- Sigma rules (ADR 0025, migration 0020_sigma): analysts paste or load Sigma rules for Windows
  Sysmon data, check and test them over recent records, and save them. Saved rules run next to
  the built-in detections and count toward ATT&CK coverage, with suppressions and audit like the
  built-in rules. Unsupported parts of Sigma are refused with a reason rather than ignored.
- Blast radius and AI explanations on the map (ADR 0024): from an asset or segment, the assets
  reachable within 1 to 3 hops through observed admin connections, recorded relationships and
  accounts seen on several hosts, each step labelled observed, asserted or inferred and drawn on
  the map as potential reach. "Explain with AI" on assets, relationships, segments and adversary
  paths sends numbered facts, and the answer links each citation to its fact and flags citations
  to facts that were never sent.
- Workspace overview (ADR 0023): assets, compromise assessments, new communicating pairs, open
  findings, detection matches, imports and collection per day, each count printed with what it
  is taken from. Collection gaps are listed by rule, with a table view of the daily counts.
- ATT&CK matrix (ADR 0022, migration 0019_attack): techniques laid out by tactic with
  sub-techniques folded under their parent, coloured by coverage (rule with data, hunting view
  with data, data missing) or by activity (rule matches plus findings, hypotheses, hunts and
  adversary path hops citing the technique). Side panel with the rules, views and citations
  behind each cell. Export as an ATT&CK Navigator layer. A system administrator can load MITRE's
  enterprise and ICS STIX bundles from the reference folder; without one the matrix uses the
  built-in list of techniques the rules refer to.
- Investigation graph (ADR 0021): a separate, read-only graph page. Start from an asset,
  address, account, process, host name or domain, expand nodes into what the records connect
  them to (addresses, peers, accounts seen, processes and parents, DNS, Kerberos, indicators,
  findings), select several to see common neighbours, and find the shortest path between two
  nodes. Edges show whether they were observed, asserted or inferred, with counts, last seen and
  evidence. Expanded nodes are kept in the URL. Opened from the asset panel, indicator details
  and finding pages.
- Views in the URL (ADR 0020): the map keeps its selection, layers, time window, colouring,
  filters, folded segments and position in the address, with a button to copy the link.
  Findings, hypotheses and indicators keep their filters and selection the same way.
- Map views, layouts and scale (ADR 0019, migration 0018_purdue_levels):
  - Arrange a map automatically: hierarchical, force-directed, radial, by segment, or Purdue
    levels. Each shows a preview first; Keep layout saves positions and can be undone.
  - Filter the map by asset type, minimum criticality, tag and relationship type, or hide
    assets with no shown relationship. Colour nodes by compromise assessment, criticality or
    Purdue level, with a legend.
  - Fold a segment into one node with a member count; its relationships merge into one line
    per pair with a count. Maps with more than 800 assets open folded.
  - Purdue level on segments (set on the Segments page). Segment panel: add all of a segment's
    assets to the map in one step.
  - Nodes drop detail when zoomed out, labels hide, and only visible elements are drawn.
    Layouts run in a web worker.
- Findings, hypotheses and indicators (ADR 0018, migration 0017_findings):
  - Findings with severity, confidence, ATT&CK techniques, impact and remediation, linked to
    affected assets, supporting or contradicting evidence, indicators, adversary paths and
    other records. Verification and review are separate. Confirmed needs approval by a lead
    analyst or admin other than the author, plus supporting evidence or a written reason there
    is none. Confirmed findings are locked until moved off confirmed.
  - Hypotheses with links for and against, the collection still needed, and an outcome. A lead
    analyst can turn one into a draft finding marked inferred.
  - Indicators (IPs, domains, URLs, hashes, file names and paths, registry keys, accounts and
    more), normalized from defanged input, with disposition and source. CSV import with a dry
    run, CSV export with formula cells neutralized, and a search of stored connection, protocol
    and endpoint records for where each value appears.
  - The asset panel lists the findings and hypotheses that cite the asset. New "Investigate"
    section in the navigation.
- Map overlays (ADR 0017, migration 0016_map_overlays):
  - Drawing layer: rectangles, ellipses, arrows, freehand strokes, text and sticky notes drawn
    on the map with a floating toolbar (keys V, R, O, A, P, T, N). Drawings sit on named
    layers that can be hidden, use theme color tokens, and are analyst assertions with author,
    version and audit. Double-click to edit text.
  - Adversary paths: create a path, press H (or Add hops) and click assets in order. Each hop
    takes an ATT&CK technique, a time, a verification value, a note and linked evidence. Paths
    carry a status (hypothesis, supported, confirmed, disproven) and confidence, are drawn as
    numbered hops, and follow asset merges and their undo.
  - Observed traffic layer and time scrubber: connection records between the assets on a map,
    as moving dotted lines scaled by connection count, with per-asset counts. The scrubber
    shows a histogram over all records; drag a window or press play to step through time.
  - Map interface: collapsible left panel sections, a details panel that opens on selection,
    inline map creation instead of a browser prompt, and edges drawn border to border.
- Interface refresh, first part (ADR 0016):
  - New workspace shell: a side navigation with icons that collapses to an icon rail (kept in
    this browser), a workspace switcher, and an account menu that holds Preferences (theme, mode,
    time zone), the administration pages and sign out. The old top bar links moved there.
  - Command palette (Ctrl K or Cmd K): jump to any page or workspace, switch light and dark
    mode, and search assets, IP addresses, hostnames and segments in the current workspace. It
    uses the existing workspace-scoped search API; nothing new is exposed.
  - Bundled Geist Sans and Geist Mono fonts (SIL OFL 1.1), served by the web app. Still no
    external fonts or stylesheets.
  - Tailwind CSS v4 (compiled at build time), Radix menus and dialogs, cmdk and Lucide icons.
    The ten themes are unchanged and are exposed to Tailwind as color tokens.
  - Denser tables, underline tabs, quieter buttons and badges. Map nodes show an icon for the
    asset type, and connection handles only appear on hover.
  - The Assets page opens the asset named in `?asset=`, which the palette uses.
- AI gateway (ADR 0015, migration 0015_ai), off by default:
  - New AI relay container (Compose profile `ai`, standard-library Python). It is the only route
    to a language model:
    - It speaks the OpenAI-compatible API, so it works with Ollama, vLLM, LM Studio, llama.cpp
      or a paid provider.
    - It forwards only to URLs listed in `CARTOGRAPHER_AI_ALLOWED_URLS`.
    - It refuses public addresses unless `CARTOGRAPHER_AI_ALLOW_REMOTE=true` is set and an
      administrator confirmed that data will leave the network.
    - It keeps the API key out of the database and sends it only over HTTPS.
  - Optional Ollama server (profile `ollama`), built locally from the upstream image. It runs as
    non-root, with a read-only root filesystem and cloud features off.
  - Administration:
    - System administrators set the provider and model on the new AI provider page, with a
      model list and a test button.
    - Workspace administrators turn AI on per workspace.
  - First feature: "Explain with AI" on a process chain. It sends the process start's program,
    command line, parent, account and computer, as untrusted JSON data, and shows the answer as
    a labelled, unverified suggestion.
  - Every request is kept in a per-workspace log (row-level security, no delete), with exactly
    what was sent and what came back, and is audited.
  - Setup guide: `docs/ai-setup.md`.
- Install guide (`docs/install.md`): prerequisites, building behind a proxy, every `.env`
  setting, first run, HTTPS, the Zeek packets container, building and authorizing the Nmap
  scanner, loading GeoLite2 / DB-IP Lite / IPtoASN files, getting JA3 and JA4 into Zeek's
  ssl.log, live Zeek and Sysmon feeds, upgrades, backups and restore, troubleshooting and
  removal. Example configs in `docs/examples/` for Vector, Fluent Bit, Winlogbeat with Logstash,
  and a Sysmon configuration covering the events Cartographer reads. The Vector, Fluent Bit and
  Logstash outputs, the JA3 package and the backup and restore steps were tested; the JA4 build
  and Winlogbeat's Windows side were not (stated in the guide).
- Authorized active discovery (Collect, Discovery), off by default:
  - The operator turns it on (`CARTOGRAPHER_DISCOVERY_ENABLED`), builds the scanner image
    locally from Ubuntu's Nmap package (Compose profile `discovery`; never published) and lists
    the ranges it may reach (`CARTOGRAPHER_SCANNER_ALLOWED`).
  - Workspace administrators list authorized and never-scan ranges and grant "Can scan" to named
    analysts on Members. Scans need an authorization reference and a confirmation.
  - Profiles: host discovery, inventory, TCP ports, service versions (TCP connect scans);
    UDP and OS fingerprint only if the operator adds raw sockets. Targets are IP addresses or
    CIDR ranges, never hostnames. Address, rate and time caps apply on both sides.
  - Results are stored as evidence and parsed like an uploaded Nmap file, so hosts go to Review.
    Jobs can be cancelled. Everything is audited. ADR 0014, migration 0014_discovery.

- Time zone selector (top bar and Your account). Every time in the UI is shown in the chosen
  zone as `2026-12-12 23:07:31 EST`, and the date-and-time fields on Evidence, Traffic,
  Baselines, Detections and Hunting are read in that zone and sent as UTC. The default is the
  browser's zone. The choice is saved on the account, so it follows the analyst between
  browsers; data stays in UTC. Hour-of-week baseline buckets stay UTC and are also shown in the
  chosen zone. Changes are audited. ADR 0013, migration 0013_user_time_zone.
- Hunt notebooks (Analyze, Hunts):
  - A hunt has a title, a hypothesis and ATT&CK technique IDs, then entries: notes, and hunting
    views saved with "Save to hunt" on the Hunting page. A saved view is computed by the server
    for its window and keeps up to 25 rows as text with counts and evidence links, so it shows
    what the view showed at the time.
  - Entries are append-only, enforced by a database trigger. A wrong entry is retracted with a
    reason and stays visible.
  - Concluding records an outcome (nothing found, activity explained, escalated) and a
    conclusion; a hunt can be reopened. Hunts can be filtered by state and technique.
  - Analysts and above write; the author, lead analysts and workspace administrators can edit,
    conclude, reopen and retract. Every change is audited. ADR 0012, migration 0012_hunts.
- Hunting views (Analyze, Hunting), read-only over stored connection records, each row linking
  to its records:
  - Admin protocols: who used RDP, SSH, SMB, WinRM, RPC, VNC or Telnet on whom, with pairs not
    seen in the previous window of the same length marked new, sources that reached five or
    more hosts, and sources from outside addresses.
  - Edge exposure: internal hosts that answered outside sources, connections edge-type devices
    (routers, firewalls, VPN concentrators and similar) started to outside addresses, and
    internal hosts that reached their management ports.
  - Rare and periodic: outside destinations only one host contacted, and connections from one
    host to one destination at steady intervals, with the interval and a regularity figure
    labelled as a heuristic.
  - ATT&CK coverage: techniques the detection rules and hunting views look for, grouped by
    tactic, whether the workspace has the data each needs, and rule matches in the window.
  - ADR 0011. No new tables.
- Interface overhaul and themes:
  - Workspace sections moved from a row of tabs to a grouped side navigation (Map, Collect,
    Review, Analyze, Workspace), with a slimmer top bar showing the workspace name.
  - Ten color themes (Harbor, Graphite, Evergreen, Ember, Lagoon, Dusk, Sandstone, Glacier,
    Rosewood, High contrast), each with a light and a dark palette, and a mode switch for System,
    Light or Dark. Pick them from "Appearance" in the top bar or on the account page.
  - The choice is kept in the browser's local storage and applied before the page paints. It
    is not stored on the server or audited, because it changes only colors.
  - Every palette is checked in unit tests for WCAG AA contrast (body text at 7:1 or better).
  - Restyled tables, cards, forms, badges, page tabs and the map controls to follow the theme.
- Server role inference:
  - For each asset, a server score and ranked role candidates (web, database, domain
    controller, DNS, DHCP, file, mail, VoIP call control, time, proxy, printing, log collection,
    industrial/OT, remote administration) from the services it answered and how many clients used
    them, protocol records where it responded, and open ports from scans.
  - Every signal shows its client and record counts and links to evidence. Scores are labelled
    as inferred heuristics, not probabilities.
  - Suggested asset types wait on the Review tab; accepting sets the type as the analyst's
    decision and is audited, rejecting stops the same suggestion coming back.
  - Server role section on each asset panel, and ADR 0010.
- Baselines per device and for the whole network:
  - Each asset's panel shows "Accounts seen on this device": accounts named in Sysmon events
    from its computer names and Kerberos requests from its addresses, with counts, last seen and
    evidence. Built-in and computer accounts are listed separately. The panel says these are
    accounts seen in records, not logon sessions.
  - The same panel shows the device's part of the newest baseline: who it talked to, ports,
    services, hours, DNS, TLS, networks, processes that connected out, and the accounts that
    ran processes on it.
  - A network overview on each baseline: per kind of behaviour, how many subjects there are and
    the values most of them share.
- Network, country and TLS fingerprint facets for baselines:
  - ASN and country data loaded by the operator: place a MaxMind DB, IPtoASN TSV or DB-IP Lite
    CSV file in the read-only reference folder and load it from "ASN and country data"
    (system administrators). Nothing is shipped or downloaded. Loads, switches and deletes are
    audited; writes are limited to system administrators by database policy.
  - Facets for the networks (AS numbers) and registration countries each address talks to
    outside internal space, labelled as registration data rather than observed location.
  - JA3, JA3S and JA4 read from Zeek ssl.log when a sensor adds them, with facets per client
    and server. Other JA4+ methods are not read.
  - Comparisons skip facets a baseline did not record and flag a change of reference data.
- Detections for living-off-the-land and credential access activity:
  - Eleven fixed rules with ATT&CK technique ids: built-in Windows tools connecting out
    (T1105, T1218) or run with download and execution arguments (T1105, T1218, T1059.001,
    T1027); Office applications (T1204.002, T1566.001) and server processes (T1505.003) starting
    shells; LSASS memory access (T1003.001); SAM, SYSTEM and ntds.dit copies (T1003.002,
    T1003.003); directory replication from a non-DC (T1003.006); many RC4 service tickets from one
    client (T1558.003); netsh portproxy (T1090.001); SSH port forwarding (T1572, T1090); services
    and scheduled tasks created over the network (T1569.002, T1053.005, T1021.002).
  - Run on request over a window of up to 92 days as the requesting analyst. Every match links to
    its evidence and record and is labelled as inferred. Each rule says whether the workspace has
    the data it needs.
  - Matches can be marked as expected per host, per process name or both, with a reason and an
    optional expiry; the change is audited.
  - Process chains for any Sysmon process: ancestors as far as they were collected, children and
    everything the process did, from a match or from the Traffic tab. Gaps are stated.
  - Detections tab, and ADR 0009.
- Baseline engine:
  - Baselines learned from a training window: who each address talked to, outbound ports,
    services it answered on, hour-of-week activity, DNS names, TLS server names and versions,
    Kerberos services per account, computers per account, and processes that connected out per
    computer. Peer-group profiles come from the asset types in the inventory.
  - Computed by the worker as the requesting analyst and kept unchanged as a snapshot. Two
    snapshots can be compared.
  - Deviations: what a later window contains that the baseline does not, with counts, times and
    evidence links. Each is labelled as inferred, with the rule that listed it and an attention
    level; a port another member of the same peer group used in training is noted and ranked lower.
  - Analysts can mark a difference as expected with a reason and an optional expiry; rules are
    audited and can be shown or removed.
  - Baselines tab, and ADR 0008.
- Analyst notes on devices:
  - Any analyst can add notes to an asset from its panel. Each note shows who wrote it and when,
    and is labelled as an analyst assertion so it is never mistaken for observed or inferred data.
  - Editing keeps the earlier text as a numbered revision with who wrote it and who replaced it.
    Notes can be pinned to the top of the list.
  - Authors can edit and delete their own notes; lead analysts and workspace administrators can
    edit and delete any note; reviewers can read them.
  - Every create, edit, pin and delete writes an audit event with the text before and after.
    Deleting an asset records each of its notes in the audit trail first.
  - Notes move to the kept asset when duplicates are merged, and move back on undo.
  - `GET /workspaces/{id}/notes` searches note text across a workspace.
- Live ingestion from Zeek and Sysmon forwarders:
  - Live sources per workspace, each with its own token (stored as a hash, shown once,
    replaceable and revocable) and its own service account that cannot sign in.
  - `POST /api/v1/ingest` takes NDJSON or JSON array batches, plain or gzip, up to 8 MiB. Each
    batch is stored as evidence and parsed by the worker; an identical retry is not stored twice.
  - Sysmon parser for Winlogbeat, Fluent Bit, NXLog and Windows event JSON (including UTF-16
    PowerShell exports): process creation (1), network connections (3), process access (10),
    credential file writes (11), PortProxy and Run key changes (13) and DNS queries (22). Sysmon
    files can also be uploaded on the Evidence tab.
  - Endpoint events table and an Endpoint events view on the Traffic tab, with filters by event,
    computer and text, event details, and "everything this process did" by process GUID.
  - Zeek kerberos, dce_rpc, rdp and ssh logs, for uploads and live batches. JSON records wrapped
    in a `message` field and JSON array files are accepted.
  - Live sources tab with status, batch counts, parse failures, recent batches, and Vector and
    Fluent Bit config examples. The Traffic tab can be scoped to one live source.
  - A host already proposed by the same live source is not proposed again.
  - ADR 0007 on live ingestion.
- M4 part 2, entity resolution:
  - Merge candidates: assets that share a current identifier or a name, with the evidence for
    and against treating them as one, who recorded each value, a confidence level and a
    rationale. A pair that shares only an IP address is always low confidence and flagged.
  - "Not the same" decisions with a reason, which stop a pair from being proposed until reopened.
  - Manual merge with a required reason. Everything that pointed at the merged asset moves to
    the kept one; the kept asset's own values are not overwritten. Each merge is recorded and can
    be undone, restoring the merged asset with its original id.
  - Split: move chosen identifiers and observations off an asset onto a new one, also undoable.
  - Resolution tab with candidates, a manual merge form with an evidence preview, and the merge
    and split history; split section in the asset panel.
  - ADR 0006 on entity resolution.
- M4 part 1, historical imports and correlation:
  - Zeek log import: conn, dns, http, ssl, dhcp and smb logs in Zeek's TSV or JSON format, plain
    or gzip, detected by content. Records go into the same sessions and events tables as
    captures, and local hosts are proposed for review.
  - Flow CSV import with mapping profiles. Built-in profiles read Splunk CIM Network_Traffic
    fields, Zeek conn fields as Splunk keeps them, and common firewall column names. Analysts can
    map any CSV's columns and save the mapping for the workspace. Aggregated rows (a `count`
    column) are stored once with their count and time range.
  - Library of Splunk export queries matched to the built-in profiles, with copy buttons.
  - Evidence lineage: mark a file as derived from other evidence. Traffic counts leave out
    records from derived evidence once its parent is imported, and say how many were left out.
  - Time range filters on every Traffic view, the sources behind each count, and a comparison of
    two time windows (pairs new in B, not seen in B, and changed).
  - ADR 0005 on historical imports, lineage and window comparison.
- M3 packet capture reconstruction:
  - Packet analyzer container running unmodified Zeek 9.0.2, with no database access, evidence
    mounted read-only, and time and memory limits. The worker sends it a hash and reads back
    Zeek's logs.
  - pcap and pcapng uploads are detected and imported as sessions (conversations with byte and
    packet counts per direction) and DNS, HTTP, TLS, DHCP and SMB events. A failed or cut-off
    analysis stores nothing and can be retried.
  - Local addresses are proposed as host observations for review, with services only where the
    responder answered and MACs only where they map one to one with the address.
  - Traffic tab: capture summary, hosts, communications, sessions with filters, protocol events
    with search, a communications graph, and per-session packet references (capture hash, time
    window, tcpdump and Wireshark filters). Asset IP identifiers link to their traffic.
  - ADR 0004 on packet capture analysis. TShark is deferred.
- M2 evidence framework and file imports:
  - Write-once evidence store keyed by SHA-256, with uploader, time, description and source, and
    a database trigger that keeps content fields from changing. Downloads are attachments only.
  - Chunked uploads for large files (the web proxy buffers single requests), with progress in
    the UI.
  - Import jobs run by the worker as the uploading user, with status, counts, warnings, errors
    and retry. A file already imported is not imported again.
  - Nmap XML parser (hosts, addresses, hostnames, ports, services, OS guesses) and inventory CSV
    parser. Unsafe XML and truncated files are rejected whole.
  - Host and service observations kept apart from assets, with suggested matches. Analysts
    accept as new, link to an existing asset, or reject, one at a time or in bulk.
  - Accepted identifiers record the evidence they came from and the time they were seen; the
    asset panel lists the evidence and observed services for each asset.
  - ADR 0003 on evidence storage, jobs and observations.
- Fixed: after first-run setup the browser was sent back to the setup page by a cached answer.
- M1 manual mapping core:
  - Local accounts with Argon2id, one-time setup token for the first administrator, cookie
    sessions with CSRF protection, lockout, password change and admin reset.
  - Accounts page for system administrators and an account page for changing your password.
  - Workspaces with workspace admin, lead analyst, analyst and reviewer roles, enforced in the API and by Postgres row-level
    security. Investigations as a workspace-scoped record.
  - Assets with time-scoped identifiers (IP, MAC, hostname, FQDN, serial and others), segments
    (subnet, VLAN, DMZ, external), and relationships with direction, protocol, port, confidence
    and verification state. Each record shows its source; manual entries are analyst assertions.
  - Duplicate warnings on create and import. Nothing is merged automatically.
  - Editable network map: place assets and segments, drag, resize segments, connect assets to
    create relationships, undo and redo moves, several maps per workspace.
  - Asset table with search, filters, sorting and paging; workspace search across assets,
    segments and identifiers.
  - Inventory CSV import with a dry-run preview, and CSV export with formula-injection guarding.
  - Append-only audit log with before and after values, viewable per workspace and per record.
- The smoke test now creates the administrator from the setup token, signs in, creates a
  workspace and asset, and checks they and the audit trail survive a restart.
- M0 foundations: monorepo layout, Apache-2.0 license, project docs and ADRs.
- Backend image (FastAPI API, Celery worker, Alembic baseline migration) with liveness and
  readiness endpoints.
- Next.js web UI with a live service status page.
- Hardened Docker Compose core stack: Postgres 17, Valkey 9, migrations, API, worker, web.
- CI: lint, type checks, unit tests, license allowlist, CycloneDX SBOMs, Compose smoke test.

### Fixed
- Real Nmap XML files, which start with `<!DOCTYPE nmaprun>`, were refused by the importer as
  unsafe. A bare DOCTYPE is now accepted; entity declarations and external references are still
  refused.

