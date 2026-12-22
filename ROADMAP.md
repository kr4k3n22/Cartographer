# Roadmap

The full roadmap with scope and exit criteria for each milestone is kept as a shared document;
this file tracks progress.

| Milestone | Scope | Exit gate | State |
| --- | --- | --- | --- |
| M0 Foundations | Repo, CI, Compose core stack, ADRs, threat model, ERD | Stack starts healthy with no egress; design docs approved | In progress |
| M1 Manual mapping core | Auth, workspaces, assets, relationships, editable map, search, CSV, audit | Map survives restart; isolation tests pass | Merged |
| M2 Evidence framework and file imports | Evidence store, jobs, parser framework, CSV and Nmap XML | Idempotent re-import; attribute provenance | Merged |
| M3 Packet capture reconstruction | Zeek and TShark containers, sessions, packet references | Demo steps 3 to 5 | Merged (Zeek only; TShark deferred, ADR 0004) |
| M4 Historical imports and correlation | SPL/Zeek libraries, mapping profiles, entity resolution | Demo steps 6 and 10 | Merged: Zeek logs, flow CSV, SPL templates, lineage and window comparison (ADR 0005), and entity resolution (ADR 0006) |
| Live ingestion (between M4 and M5) | Zeek and Sysmon forwarders push batches; endpoint events | Batches stored as evidence, isolated per workspace | Merged (ADR 0007) |
| Device notes | Analyst notes on assets with author, history and audit | Notes isolated per workspace, follow merges | Merged |
| Baseline engine | Per-host and peer-group profiles, time patterns, drift, tuning, snapshots | Deviations link to evidence and are labelled as inference | Merged (ADR 0008), including ASN and country from an operator-loaded database and JA3 and JA4 facets |
| Detections | LOLBin, process chain, credential access, proxy and tunnel rules with ATT&CK ids; process chains; tuning | Matches link to records and are labelled as inference | Merged (ADR 0009) |
| Next, before M5 | Interface overhaul with dark/light mode and 10 themes (done); hunting views for admin protocols, edge devices, rare/periodic and ATT&CK coverage (done); hunt notebooks; display time zones (ADR 0013) | See the shared roadmap document | Merged |
| Interface refresh and map overlays | New shell and command palette (ADR 0016); drawing layer, adversary paths, observed traffic over time (ADR 0017); automatic layouts, filters, Purdue view and segment folding (ADR 0019); shareable views in the URL (ADR 0020) | Overlays isolated per workspace, labelled as assertions or observations | Merged |
| M5 Authorized active discovery | Opt-in scanner (locally built Nmap image), scope enforcement | Out-of-scope targets refused | Merged (ADR 0014) |
| M6 Evidence-grounded AI | Local gateway, explanations, citation validation | Demo step 9; core works with AI off | Merged: the gateway and command-line explanations (ADR 0015), blast radius and cited explanations of a map selection (ADR 0024), and map structure suggestions (ADR 0034). Explaining what a connection is for comes next |
| M7 Investigations core | Findings, hypotheses, ATT&CK, timeline, reports | Demo steps 11 and 12 | Merged: findings, hypotheses and indicators (ADR 0018), the investigation graph (ADR 0021), the ATT&CK matrix (ADR 0022), the workspace overview (ADR 0023) and reports (ADR 0027) |
| M8 Release hardening, 1.0 | Offline bundle, backup and restore, security tests, benchmarks | All 13 demo steps offline | Offline bundle and backup and restore merged (ADR 0028). Security tests and benchmarks come next |
