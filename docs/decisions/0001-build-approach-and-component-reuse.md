# ADR 0001: Build approach and component reuse

- Status: accepted (2026-12-12)
- Full version with the repository comparison table: shared project document "ADR-0001: Build
  approach and component reuse for Cartographer".

## Decision

Build Cartographer as a new application (Python/FastAPI backend, Next.js frontend, PostgreSQL) and
reuse existing projects as libraries, as separate programs, as data formats, or as ideas. Do not
fork Scanopy or build on NetBox.

- Scanopy: AGPL-3.0 plus a CLA to Scanopy LLC; Rust and SvelteKit; merges sources into one host
  record with no per-field provenance.
- NetBox: Apache-2.0 but modeled on device and cable inventory; plugin API changed substantially in
  4.7. Kept as a possible import source.
- Malcolm / Security Onion: full sensor stacks; Cartographer reads their output instead.

## Reuse tiers

1. Linked libraries: permissive only (MPL-2.0 and reviewed LGPL allowed when unmodified, see ADR
   0002). Examples: React Flow, Cytoscape.js, ELK.js (EPL-2.0, unmodified), FastAPI, SQLAlchemy,
   `evtx` (pyevtx-rs), stix2.
2. Separate programs in their own containers: Zeek, TShark, Suricata, PostgreSQL, Valkey, optional
   Ollama and LiteLLM (MIT parts only).
3. Formats and datasets: Nmap XML, Zeek logs, Suricata EVE, Splunk exports, BloodHound JSON, STIX
   2.1, ATT&CK STIX bundles, draw.io XML, GraphML.
4. Ideas only, no code copied: Scanopy, NetBox, Timesketch, Arkime, BloodHound.

## Licensing decisions (approved by the project owner, 2026-12-12)

- Cartographer is Apache-2.0.
- Nmap (NPSL 0.95) treats software "designed specifically to execute" Nmap and parse its results
  as a derivative work. Cartographer images never contain Nmap. The opt-in scanner image is built on
  the operator's machine from distribution packages. Nmap XML import is unaffected. To be reviewed
  with counsel before any public release.

## Packet processors

Zeek, TShark and Suricata each run in a dedicated hardened container (no network, read-only root,
no capabilities, per-job limits) that pulls jobs from the queue. No container mounts the Docker
socket.
