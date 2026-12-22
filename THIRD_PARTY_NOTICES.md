# Third-party notices

Cartographer is licensed under Apache-2.0. It depends on the software below. A complete,
machine-readable list of every package and version is produced by CI as CycloneDX SBOMs
(`sbom-backend` and `sbom-web` build artifacts).

## Container images run as separate programs (not linked)

| Component | License | Notes |
| --- | --- | --- |
| PostgreSQL 17 (`postgres` image) | PostgreSQL License | Unmodified upstream image |
| Valkey 9 (`valkey/valkey` image) | BSD-3-Clause | Unmodified upstream image |
| Python 3.13 base image | PSF-2.0 (Python), plus Debian packages under their own licenses | |
| Zeek 9.0.2 (`zeek/zeek` image) | BSD-3-Clause, plus Debian packages under their own licenses | Unmodified upstream image; Cartographer adds only `apps/packets/server.py` |
| Node.js 22 base image | MIT (Node.js), plus Alpine packages under their own licenses | |

## Linked libraries with notable terms

| Package | License | How it is used |
| --- | --- | --- |
| psycopg, psycopg-binary | LGPL-3.0 | Unmodified PostgreSQL driver, loaded as a separate Python package that users can replace |
| @img/sharp-libvips-* | LGPL-3.0-or-later | Optional native image library installed by Next.js, unmodified |
| certifi, fqdn, pathspec | MPL-2.0 | Unmodified |
| maxminddb (includes libmaxminddb) | Apache-2.0 | Reads operator-supplied MMDB files; no database is shipped |
| geist (Geist Sans and Geist Mono fonts) | SIL OFL 1.1 | Font files bundled unmodified and served by the web app itself; no font is loaded from the network |

All other linked dependencies are under MIT, BSD, ISC, Apache-2.0 or similar permissive licenses,
as enforced by `scripts/check_licenses.py`.

defusedxml (PSF-2.0) parses imported XML with entity expansion and DTDs disabled.

PyYAML (MIT) reads Sigma rules with `safe_load` only, so YAML tags cannot construct objects.

## Reference data shown in the UI

MITRE ATT&CK technique IDs and names (Enterprise), used in detection rules and the ATT&CK
coverage view. (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation, under the ATT&CK terms of use. Only the IDs and names of the
techniques the rules and views refer to are included; the ATT&CK dataset is not bundled. An
operator can load MITRE's own STIX bundles from the reference folder; Cartographer keeps only
their tactic and technique IDs, names, parents and platforms, and shows the MITRE copyright
notice with the matrix. Navigator layer files exported by Cartographer follow MITRE's published
layer format.

## MAC address vendors (IEEE registry, via netaddr)

Device identification (ADR 0033) names the maker of a MAC address with the IEEE Registration
Authority's public MA-L (OUI) and IAB listings, as bundled in the netaddr package (BSD-3-Clause,
Copyright (c) 2008 David P. D. Moss and netaddr contributors). The listings are public
registration records published by the IEEE for looking up assignments; netaddr redistributes
them unmodified and Cartographer reads them as they ship. Operators can add newer IEEE CSV
exports (oui.csv, mam.csv, oui36.csv) to the reference folder. A vendor names who the address
block is registered to, and Cartographer shows it that way.

The rules that turn user agents, host names, DNS names, mDNS services, ports and banners into
device types are written for Cartographer from public product documentation. No third-party
fingerprint database (Fingerbank, Nmap's nmap-mac-prefixes or OS database, JA3/JA4 lists) is
copied or shipped. The vendor-to-device rules added in ADR 0037 match organisation names as
the IEEE lists them.

## JA4, NVD and CISA KEV data (ADR 0037)

JA4 (the TLS client fingerprint) is by FoxIO and is licensed BSD-3-Clause. Cartographer reads
the `ja4` value that sensor-side Zeek packages write. The other JA4+ methods (JA4S, JA4H, JA4X,
JA4T, JA4SSH and others) are under the FoxIO License 1.1 and are not read. No JA4 fingerprint
list ships with Cartographer. An operator may place one in the reference folder.

CVE data comes from the National Vulnerability Database feeds, which the operator loads from
the reference folder. This product uses the NVD API but is not endorsed or certified by the NVD.
Cartographer shows this notice wherever NVD data appears.

The CISA Known Exploited Vulnerabilities catalog is published by CISA under CC0-1.0. The
operator loads it from the reference folder.

`apps/packets/tcp-syn.zeek` was written for Cartographer. No p0f, Nmap or Satori signature
database is copied or shipped. The TCP rules in `core/device_rules.py` use widely documented
operating system defaults (initial TTL, window size and window scale).

## Sigma rules

Cartographer reads rules in the Sigma format (the specification is published by the Sigma
project) with its own parser; no Sigma library is linked and no rules are shipped. Rules from the
public SigmaHQ repository are under the Detection Rule License 1.1, which asks that the author and
source be kept when a rule is used; Cartographer stores each rule's text as written, including
its author and references, and shows them with the rule.

## BloodHound collector files

Cartographer reads the JSON files that BloodHound collectors (SharpHound) write, with its own
parser. No BloodHound code is linked or shipped, and Cartographer does not collect directory
data itself.

## Nmap (optional scanner, built by the operator)

The optional `cartographer-scanner` image installs Nmap from the Ubuntu package when the operator
builds it. Nmap is distributed under the Nmap Public Source License (NPSL 0.95) by the Nmap
Project and Ubuntu; this project does not distribute Nmap or publish that image. Cartographer
runs Nmap as a separate program and reads its XML output.

## Ollama (optional local model server, built by the operator)

The optional `cartographer-ollama` image (Compose profile `ollama`) is built locally from the
upstream `ollama/ollama` image (MIT, Ollama), adding only a non-root user and a model folder.
This project does not publish that image. Models pulled into it come under their own licences,
which the operator accepts when pulling them. Cartographer talks to it over HTTP through the AI
relay and links none of its code.

## Planned components (later milestones)

TShark/Wireshark (GPL-2.0, separate container, source offer in the offline
bundle), Suricata (GPL-2.0, separate container), MITRE ATT&CK data (MITRE terms of use; copyright
notice reproduced with the dataset).
