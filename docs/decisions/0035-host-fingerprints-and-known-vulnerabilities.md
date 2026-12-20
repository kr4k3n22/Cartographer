# ADR 0035: Deeper host fingerprints and known vulnerabilities by version

- Status: accepted for the host fingerprints PR (2026-12-20).

## Context

Device identification (ADR 0033) reads DHCP, DNS, mDNS, HTTP, TLS names, ports, banners, MAC
vendors and Sysmon. The user asked for more: JA4 hashes, a fuller MAC vendor list, open-port and
TTL fingerprinting, and a cross-reference from OS and software versions to known exploits. The
rules from ADR 0033 still hold. Inference is shown as inference with its evidence, the core runs
offline, reference data is loaded by the operator from the reference folder, and nothing
offensive is added. A list of CVEs for a host tells a defender what to patch. Cartographer does
not link to, describe or run exploit code.

## Decisions

**TCP SYN and SYN-ACK header values.** `apps/packets/tcp-syn.zeek` is Cartographer's own Zeek
script. It handles `connection_SYN_packet` and writes `tcp_syn.log` with the sender's TTL as
received, DF, window size, window scale, MSS, SACK and whether the timestamps option was set.
It logs one line per distinct host and header combination per hour. The packet analyzer loads
it for every imported capture. Sensors can load it too, and `tcp_syn` records arrive through
the same Zeek log and live ingest paths as stored protocol events. Tested with Zeek 9.0.2 on a
crafted capture that has a Windows-style SYN and a Linux-style SYN-ACK.

Rules in `device_rules.tcp_stack` round the TTL up to the likely starting value (64, 128 or
255). Hop counts over 30 are ignored. The rules are:

- 128 with window scale 8 and no timestamps: Windows (1.1). Any other 128: Windows (0.8).
- 64 with scale 7, timestamps and a Linux window size: Linux (0.9). This also supports Android
  and other Linux-based systems through the parent table.
- 64 with window 65535, scale 6 and timestamps: "BSD family" (0.8). macOS, iOS, tvOS, FreeBSD
  and PlayStation system software are now children of "BSD family", so this signal supports
  each of them without picking one.
- 255: network device (0.5).
- 64 with no other match: no claim, because TTL 64 alone covers too many systems.

Xbox system software is now a child of Windows. Privileged Nmap scans record `reason_ttl`, and
the parser keeps up to ten distinct reply TTLs as `reply_ttls`. Those feed the same rules at 0.8
of the weight. These weights are low because a NAT, proxy or tuned stack changes the values.

**JA4 from an operator file only.** JA4 (TLS client) is BSD-3-Clause and Zeek's `ja4` field is
already stored. JA4S, JA4H, JA4X, JA4T and the other JA4+ methods are under the FoxIO License
1.1. Cartographer does not read them. The public ja4db states no licence for its data, so no
list ships. If the operator has a list, they place `ja4db.json` (the ja4db export shape) or
`ja4.csv` (`ja4,application,os,device`) in the reference folder. `core/ja4.py` reads it again
whenever the file changes. Only the JA4 value, application, library, OS, device and verified
flag are read, as plain text. A match claims an OS only when every listed entry for that JA4
maps to the same OS. Verified entries get weight 0.6 and unverified ones 0.35. Many browsers
build the same JA4 on every system, and the note on the signal says so.

**More MAC vendor rules.** The IEEE registry from netaddr already names every MA-L and IAB
block. ADR 0033 only turned about 40 vendors into device classes. This change adds about 60 more
(NVIDIA, Valve, Meta, Garmin, ecobee, Wyze, Arlo, Ring, EZVIZ, Reolink, Axis, Bose, Sound
United, Yamaha, Panasonic AV, TP Vision, eero, iRobot, Roborock, Fortinet, Palo Alto, Juniper,
Aruba, Ruckus, AVM, Sagemcom, ARRIS, Lexmark, Xerox, Ricoh, Supermicro, Proxmox, OPPO, vivo,
Honor and others). Every pattern was checked against the organisation names as netaddr ships
them.

**CVE and KEV data loaded by the operator.** Migration 0027_vulnerabilities adds `vuln_sets`,
`vuln_cves`, `vuln_cpe_ranges` and `vuln_kev`. These are instance-wide reference data. Every
signed-in user can read them, and only system administrators can write them, enforced by RLS
like `ip_reference_sets`. A system administrator loads either file type from the reference
folder on the Reference data page:

- NVD CVE JSON 2.0 feeds (yearly, modified, recent) or saved NVD API 2.0 responses, `.json` or
  `.json.gz`. A streaming reader built on `json.JSONDecoder.raw_decode` reads one record at a
  time, so no new dependency is needed and a full yearly feed is never held in memory. Each CVE
  keeps its id, dates, English description, CVSS base score (4.0, 3.1, 3.0, then 2.0, primary
  first) and its vulnerable `a` and `o` CPE match criteria with version bounds. Rejected CVEs and
  hardware criteria are skipped. A criterion inside an AND configuration is marked conditional.
- The CISA Known Exploited Vulnerabilities catalog JSON (CC0-1.0). Each entry keeps its name,
  date added, due date, required action and known ransomware use.

When a CVE appears in more than one loaded NVD file, the criteria and text come from the file
loaded most recently, so the modified feed should be loaded last. Deleting a set removes its
rows. Loads and deletes are audited.

**Matching by version, computed on request.** `core/vulns.py` builds a software list for each
asset from:

- open scan services whose Nmap product maps to an NVD vendor and product (OpenSSH, Dropbear,
  Apache httpd and Tomcat, nginx, IIS, lighttpd, Samba, vsftpd, ProFTPD, Exim, Postfix, dnsmasq,
  BIND, MySQL, MariaDB, PostgreSQL, Redis, Jetty, MiniUPnP, Werkzeug, OpenSSL, CUPS, Grafana);
- Nmap service CPEs that include a version;
- Zeek SSH server banners (OpenSSH and Dropbear);
- an iOS or iPadOS version from device identification, labelled as inferred. Rejected
  identifications are not used.

Windows ("10 or 11"), Android (major version only), macOS (Safari reports a frozen version) and
OS CPEs with no minor version are not matched, because the result would be too broad to act on.

Version comparison treats numbers as numbers and ignores trailing zeros. Pre-release words
(`rc`, `beta`) sort before the release. Other letters sort after it, which fits OpenSSH's `p1`.
An exact criterion whose update is `*` covers updates of that version. An update of `-` means
the release with no update. A version string that contains a distribution marker (Ubuntu,
Debian, el8 and similar) is flagged with `backport_possible`.

Results are computed when they are read and are not stored. Matches sort with KEV entries
first, then unconditional matches, then by score. They are capped at 300 per asset. The API
serves `GET /workspaces/{id}/assets/{asset}/vulnerabilities` and
`GET /workspaces/{id}/vulnerabilities`, both for workspace members, and both answer 404 for an
asset in another workspace. The interface calls every result "matched by version" and says to
confirm it on the host. It shows the NVD notice ("This product uses the NVD API but is not
endorsed or certified by the NVD") wherever NVD data appears. It shows no links to exploit
code.

## Consequences

- An operator who wants CVE matching has to download the NVD feeds and the KEV catalog on a
  connected machine and copy them into the reference folder. The install guide describes this.
- Matches are leads to check. Backported fixes, edited banners, AND configurations that are not
  checked, and NVD's own range errors all produce false positives. Software with no version
  banner produces nothing. Results and documentation say both.
- `tcp_syn` events add a small number of protocol events per host and hour.

## Not done

- JA4S, JA4H and the other JA4+ methods (FoxIO licence).
- Matching hardware CPEs and firmware to device models.
- Matching Windows builds. Sysmon does not carry the build, and the user agent version is frozen.
- Storing results or alerting when new CVE data matches an asset. Results are computed on
  request.
