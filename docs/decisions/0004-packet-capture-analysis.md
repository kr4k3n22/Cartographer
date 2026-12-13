# ADR 0004: Packet capture analysis

- Status: accepted for M3 (2026-12-13)

## Context

M3 turns uploaded packet captures into sessions, protocol transactions and proposed hosts, with a
way back to the packets behind each session. The spec names Zeek and TShark. Captures come from
networks under investigation and must be treated as hostile input: malformed packets, huge files,
and protocol fields written by an attacker.

## Decisions

**Zeek, unmodified, in its own container.** The `cartographer-packets` service is the upstream
`zeek/zeek:9.0.2` image (BSD-3-Clause), pinned by digest, with a small standard-library HTTP
wrapper (`apps/packets/server.py`). It has no database credentials, mounts the evidence volume
read-only, sits on the internal backend network only, runs as UID 10001 with a read-only root
filesystem, no capabilities and a 4 GiB memory limit. Zeek's logs are written to a scratch volume
and deleted after each capture. One capture is analysed at a time, with a time limit
(`CARTOGRAPHER_ZEEK_TIMEOUT`, one hour by default).

**The worker asks, the analyzer answers.** The import job sends only the capture's SHA-256. The
analyzer checks the hash format, finds the file in the evidence store, runs
`zeek -C -r <file> LogAscii::use_json=T policy/protocols/conn/mac-logging` and streams back the
conn, dns, http, ssl, dhcp, smb_mapping, smb_files and weird records as JSON lines, ending with a
summary record. A stream without that summary fails the import, so a crash part-way never leaves
a partial import. All writes for one capture happen in one transaction.

**What is stored.** `conversations` holds one row per Zeek connection (endpoints, ports,
protocol, Zeek's service guess, byte and packet counts per direction, connection state, history,
MAC addresses). `protocol_events` holds DNS, HTTP, TLS, DHCP and SMB transactions with a short
summary and a capped set of fields. Both are workspace-scoped with row-level security. Every value
from Zeek is length-capped and shown as text; nothing is executed or rendered as HTML.

**Hosts are proposals.** Each address that Zeek treats as local (by default the private and
reserved ranges) becomes one host observation that goes through the same review queue as Nmap and
CSV imports. A service is proposed only when the responder answered: Zeek states SF, S1, S2, S3,
RSTO or RSTR, or a UDP reply. A MAC is proposed only when it maps one to one with the address in
that capture (a router's MAC appears with every address behind it), or when DHCP assigned the
address to it. Names from DNS answers are kept as context on the observation, not proposed as
identifiers, because a DNS answer says what a name resolved to, not what the host calls itself.

**Packet references, not packet copies.** Each session links to the original capture by evidence
id and SHA-256 and gives its time window plus a tcpdump (BPF) filter and a Wireshark display
filter built only from validated addresses and integer ports. Analysts open the original file in
their own tools. Carving packets out on the server is deferred.

**TShark deferred.** Zeek covers sessions and the protocols M3 needs. TShark (GPL-2.0) would add
per-packet detail and many more dissectors. When it is added it will run unmodified in its own
container like Zeek, with its source offer in the offline bundle. Until then the UI does not offer
per-packet views.

## Consequences

- Capture import needs the `cartographer-packets` container. If it is down, the job fails with a
  message naming the service and can be retried.
- The analyzer image adds about 700 MB to an offline install.
- Up to 5 million sessions and 5 million protocol events are stored per capture; the rest are
  counted and reported as a warning. Very large captures should be split before upload.
- Which addresses count as local is Zeek's default for now. A per-workspace setting is planned.
