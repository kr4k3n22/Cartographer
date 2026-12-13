# ADR 0014: Authorized active discovery

- Status: accepted for the M5 PR (2026-12-13).

## Context

Cartographer has so far only read evidence that someone else collected. M5 adds the option to
scan, which is the first feature that sends packets to other people's systems. It has to be
impossible to scan by accident, outside what was approved, or without a record of who asked and
on what authority. The project also must not redistribute Nmap (NPSL 0.95, ADR 0001), and must
stay free of offensive features (no exploitation, credential attacks, evasion or destructive
scans).

## Decisions

**Off by default, in four layers.** A scan runs only when all of these agree:

1. The operator sets `CARTOGRAPHER_DISCOVERY_ENABLED=true` for the API and worker.
2. The operator builds and starts the scanner (Compose profile `discovery`) with the ranges it
   may reach in `CARTOGRAPHER_SCANNER_ALLOWED`. Empty means it refuses everything.
3. A workspace administrator lists the ranges that may be scanned in that workspace, plus
   never-scan ranges that are left out of every job.
4. The analyst has an editing role and has been granted "Can scan" by a workspace
   administrator (`workspace_memberships.can_scan`, default false; reviewers cannot have it). They
   give an authorization reference (ticket, engagement letter) and confirm they are authorized.

The API checks 3 and 4, then asks the scanner for its limits and checks 2 before queuing, so a
refusal is explained at once. The scanner checks 2 again on every job and does not trust the API.

**The scanner is built by the operator and never published.** `apps/scanner` installs Nmap from
the Ubuntu 24.04 package at build time. CI does not build it (it is outside the default Compose
profile). The wrapper is standard-library Python: it holds no credentials and builds Nmap's
argument list from a fixed table of profiles. It never uses a shell, never accepts hostnames,
script names or extra flags from the caller, and caps addresses, packet rate and run time.

**Profiles.** Host discovery (`-sn`), inventory (top 100 TCP ports), TCP ports (connect scan of
listed ports), service versions (`-sV --version-light`), and UDP ports and OS fingerprint (both
need raw sockets). All TCP profiles are connect scans, so the container runs as a normal user
with `cap_drop: ALL`. `-sV` runs Nmap's version-category probes, which only read banners and
responses. No other NSE scripts are run. The raw-socket profiles show as unavailable unless an
operator deliberately gives the container `NET_RAW`, which our hardening does not do.

**Results are evidence.** The worker runs the job as the analyst who asked for it (row-level
security applies), then hands Nmap's XML to the API with a one-time token. The worker cannot
write evidence because its evidence mount is read-only. The API stores the XML write-once by
SHA-256, names the job and authorization in the source description, and parses it with the
existing Nmap importer. Hosts go to Review as observations; nothing changes the inventory until
an analyst accepts it. The token's hash is checked by a `SECURITY DEFINER` lookup that only
matches a running job, and it is cleared when the result arrives.

**Network.** The scanner is the only service besides the web front end that has a route out of
the internal backend network, on its own `scan` bridge network. Operators who need to scan a LAN
the Docker host can reach use that network's NAT, or attach the scanner to a macvlan network
they create.

**Audit.** Adding and removing ranges, granting and removing scanning, requesting, cancelling
and the arrival of each result are audit events. The job row keeps targets, exclusions, ports,
rate, timeout, address count, the authorization text, who asked, the Nmap version and the
resulting evidence.

**Nmap's own DOCTYPE.** Real Nmap XML starts with `<!DOCTYPE nmaprun>`, which the importer
refused (DTDs were forbidden). A bare DOCTYPE is now allowed. Entity declarations and external
references are still refused, so billion-laughs and XXE files are still rejected. This also fixes
uploads of real Nmap files.

## Consequences and limitations

- Targets are IP addresses and CIDR ranges only. Hostnames are refused so a name cannot resolve
  somewhere unexpected.
- No schedules or recurring scans yet. Each scan is requested by a person.
- One scan runs at a time by default (`CARTOGRAPHER_SCANNER_JOBS`). Others wait in the queue for
  up to two hours, then fail with a message.
- Cancelling stops Nmap through the scanner. A scan that finished just before the cancel still
  stores its result.
- Removing a range does not touch jobs already queued; cancel them if they must not run.
- UDP and OS fingerprinting are unavailable with the default hardening.
