# Installing Cartographer

This guide takes you from an empty host to a working Cartographer, then through each optional
part: packet captures, active scanning with Nmap, ASN and country data, TLS fingerprints
(JA3/JA4), live Zeek and Sysmon feeds, and optional AI features. It ends with upgrades, backups
and troubleshooting.
[deployment.md](deployment.md) is the shorter operations reference. The example configs
mentioned here are in [docs/examples](examples/).

Everything runs in Docker containers on one host. The core needs no internet access once the
images are built, and it never sends data anywhere.

## Contents

1. [What you need](#1-what-you-need)
2. [Get the code and build the images](#2-get-the-code-and-build-the-images)
3. [Configure `.env`](#3-configure-env)
4. [Start it and create the administrator](#4-start-it-and-create-the-administrator)
5. [First steps in the app](#5-first-steps-in-the-app)
6. [Serve it over HTTPS](#6-serve-it-over-https)
7. [Packet captures (Zeek)](#7-packet-captures-zeek)
8. [Active discovery with Nmap](#8-active-discovery-with-nmap)
9. [ASN and country data](#9-asn-and-country-data)
10. [TLS fingerprints (JA3 and JA4)](#10-tls-fingerprints-ja3-and-ja4)
11. [Live feeds: Zeek sensors](#11-live-feeds-zeek-sensors)
12. [Live feeds: Sysmon](#12-live-feeds-sysmon)
13. [AI features (optional)](#13-ai-features-optional)
14. [Upgrades and database migrations](#14-upgrades-and-database-migrations)
15. [Backups and restore](#15-backups-and-restore)
16. [Troubleshooting](#16-troubleshooting)
17. [Removing Cartographer](#17-removing-cartographer)

## 1. What you need

**Host.** A 64-bit Linux machine, or Windows or macOS with Docker Desktop. Linux is what we test
on.

| | Minimum | Comfortable |
| --- | --- | --- |
| CPU | 2 cores | 4 or more |
| Memory | 4 GB | 8 GB or more (Zeek and baselines use the most) |
| Disk | 20 GB | Enough for your evidence: every uploaded file and live batch is kept |

**Software.**

- Docker Engine 24 or later with the Compose v2 plugin (`docker compose version` should print
  v2.x). Docker Desktop includes both.
- Git, to fetch the code.
- `openssl` or any other way to generate random passwords.

Nothing else is installed on the host. Postgres, the job queue, Zeek and the rest run in
containers.

**Network.**

- To build the images, the host needs to reach Docker Hub, PyPI and npm once. After that the
  stack runs with no internet access. To install on a host with no internet at all, build on a
  connected machine and copy the images over with `docker save` and `docker load`.
- Only the web container publishes a port: 8080 on 127.0.0.1 by default.
- Forwarders on other machines need to reach that port, or your HTTPS proxy in front of it.

## 2. Get the code and build the images

```sh
git clone https://github.com/kr4k3n22/Cartographer.git cartographer
cd cartographer
docker compose build
```

The build takes a few minutes the first time. It produces `cartographer-backend:dev`,
`cartographer-web:dev` and `cartographer-packets:dev`. The optional Nmap scanner image is not
built here; see [section 8](#8-active-discovery-with-nmap).

**Behind a proxy that inspects TLS.** Builds fail with certificate errors when a corporate proxy
re-signs HTTPS. Pass the proxy's CA certificate as a build secret. It is used during the build
and not copied into the image:

```sh
docker build --secret id=build_ca,src=/path/to/proxy-ca.pem -t cartographer-backend:dev apps/api
docker build --secret id=build_ca,src=/path/to/proxy-ca.pem -t cartographer-web:dev apps/web
docker build -t cartographer-packets:dev apps/packets
```

**Pinning a version.** The images are tagged `dev` unless you set `CARTOGRAPHER_VERSION`, for
example `CARTOGRAPHER_VERSION=2026.12 docker compose build`. Use the same value in `.env` so
Compose starts the images you built.

### Offline installation (no internet on the target host)

On a connected build machine, build the images as above and make a bundle:

```sh
CARTOGRAPHER_VERSION=2026.12 docker compose build
CARTOGRAPHER_VERSION=2026.12 scripts/offline-bundle.sh dist      # add --with-ai for the AI images
```

This writes `dist/cartographer-2026.12-offline.tar` and a `.sha256` file next to it. The bundle
holds every image the stack runs (saved with `docker save`), the compose file, docs and
scripts, a `SHA256SUMS` file for its contents, and `BUNDLE.txt` listing the image ids. It does
not hold the Nmap scanner image, which you build yourself ([section 8](#8-active-discovery-with-nmap);
its source is in the bundle), or any AI models.

Carry both files to the target host, then:

```sh
sha256sum -c cartographer-2026.12-offline.tar.sha256
tar xf cartographer-2026.12-offline.tar
cd cartographer-2026.12-offline
scripts/offline-install.sh          # checks every file, loads the images, writes .env
docker compose up -d
```

`offline-install.sh` writes `.env` with new random database and queue passwords if there is
none, and sets `COMPOSE_FILE=docker-compose.yml:compose.offline.yml`. That override tells
Compose to use the loaded images only and never to build or pull them. Continue with
[section 3](#3-configure-env) to review the other settings. To upgrade, unpack the newer bundle
in a new folder, copy `.env` and `reference/` across, take a backup, run `offline-install.sh`,
and start the stack from the new folder.

## 3. Configure `.env`

```sh
scripts/init-env.sh
```

This copies `.env.example` to `.env` (if there is no `.env` yet), makes it readable only by you,
and fills in `CARTOGRAPHER_DB_PASSWORD` and `CARTOGRAPHER_QUEUE_PASSWORD` with random 32-character
values. A password that is already set is left alone, because the database keeps the password from
its first start. There are no default passwords; if you write `.env` yourself, Compose refuses to
start until both are set.

| Variable | Default | What it does |
| --- | --- | --- |
| `CARTOGRAPHER_DB_PASSWORD` | required | Postgres password. Set it before the first start. Changing it later means changing it inside Postgres too. |
| `CARTOGRAPHER_QUEUE_PASSWORD` | required | Password for the job queue (Valkey). |
| `CARTOGRAPHER_BIND_ADDRESS` | `127.0.0.1` | Interface the web UI listens on. The default only answers on the server itself. Set the server's LAN address to open it from other machines, and put an HTTPS proxy in front before others use it ([section 6](#6-serve-it-over-https)). |
| `CARTOGRAPHER_HTTP_PORT` | `8080` | Port the web UI listens on. |
| `CARTOGRAPHER_ENVIRONMENT` | `production` | `development` shows the interactive API docs. Use it only on a workstation. |
| `CARTOGRAPHER_COOKIE_SECURE` | `false` | Set `true` once users reach Cartographer over HTTPS. |
| `CARTOGRAPHER_REFERENCE_PATH` | `./reference` | Host folder for ASN and country databases ([section 9](#9-asn-and-country-data)). Mounted read-only. |
| `CARTOGRAPHER_VERSION` | `dev` | Image tag to run. |
| `CARTOGRAPHER_ZEEK_TIMEOUT` | `3600` | Seconds Zeek may spend on one capture. |
| `CARTOGRAPHER_DISCOVERY_ENABLED` | `false` | Turns active scanning on ([section 8](#8-active-discovery-with-nmap)). |
| `CARTOGRAPHER_SCANNER_ALLOWED` | empty | Ranges the scanner may ever reach, such as `10.20.0.0/16,10.30.1.0/24`. Empty refuses every target. |
| `CARTOGRAPHER_SCANNER_MAX_ADDRESSES` | `4096` | Most addresses in one scan. |
| `CARTOGRAPHER_SCANNER_MAX_RATE` | `300` | Most packets per second for one scan. |
| `CARTOGRAPHER_SCANNER_MAX_SECONDS` | `7200` | Longest a single scan may run. |
| `CARTOGRAPHER_AI_ENABLED` | `false` | Turns AI features on ([section 13](#13-ai-features-optional)). |
| `CARTOGRAPHER_AI_ALLOWED_URLS` | empty | OpenAI-compatible base URLs the AI relay may call. Empty refuses everything. |
| `CARTOGRAPHER_AI_ALLOW_REMOTE` | `false` | Lets the relay call providers with public addresses. |
| `CARTOGRAPHER_AI_API_KEY` | empty | The provider's API key. Kept by the relay only and sent only over HTTPS. |
| `CARTOGRAPHER_AI_TIMEOUT` | `300` | Seconds to wait for one model answer. |
| `CARTOGRAPHER_OLLAMA_VERSION` | `0.40.22` | Upstream Ollama image the optional `ollama` profile builds from. |

Keep `.env` readable only by the account that runs Docker (`chmod 600 .env`). It holds the
database and queue passwords, and the AI provider's API key if you use one.

## 4. Start it and create the administrator

```sh
docker compose up -d
docker compose ps
```

Containers start in order. Postgres and the queue come up first. Then `cartographer-migrate` sets
up the database and exits. After that the API and worker start, and the web UI starts last. All
of them should show `healthy` within a minute or two, except `cartographer-migrate`, which shows
`exited (0)`.

The first start prints a one-time setup token. It is valid for 24 hours and works once:

```sh
docker compose logs cartographer-migrate | grep "setup token"
```

Open `http://127.0.0.1:8080`. With no administrator yet, the page asks for the token, a username,
a display name and a password of at least 12 characters. That account is the system
administrator.

If the token expired before you used it, run this to print a new one:

```sh
docker compose run --rm cartographer-migrate
```

## 5. First steps in the app

1. **Accounts.** In the top bar, choose Accounts to create an account for each person. Accounts
   are local to Cartographer. There is no single sign-on yet.
2. **A workspace.** Create a workspace for each network or engagement. Data never crosses
   between workspaces, and the database enforces that.
3. **Members and roles.** On the workspace's Members page, add people with one of these roles:
   - Workspace admin: manages members, live sources and scan ranges.
   - Lead analyst or analyst: edits data.
   - Reviewer: read only.

   "Can scan" is a separate grant ([section 8](#8-active-discovery-with-nmap)).
4. **Time zone.** Each person picks the zone times are shown in from the "Time zone" button in
   the top bar. The default is the browser's zone. It is saved on the account, so it follows
   them to other browsers. Data is always stored in UTC.
5. **Appearance.** Ten color themes and light, dark or system mode, saved per browser.

From here you can upload evidence (Nmap XML, inventory CSV, packet captures, Zeek logs, flow
CSV exports) on the Evidence page. By default each import builds the workspace's "Network map"
on its own: new hosts are added and placed inside a segment box (an inferred /24 or /64 when you
have not recorded the real segment), gateways are inferred where the records carry MAC addresses,
and observed connections are drawn. Hosts that only match an existing asset by IP address or name
wait on Review. A workspace admin can turn automatic building off on the Evidence page, and then
every parsed host waits on Review until an analyst accepts it. See ADR 0032 for the rules.

## 6. Serve it over HTTPS

### Reaching it from another machine

By default the web UI only listens on `127.0.0.1`, so it opens on the server itself
(`curl http://127.0.0.1:8080/healthz`) but not from other machines. Browsing to
`http://<server-address>:8080` from a laptop then fails with "connection refused" or times out.
This is on purpose: nothing is exposed until you choose to.

For a quick look from a trusted LAN, bind it to the server's LAN address in `.env` and recreate
the web container:

```sh
CARTOGRAPHER_BIND_ADDRESS=192.168.0.114   # the server's own LAN address
```

```sh
docker compose up -d
```

Prefer the LAN address over `0.0.0.0`, which also listens on every other interface (VPNs, a
second NIC, Docker's bridges). Docker publishes ports with its own firewall rules, which are
applied ahead of `ufw`, so `ufw` does not block a published port. Use the bind address, or an
upstream firewall, to decide who can reach it. Over plain HTTP the session cookie and every live
source token cross the network unencrypted, so use HTTPS as below before anyone else signs in or
any forwarder sends logs.

If it still does not open, run these on the server:

```sh
docker compose ps                                  # cartographer-web should be "healthy"
ss -tlnp | grep 8080                               # shows the address it listens on
curl -sS http://127.0.0.1:8080/healthz             # works on the server itself?
curl -sS http://192.168.0.114:8080/healthz         # works on the LAN address?
sudo ufw status; sudo iptables -L DOCKER-USER -n   # any rules of your own in the way?
```

If the port is taken by something else, change `CARTOGRAPHER_HTTP_PORT` instead.

### HTTPS with a reverse proxy

Anyone else who uses Cartographer, and any forwarder that sends logs to it, should reach it over
HTTPS. Live source tokens travel with every batch. Keep Cartographer listening on 127.0.0.1 and
put a reverse proxy you already trust in front of it. An nginx example:

```nginx
server {
    listen 443 ssl;
    server_name cartographer.example.internal;
    ssl_certificate     /etc/ssl/cartographer.crt;
    ssl_certificate_key /etc/ssl/cartographer.key;

    # Uploads arrive in 4 MiB chunks and live batches are at most 8 MiB.
    client_max_body_size 16m;
    proxy_read_timeout 300s;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Then set `CARTOGRAPHER_COOKIE_SECURE=true` in `.env` and run `docker compose up -d` again.

## 7. Packet captures (Zeek)

Nothing to install: the `cartographer-packets` container runs unmodified Zeek and starts with the
rest of the stack.

- Upload `.pcap` or `.pcapng` files on the Evidence page. Large files are sent in chunks, so
  multi-gigabyte captures work.
- Zeek reconstructs sessions, DNS, HTTP, TLS, DHCP, SMB, Kerberos, DCE-RPC, RDP and SSH. You see
  them on the Traffic page, and hosts are added to the Network map (or go to Review when
  automatic map building is off). Captures carry MAC addresses, so gateways can be inferred.
- One capture is analysed at a time. A capture that takes longer than
  `CARTOGRAPHER_ZEEK_TIMEOUT` (one hour by default) fails with a message.
- The bundled Zeek does not add JA3 or JA4 fingerprints. For those, see
  [section 10](#10-tls-fingerprints-ja3-and-ja4).

## 8. Active discovery with Nmap

Scanning is off by default. It sends packets to other systems, so it takes several deliberate
steps, and every scan is recorded with who asked and on what authority.

### 8.1 Build the scanner image yourself

The project does not publish an image with Nmap in it, because Nmap's licence (NPSL) does not fit
how we distribute Cartographer. You build the image on your host instead. It installs Nmap from
Ubuntu's own package:

```sh
docker compose --profile discovery build cartographer-scanner
```

This makes `cartographer-scanner:local` (Nmap 7.94 at the time of writing). Rebuild it now and
then to pick up Ubuntu's security updates.

### 8.2 Turn it on and say what it may reach

In `.env`:

```sh
CARTOGRAPHER_DISCOVERY_ENABLED=true
# Every range the scanner may ever touch. Anything else is refused, whatever the app asks.
CARTOGRAPHER_SCANNER_ALLOWED=10.20.0.0/16,10.30.1.0/24
```

Then start the stack with the `discovery` profile:

```sh
docker compose --profile discovery up -d
```

Always include `--profile discovery` when you run `up` while scanning is on. Without it, the
scanner is left out.

### 8.3 Authorize ranges and people in the workspace

1. A workspace admin opens Collect, then Discovery, and adds the ranges that may be scanned in
   this workspace. Add "never scan" ranges for anything fragile, such as PLCs, safety systems or
   a gateway. Those addresses are left out of every scan.
2. On Members, the admin ticks "Can scan" for each person allowed to scan. Reviewers cannot have
   it.
3. That person opens Discovery, picks a profile, enters targets (IP addresses or CIDR ranges;
   hostnames are refused), gives an authorization reference such as a change ticket, and
   confirms they are authorized.

The results are stored as evidence and parsed like an uploaded Nmap file, so hosts are placed on
the Network map in their segment (or go to Review when automatic map building is off). A scan
alone gives no connections and no gateway: it runs behind Docker's NAT, so it sees no MAC
addresses, and the profiles do not run traceroute. Upload a capture or Zeek conn.log of the same
network to get edges and gateways.

### 8.4 What the profiles do

| Profile | Nmap options | Needs |
| --- | --- | --- |
| Host discovery | `-sn` | nothing extra |
| Inventory | `-sT --top-ports 100` | nothing extra |
| TCP ports | `-sT -p <your list>` | a port list |
| Service versions | `-sT -sV --version-light` | nothing extra |
| UDP ports | `-sU -p <your list>` | raw sockets |
| OS fingerprint | `-sT -O --osscan-limit` | raw sockets |

Every scan also gets `--max-rate`, `--max-retries 2`, `--host-timeout` and your exclusions. No
other scripts or options can be passed. UDP and OS fingerprinting need raw sockets, which the
hardened container does not have, so they show as unavailable. We recommend leaving it that way.

### 8.5 How the scanner reaches your network

The scanner sits on its own Docker network, `scan`, and reaches whatever the Docker host can reach
through Docker's NAT. Targets see the host's address as the source. To scan from an address of
its own on a specific LAN, create a macvlan network and attach the scanner to it in a
`docker-compose.override.yml`.

### 8.6 Turning it off

Set `CARTOGRAPHER_DISCOVERY_ENABLED=false`, run `docker compose up -d`, and stop the scanner:

```sh
docker compose --profile discovery stop cartographer-scanner
```

Earlier scan results stay as evidence.

## 9. ASN and country data

Baselines can note which network (AS number) and country an outside address is registered to.
Cartographer ships no such database and never downloads one. You download a file, put it in the
reference folder, and load it.

**Pick a source.** You are responsible for following the file's licence.

| Source | File to use | Licence | Notes |
| --- | --- | --- | --- |
| MaxMind GeoLite2 | `GeoLite2-ASN.mmdb`, `GeoLite2-Country.mmdb` | GeoLite2 EULA | Needs a free MaxMind account; download from the account portal. |
| DB-IP Lite | `dbip-asn-lite-YYYY-MM.mmdb`, `dbip-country-lite-YYYY-MM.mmdb`, or the `.csv.gz` versions | CC BY 4.0 (attribution required) | From db-ip.com. Unzip `.mmdb.gz` with `gunzip`; the `.csv.gz` files can stay compressed. |
| IPtoASN | `ip2asn-v4.tsv.gz` or `ip2asn-combined.tsv.gz` | see iptoasn.com | AS number, country and AS name in one file. |

**Load it.**

```sh
mkdir -p reference
cp ~/Downloads/GeoLite2-ASN.mmdb reference/
chmod 755 reference && chmod 644 reference/*
```

1. In the app, a system administrator opens "ASN and country data" in the top bar and presses
   Load next to the file. The worker copies the networks into the database. A large file takes a
   few minutes.
2. Rebuild any baselines you want to carry the new facets. Baselines built before the load leave
   networks and countries out.

To update, add the newer file, load it, and delete the old one on the same page.

The folder is mounted read-only, and nothing in Cartographer writes to it. A lookup tells you who
the address space is registered to, not who used it.

### ATT&CK data (same folder)

The ATT&CK matrix works without any download, but then it only lists the techniques
Cartographer's rules refer to. For the full matrix, download MITRE's STIX 2.1 bundles from the
`mitre-attack/attack-stix-data` repository on GitHub (`enterprise-attack/enterprise-attack.json`
and, for OT networks, `ics-attack/ics-attack.json`), copy them into the same reference folder, and
press Load next to each under "ATT&CK data" on the same admin page. Loading takes a second or
two. Only tactic and technique IDs, names, sub-technique parents and platforms are kept. Use of
the data falls under MITRE's ATT&CK terms of use. To update, load the newer file; it becomes
active and the older set is switched off but kept until you delete it.

### Vulnerability data: NVD and CISA KEV (same folder)

The Vulnerabilities page and the asset panel compare the software versions Cartographer has
recorded with CVE data you load. Version scan banners and CPEs, Zeek SSH banners and an
identified iOS version all count. Cartographer downloads nothing. On a machine with internet
access:

1. Download the NVD CVE JSON 2.0 feeds from nvd.nist.gov (Vulnerabilities, Data Feeds):
   `nvdcve-2.0-YYYY.json.gz` for each year you care about, plus
   `nvdcve-2.0-modified.json.gz`. NVD data is a US government public service. Cartographer shows
   NVD's notice next to it.
2. Download the CISA KEV catalog `known_exploited_vulnerabilities.json` from cisa.gov or the
   `cisagov/kev-data` repository on GitHub. It is CC0.
3. Copy the files into the reference folder. Leave the `.gz` files compressed.
4. Under "Vulnerability data" on the reference admin page, press Load next to each file. Load
   the yearly feeds first, the modified feed next, and the KEV catalog last. When a CVE is in
   more than one feed, the most recently loaded file wins. The page shows the status while a
   file loads.

To update, load the newer files and delete the old sets on the same page.

A match means the recorded version is listed as affected. It does not confirm the host is
vulnerable. Linux distributions backport fixes without changing the upstream version, and
Cartographer flags banners that look like distribution packages. Some CVEs only apply with
another product or platform present, and those are marked. Confirm on the host before you
treat a match as a finding.

### Device fingerprint files (same folder, optional)

Device identification reads these if they are present. No load step is needed, and a changed
file is picked up on the next run:

- `oui.csv`, `mam.csv`, `oui36.csv`: newer IEEE MAC registry exports from
  standards-oui.ieee.org. They take precedence over the copy bundled with netaddr.
- `ja4db.json` (the ja4db export) or `ja4.csv` (columns `ja4,application,os,device`): JA4 TLS
  client fingerprints mapped to software and systems. None ships with Cartographer, because the
  public ja4db does not state a licence for its data. Use a list you have the right to use. Only
  the JA4 field is read. JA4S, JA4H and the other JA4+ methods are ignored.

## 10. TLS fingerprints (JA3 and JA4)

Cartographer reads these fields from Zeek's `ssl.log`:

- `ja3`, a client fingerprint (Salesforce JA3, BSD-3-Clause).
- `ja3s`, a server fingerprint (Salesforce JA3, BSD-3-Clause).
- `ja4`, a client fingerprint (FoxIO JA4, BSD-3-Clause).

Baselines then track which fingerprints each client and server normally uses. The other JA4+
methods (JA4S, JA4H, JA4X, JA4SSH and so on) are under FoxIO's own licence, and Cartographer
ignores them.

Zeek does not produce these fields by itself; packages on your Zeek sensor add them. The Zeek in
`cartographer-packets`, which analyses uploaded captures, has no packages, so uploaded captures
have no fingerprints. Install the packages on a sensor that sends logs to Cartographer
([section 11](#11-live-feeds-zeek-sensors)), or run Zeek with them yourself and upload the logs.

**JA3** is a script-only package, so it needs nothing beyond `zkg`:

```sh
zkg autoconfig            # once, if zkg has never been set up on this sensor
zkg install zeek/salesforce/ja3
```

Make sure `local.zeek` has `@load packages`, then restart Zeek (`zeekctl deploy`). `ssl.log`
gains `ja3`, and `ja3s` on handshakes where the server answered.

**JA4** is a compiled plugin. The sensor needs CMake, a C++ compiler and Zeek's development files
(on Debian or Ubuntu: `cmake`, `g++`, `make`, and the Zeek package's `-dev` or `-devel`
companion, or a Zeek built from source):

```sh
zkg install zeek/foxio/ja4
```

`ssl.log` then has `ja4`, plus `ja4s` and fields in other logs. Cartographer keeps only `ja4`
from those.

We checked the JA3 package end to end: Zeek 9.0.2 with `zeek/salesforce/ja3`, then Vector, then a
Cartographer live source, and the fingerprint showed up on the TLS event. The JA4 package needs
the build tools above, which our test environment could not install, so that part comes from
the package's own instructions and Zeek's guide to JA4.

## 11. Live feeds: Zeek sensors

A live source lets a sensor push Zeek logs as they are written. Each batch is stored as evidence
and parsed like an upload.

1. **Create the source.** A workspace admin opens Collect, then Live sources, adds a source of
   type "Zeek logs", and copies the token. It is shown once; Cartographer keeps only a hash. If
   it is lost, replace it on the same page.
2. **Make Zeek write JSON.** Add this to `local.zeek` on the sensor:

   ```zeek
   redef LogAscii::use_json = T;
   ```

   Cartographer reads `conn`, `dns`, `http`, `ssl`, `dhcp`, `smb_mapping`, `smb_files`,
   `kerberos`, `dce_rpc`, `rdp` and `ssh`. Other logs are counted and skipped. For MAC addresses
   on hosts, also `@load policy/protocols/conn/mac-logging`.
3. **Install a forwarder.** [examples/vector-zeek.toml](examples/vector-zeek.toml) is a complete
   [Vector](https://vector.dev) config that tails those logs and posts gzip batches. Put
   `CARTOGRAPHER_URL` and `CARTOGRAPHER_TOKEN` in the Vector service's environment, change the
   log path if your Zeek writes elsewhere, and start Vector. Fluent Bit or Logstash work too, as
   long as they post newline-delimited JSON or a JSON array to `/api/v1/ingest` with
   `Authorization: Bearer <token>`.
4. **Check it.** Live sources shows the batch count, the last batch time and any parse errors.
   The Traffic page can be filtered to the source.

**What the endpoint accepts.**

- `POST /api/v1/ingest`, with JSON lines or a JSON array, optionally gzip
  (`Content-Encoding: gzip`).
- At most 8 MiB per batch, and `Content-Length` is required.
- Records wrapped in a `message` or `log` field, the way forwarders send them, are unwrapped.
- Sending the same bytes twice stores them once, so forwarder retries are safe.

To test from a shell:

```sh
curl -sS -X POST https://cartographer.example.internal/api/v1/ingest \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/x-ndjson' \
  --data-binary @conn.log
```

## 12. Live feeds: Sysmon

### 12.1 Sysmon on the Windows hosts

Cartographer reads these Sysmon events:

| Event | What it becomes |
| --- | --- |
| 1 Process creation | process records (image, command line, parent, user, hashes) for process chains and LOLBin rules |
| 3 Network connection | a connection record tied to the process that made it |
| 10 Process access | credential-access signals, for example a process opening LSASS |
| 11 File creation | only copies of NTDS.dit and the SAM, SYSTEM and SECURITY hives |
| 13 Registry value set | only port-proxy rules and Run keys |
| 22 DNS query | a DNS record tied to the process that asked |

Install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with a config that
turns these on. [examples/sysmon-cartographer.xml](examples/sysmon-cartographer.xml) is a small
starting config that does exactly that:

```bat
sysmon64.exe -accepteula -i sysmon-cartographer.xml
```

It logs every process start, connection and DNS query, which is noisy on busy servers. Many
sites use a maintained community config instead. In that case, check that events 1, 3, 10, 11, 13
and 22 are not all filtered out.

### 12.2 Forwarding the events

Create a live source of type "Sysmon events" and copy its token. Then pick one forwarder.

**Fluent Bit (simplest on Windows).** Install Fluent Bit for Windows and use
[examples/fluent-bit-sysmon.conf](examples/fluent-bit-sysmon.conf). Set the host name and the
token, then run Fluent Bit as a service. It reads the Sysmon channel directly and posts gzip
JSON lines.

**Winlogbeat.** Winlogbeat cannot post to an HTTP endpoint itself, so send it through Logstash:

- [examples/winlogbeat.yml](examples/winlogbeat.yml) goes on each Windows host and ships to
  Logstash.
- [examples/logstash-cartographer.conf](examples/logstash-cartographer.conf) is the Logstash
  pipeline. It receives Beats on 5044 and posts JSON arrays to Cartographer. Set
  `CARTOGRAPHER_URL` and `CARTOGRAPHER_TOKEN` in Logstash's environment or keystore.

**Others.** NXLog JSON and Windows event XML rendered as JSON (for example from PowerShell's
`Get-WinEvent ... | ConvertTo-Json`) are read too, either posted to the endpoint or uploaded as
files on Evidence.

We ran each example against a live source on a test install:

- Vector with real Zeek logs.
- Fluent Bit's HTTP output, with a file input standing in for `winevtlog`, which only exists on
  Windows.
- Logstash 9.2 with Winlogbeat-shaped events.

Every batch arrived and parsed.

## 13. AI features (optional)

AI features are off by default. When they are on, an analyst can ask a language model to explain
a Sysmon command line, and the answer is shown as an unverified suggestion. Cartographer works
with any OpenAI-compatible server: Ollama, vLLM, LM Studio or llama.cpp on your own hardware, or
a paid provider.

The short version, with the bundled Ollama:

```sh
# in .env
CARTOGRAPHER_AI_ENABLED=true
CARTOGRAPHER_AI_ALLOWED_URLS=http://cartographer-ollama:11434/v1
```

```sh
docker compose --profile ai --profile ollama up -d --build
docker compose exec cartographer-ollama ollama pull qwen3:8b
```

Then:

1. As a system administrator, open **AI provider**. Enter the URL, list the models and pick
   one. Choose **In my network**, tick **Use this provider**, save and test.
2. In each workspace that should use AI, a workspace administrator ticks **Allow AI features in
   this workspace** on its **AI** page.

The full guide is [ai-setup.md](ai-setup.md). It covers:

- a model server on another machine;
- HTTPS with an internal certificate authority;
- paid providers, which need `CARTOGRAPHER_AI_ALLOW_REMOTE=true` and an administrator's
  confirmation that data will leave the network;
- where the API key goes (the relay's environment, never the database);
- what the request log records;
- how to turn AI off again.

## 14. Upgrades and database migrations

```sh
cd cartographer
git pull
docker compose build            # add --profile discovery if you use the scanner
docker compose up -d            # same: add --profile discovery if you use it
```

`cartographer-migrate` runs before the API starts and applies any new database migrations. It
uses Alembic, and each migration runs in a transaction. Check that it finished:

```sh
docker compose logs cartographer-migrate | tail -5
docker compose ps
```

Take a backup ([section 15](#15-backups-and-restore)) before upgrading. Migrations can be rolled
back one step at a time:

```sh
docker compose run --rm cartographer-migrate alembic downgrade -1
```

A rollback only makes sense together with going back to the matching code (`git checkout
<previous tag>` and a rebuild). Read the CHANGELOG before upgrading; it lists new settings.

## 15. Backups and restore

Two things hold your data: the database (`postgres-data` volume, or the directory in
`CARTOGRAPHER_POSTGRES_DATA`) and the evidence store (`evidence-data` volume or
`CARTOGRAPHER_EVIDENCE_DATA`, every uploaded file and live batch, stored by SHA-256). To keep
them on a disk of your choice, see "Choosing where data is stored" in `docs/deployment.md`. A backup takes
both together into one file. The queue holds only pending jobs, and the reference folder is your
own copy of downloaded files, so neither is in the backup.

**Back up** while the stack is running. The API keeps serving.

```sh
scripts/backup.sh /srv/backups/cartographer
```

This writes `cartographer-<UTC time>.tar` and a `.sha256` file. Inside are the database dump
(made by `pg_dump` in the database container), every evidence file, and `manifest.json` with the
size and SHA-256 of each file, the schema revision and the Cartographer version. The script
reads the finished file back and checks every hash before it reports success. If an evidence
file is missing from the store or no longer matches its hash, the backup says so and lists it in
the manifest rather than copying the damage. Store backups somewhere other than this host and
treat them as sensitive: they hold everything Cartographer knows.

To check a backup at any time without restoring it:

```sh
docker compose --profile ops run --rm --no-deps -T cartographer-ops \
  python -m cartographer.cli backup-verify < /srv/backups/cartographer/cartographer-20261217T005141Z.tar
```

**Restore** into this install, or into a fresh one (after `docker compose up -d` has run once):

```sh
scripts/restore.sh /srv/backups/cartographer/cartographer-20261217T005141Z.tar --yes
```

The script:

1. checks the `.sha256` file if it is next to the backup, then every file inside the backup;
2. refuses a backup made by a newer Cartographer than the one installed (install that version
   first); an older backup is fine, and its schema is upgraded at the end;
3. adds the backup's evidence files to the store, each one checked against its hash before it
   is moved into place (files already there are kept);
4. restores the database under a temporary name, so a failed restore changes nothing;
5. stops the app, swaps the databases, runs the migrations and starts the services that were
   running before.

The previous database is kept as `cartographer_before_restore_<time>`. When you are sure the
restore is right, drop it with the command the script prints. Sign in with the accounts from the
backup; on a fresh install, ignore the setup token, since the restored database already has its
administrator. Evidence files that are in the store but not in the backup are left in place;
they are unreferenced and take only disk space.

## 16. Troubleshooting

| Symptom | What to check |
| --- | --- |
| The UI opens on the server but not from another machine | `CARTOGRAPHER_BIND_ADDRESS` is `127.0.0.1` (the default). See [section 6](#6-serve-it-over-https), "Reaching it from another machine". |
| `set CARTOGRAPHER_DB_PASSWORD in .env` | `.env` is missing a required value (run `scripts/init-env.sh`), or you ran Compose from another folder. |
| A container stays `unhealthy` | Read its logs with `docker compose logs <service>`. `cartographer-migrate` must show `exited (0)` before the API starts. |
| The status page says the API is not answering | Check that the API container is up with `docker compose ps`, then read `docker compose logs cartographer-api`. |
| No setup token in the logs | An administrator already exists. If you never finished setup, `docker compose run --rm cartographer-migrate` prints a new token. |
| Build fails with certificate errors | A proxy on your network is inspecting TLS. Pass its CA certificate as a build secret ([section 2](#2-get-the-code-and-build-the-images)). |
| Build fails with `429 Too Many Requests` | Docker Hub is rate limiting you. Wait a minute and try again, or sign in with `docker login`. |
| Captures fail with "packet analyzer is not reachable" | Check that `cartographer-packets` is running with `docker compose ps cartographer-packets`, then read its logs. |
| Discovery says the scanner is not available | Start with `--profile discovery`, and check `docker compose logs cartographer-scanner`. |
| Discovery refuses a target the workspace allows | The range is outside `CARTOGRAPHER_SCANNER_ALLOWED`. The scanner's own list always wins. |
| Real Nmap files fail to import as "unsafe XML" | You are on an older version. Upgrade, because older versions refused the `<!DOCTYPE nmaprun>` line Nmap writes. |
| A forwarder gets 401 | Wrong or revoked token, or it is missing `Bearer `. Replace the token on Live sources. |
| A forwarder gets 413 | The batch was over 8 MiB. Lower the forwarder's batch size. |
| A forwarder gets 411 | The forwarder sent chunked transfer without `Content-Length`; most do this only when compression is set up wrongly. |
| Batches arrive but nothing shows | Live sources shows the parse error. Zeek must write JSON, and Sysmon batches must contain the events in [section 12](#12-live-feeds-sysmon). |
| No JA3 or JA4 in baselines | The sensor's Zeek needs the packages in [section 10](#10-tls-fingerprints-ja3-and-ja4); uploaded captures never have them. |
| AI provider page says the relay cannot be reached | Start it with `docker compose --profile ai up -d` and check `docker compose logs cartographer-ai`. |
| "not in CARTOGRAPHER_AI_ALLOWED_URLS" when saving a provider | The URL must match an entry in that variable exactly (scheme, host, port and path). Restart the relay after changing it. |
| Ollama answers "model not found" | Pull the model first: `docker compose exec cartographer-ollama ollama pull <model>`. |
| No ASN or country in baselines | Load a reference file, then rebuild the baseline. |
| Reference file not listed | Check permissions: `chmod 644` on the file and `755` on the folder. Only `.mmdb`, `.tsv(.gz)` and `.csv(.gz)` are recognised. |
| Changing `CARTOGRAPHER_DB_PASSWORD` broke the database | The password is stored in the volume at first start. Change it in Postgres (`ALTER ROLE cartographer PASSWORD '...'`) or put the old one back. |

## 17. Removing Cartographer

```sh
docker compose --profile discovery down        # stops everything, keeps your data volumes
docker compose --profile discovery down -v     # also deletes the database and all evidence
```

The second command cannot be undone. Take a backup first if you might need the data.
