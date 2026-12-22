# Deployment reference

For a step-by-step install, including the optional tools and forwarders, start with
[install.md](install.md). This page is reference material on how the stack behaves.

## Prerequisites

Docker Engine 24 or later with the Compose v2 plugin, on Linux, Docker Desktop or WSL2. About 2 GB
of free memory. No other host software.

## First run

1. `scripts/init-env.sh` creates `.env` with generated `CARTOGRAPHER_DB_PASSWORD` and
   `CARTOGRAPHER_QUEUE_PASSWORD` (it never changes a password that is already set).
2. `docker compose up -d --build`.
3. Read the one-time setup token: `docker compose logs cartographer-migrate | grep "setup token"`.
   It is valid for 24 hours and works once.
4. Open `http://127.0.0.1:8080` on the server (change with `CARTOGRAPHER_BIND_ADDRESS` and
   `CARTOGRAPHER_HTTP_PORT`). The default address only answers on the server itself; to open it
   from another machine, set `CARTOGRAPHER_BIND_ADDRESS` to the server's LAN address and run
   `docker compose up -d` (install guide section 6).
   With no administrator yet, the UI goes to the setup page. Enter the token, a username and a
   password of at least 12 characters.

Start order is enforced with health checks: Postgres and Valkey become healthy, then
`cartographer-migrate` applies migrations and exits, then the API and worker start, then the web UI.
`cartographer-migrate` also prints a setup token while no administrator exists. If the token expires,
run `docker compose run --rm cartographer-migrate` to issue a new one. Once an administrator exists
it prints nothing sensitive.

## Accounts and sessions

- Accounts are local (username and Argon2id password hash). A system administrator creates other
  accounts on the Accounts page, then a workspace administrator adds them on the workspace's
  Members tab as workspace admin, lead analyst, analyst or reviewer (read only).
- Sessions are held in an HttpOnly, SameSite=Strict cookie and expire after 8 hours idle or 7 days.
  Changing your password ends your other sessions; an administrator reset or deactivation ends all
  of that user's sessions.
- Ten failed sign-ins lock an account for 15 minutes.
- If you put Cartographer behind a TLS reverse proxy, set `CARTOGRAPHER_COOKIE_SECURE=true` so the
  session cookie is only sent over HTTPS.

## Services

| Service | Purpose | Network | Persistent data |
| --- | --- | --- | --- |
| cartographer-web | Web UI, proxies `/api/*` to the API | backend + frontend; publishes 8080 | none |
| cartographer-api | REST API, writes uploaded evidence | backend (internal) | `evidence-data` volume |
| cartographer-worker | Background jobs (Celery), parses evidence | backend (internal) | `evidence-data`, read-only |
| cartographer-packets | Packet analyzer (Zeek), called by the worker | backend (internal) | `evidence-data` read-only, `packets-scratch` |
| cartographer-migrate | Runs `alembic upgrade head`, then exits | backend (internal) | none |
| cartographer-postgres | Authoritative data | backend (internal) | `postgres-data` volume |
| cartographer-redis | Job queue (Valkey) | backend (internal) | `queue-data` volume |
| cartographer-scanner | Optional Nmap scanner, profile `discovery`, built locally | backend + `scan` | none |
| cartographer-ai | Optional AI relay to an OpenAI-compatible model, profile `ai` | backend + `ai` | none |
| cartographer-ollama | Optional local model server, profile `ollama`, built locally | `ai` | `ollama-models` volume |

The `backend` network is marked internal, so those containers cannot reach the internet or the
host's LAN. Only the web container is reachable from the host.

## Health

- `GET /api/v1/health`: the API process is up.
- `GET /api/v1/ready`: the API can reach Postgres and the queue; returns 503 and names the failed
  dependency otherwise.
- `docker compose ps` shows each container's health.

## Restart and persistence

Every long-running service uses `restart: unless-stopped`. Data lives in the named volumes
(`postgres-data`, `queue-data`, `evidence-data`; `packets-scratch` holds only temporary files),
or in the host directories you chose (next section), and survives `docker compose down` and host
reboots. `docker compose down -v` deletes it. Back up `postgres-data` and `evidence-data` together
with `scripts/backup.sh`, and restore with `scripts/restore.sh` (install guide section 15,
ADR 0028): evidence records point at files by hash.

## Choosing where data is stored

By default each kind of data is kept in a Docker named volume under Docker's own data directory
(usually `/var/lib/docker/volumes`). To keep any of them in a directory you choose, for example
on a larger or encrypted disk, set the matching variable in `.env` to an absolute path:

| Variable | Holds | Default volume | Directory owner (uid:gid) |
| --- | --- | --- | --- |
| `CARTOGRAPHER_POSTGRES_DATA` | the database | `postgres-data` | 70:70 (set by the Postgres image on first start) |
| `CARTOGRAPHER_EVIDENCE_DATA` | every stored file and live batch, by SHA-256 | `evidence-data` | 10001:10001 |
| `CARTOGRAPHER_QUEUE_DATA` | the job queue | `queue-data` | 999:1000 |
| `CARTOGRAPHER_PACKETS_SCRATCH` | Zeek's temporary files while a capture is analysed | `packets-scratch` | 10001:10001 |
| `CARTOGRAPHER_OLLAMA_MODELS` | local AI models (profile `ollama`) | `ollama-models` | 10001:10001 |

```sh
sudo mkdir -p /srv/cartographer/{postgres,evidence,queue,scratch}
sudo chown 10001:10001 /srv/cartographer/evidence /srv/cartographer/scratch
sudo chown 999:1000 /srv/cartographer/queue
sudo chmod 700 /srv/cartographer/*
```

Then add, for example, `CARTOGRAPHER_EVIDENCE_DATA=/srv/cartographer/evidence` to `.env` and run
`docker compose up -d`. The containers run as those users with no capabilities, so a directory
with the wrong owner is not fixed for you: the API's readiness check (`/api/v1/ready`) reports
`evidence_store: unavailable` and uploads fail until it is corrected.

Changing a variable does not move data that is already stored. To move an existing install, take
a backup (`scripts/backup.sh`), set the new paths, start the stack, and restore into it
(`scripts/restore.sh`). The backup and restore scripts read the same variables, so they work with
either kind of storage. Keep the database and evidence on storage that is backed up together:
evidence records point at files by hash.

## Evidence uploads

- Files up to 1 GiB are accepted by default (`CARTOGRAPHER_MAX_UPLOAD_BYTES`). The web UI uploads
  in 4 MiB chunks; API clients can send files up to 8 MiB in one request, larger ones in chunks
  (see ADR 0003).
- Uploads need free space on the evidence volume for the file plus one in-progress copy.
- Nmap XML (`-oX`), inventory CSV, packet captures (pcap, pcapng), Zeek logs (TSV or JSON,
  plain or gzip), Sysmon event exports (JSON or NDJSON) and flow CSV exports are parsed. Other files are stored and listed but not
  parsed. A CSV that no built-in profile recognizes can be imported as flows with a column
  mapping from the Evidence tab.

## Packet captures

- Captures are analysed by Zeek in `cartographer-packets`, one at a time. A capture that takes
  longer than `CARTOGRAPHER_ZEEK_TIMEOUT` seconds (default 3600) fails and can be retried.
- Zeek's working files go to the `packets-scratch` volume and are deleted after each capture.
  Allow free space there of roughly the capture's size.
- The analyzer has a 4 GiB memory limit. Split very large captures (for example with `editcap -c`)
  before upload.
- If an import fails with "packet analyzer (cartographer-packets) is not reachable", run
  `docker compose ps cartographer-packets` and `docker compose logs cartographer-packets`, then
  use Retry on the Evidence tab.

## Live sources (Zeek and Sysmon forwarders)

- A workspace administrator adds a source on the Live sources tab, picks Zeek logs or Sysmon
  events, and copies the token shown once. The page also shows a ready-made Vector config for
  Zeek and a Fluent Bit config for Sysmon with the token filled in.
- Forwarders send `POST /api/v1/ingest` to the web origin with `Authorization: Bearer <token>`.
  The body is newline-delimited JSON or a JSON array, optionally gzip with
  `Content-Encoding: gzip`, at most 8 MiB per batch (`CARTOGRAPHER_INGEST_MAX_BATCH_BYTES`).
  Responses: 202 accepted (or a duplicate of an earlier batch), 401 bad or revoked token, 411 no
  `Content-Length`, 413 too large, 415 unknown encoding, 422 empty or not gzip.
- Zeek must write JSON logs (`redef LogAscii::use_json = T;`). conn, dns, http, ssl, dhcp, smb,
  kerberos, dce_rpc, rdp, ssh and tcp_syn records are read. Records wrapped in a `message` field, as
  Vector and Fluent Bit send them, are unwrapped. For device identification (ADR 0033), also
  load `policy/protocols/dhcp/software` (logs the DHCP vendor class, such as `MSFT 5.0` or
  `android-dhcp-14`) and `policy/protocols/conn/mac-logging` on the sensor. Zeek already logs
  mDNS in dns.log. For TCP stack hints (ADR 0037), also load Cartographer's
  `apps/packets/tcp-syn.zeek`, which writes `tcp_syn.log` with the TTL, window size, window
  scale, MSS and options of SYN and SYN-ACK packets. It writes one line per host and header
  combination per hour and logs no payload. Uploaded captures already use it.
- Sysmon events are read from Winlogbeat, Fluent Bit `winevtlog`, NXLog JSON or Windows event JSON.
  Winlogbeat users can send through Logstash with an `http` output (`format => "json_batch"`).
  Events 1, 3, 10, 11, 13 and 22 are kept; others are counted and skipped. A batch with nothing
  this parser reads finishes with a warning, not a failure.
- Each batch becomes an evidence file and an import job. Batches are listed per source on the
  Live sources tab and left out of the Evidence tab list. Back up `evidence-data` with the
  database as for uploads; at a steady rate, plan for the evidence volume to grow by the
  compressed size of what forwarders send.
- Use a TLS reverse proxy in front of the web container before forwarders send over the network,
  since the token travels with every batch.

## Folder sources (logs already on this host)

If Zeek (or a Sysmon export job) already writes logs on this host, Cartographer can read them
where they are instead of having them pushed or uploaded (ADR 0030).

1. Set `CARTOGRAPHER_LOG_FOLDER` in `.env` to the folder, for example
   `CARTOGRAPHER_LOG_FOLDER=/opt/zeek/logs`, and run `docker compose up -d`. It is mounted
   read-only into the API and worker. The files must be readable by uid 10001 (Zeek's default
   0644 files are).
2. As a system administrator who administers the workspace, open Live sources, pick the folder
   under "Read logs already on this host", and add it.
3. The worker scans it every `CARTOGRAPHER_FOLDER_SCAN_SECONDS` (60). "Scan now" starts one at
   once.

What is read: rotated Zeek logs (`conn`, `dns`, `ssl`, `http`, `dhcp`, `smb_*`, `kerberos`,
`dce_rpc`, `rdp`, `ssh`, `weird`; TSV or JSON; plain or gzip) or Sysmon `.json`/`.ndjson`/`.jsonl`
files. Skipped: anything under a folder named `current` (Zeek's open logs), files changed in the
last `CARTOGRAPHER_FOLDER_SETTLE_SECONDS` (120), hidden files, symbolic links, files over
`CARTOGRAPHER_FOLDER_MAX_FILE_BYTES` (4 GiB), and packet captures. Each skipped or failed file
is listed with the reason when you open the source.

Files are hashed and recorded as evidence that points at the file; they are not copied, and they
are not in backups. If a file is later changed or deleted (by log rotation, for example), what was
already parsed stays, but the original can no longer be downloaded or parsed again. Use a
forwarder or upload the files if Cartographer must keep its own copy.

## Using Zeek and Sysmon together

Either source works on its own. When both are imported, Sysmon network events are matched to
Zeek's record of the same connection (ADR 0031) when protocol, addresses and ports agree and the
start times are within `CARTOGRAPHER_FLOW_MATCH_SECONDS` (default 5). Keep host clocks in sync
(NTP) with the sensor; skew beyond the window means no match. Matched connections are counted
once across sources, and Zeek sessions show the process behind them as an inference. Baselines,
hunting views, the overview and server roles count them once too.

## Watching traffic live and keeping a baseline current

The Traffic page's **Live** tab shows the newest stretch of connection records (the last 5
minutes to 24 hours recorded), refreshed every 5 seconds: each pair of devices with its services,
counts and activity over the window, and the individual connections, newest first. Click a
connection count to see that pair's connections, and a connection to open its detail (process
behind it, packets, protocol events). On the map, tick **Live** under Observed traffic to show
the newest records and refresh every 10 seconds.

A baseline built with **Keep learning from new data** reads every import that finishes after it
was computed, a batch at a time, within about a minute (ADR 0038). The worker checks every
`CARTOGRAPHER_BASELINE_FOLLOW_SECONDS` (60) and shortly after each import. Choose it in the Live
tab's **Compare with baseline** menu to see which pairs it had not seen before the window.

## ASN and country data (optional)

- Cartographer ships no IP-to-ASN or country database and never downloads one. To add network
  and country facets to baselines, copy a database into the reference folder on the host
  (`CARTOGRAPHER_REFERENCE_PATH`, default `./reference` next to `docker-compose.yml`). The folder
  is mounted read-only; files must be readable by all users (`chmod 644`).
- Supported: MaxMind DB (`.mmdb`, for example GeoLite2-ASN or DB-IP Lite MMDB), IPtoASN
  (`ip2asn-v4.tsv`, `ip2asn-combined.tsv`, optionally `.gz`) and DB-IP Lite CSV (country: 3
  columns; ASN: 4 columns, optionally `.gz`). You are responsible for the file's licence: DB-IP
  Lite requires attribution, GeoLite2 requires a MaxMind account and its EULA.
- A system administrator opens "ASN and country data" in the top bar and presses Load. The
  worker copies the networks into the database (a full GeoLite2-City file is several million
  rows and takes minutes). Loading, switching and deleting are audited.
- Build baselines after loading: baselines built with no data leave networks and countries out.

## TLS fingerprints (optional)

- Zeek ssl.log records are read for `ja3`, `ja3s` and `ja4` fields when the sensor runs packages
  that add them (the JA3 package from Salesforce, and FoxIO's JA4 package with only JA4 used).
  Other JA4+ fields are ignored. The bundled packet analyzer does not add them.

## Entity resolution

- Merges and splits are stored in the database with everything needed to undo them, so a
  database backup is enough to keep that history. Nothing is merged without an analyst.
- Candidate lists are computed on request from current identifiers. In a workspace with tens of
  thousands of assets that share many values, the list is capped at 20,000 matching pairs before
  weighing; narrow it with the asset filter (API `asset_id`) if needed.

## Active discovery (optional)

Scanning is off until the operator turns it on. The scanner image is built on your machine from
Ubuntu's Nmap package; the project does not publish it (ADR 0001, ADR 0014).

1. Build it: `docker compose --profile discovery build cartographer-scanner`.
2. In `.env`, set `CARTOGRAPHER_DISCOVERY_ENABLED=true` and the ranges the scanner may ever
   reach, for example `CARTOGRAPHER_SCANNER_ALLOWED=10.20.0.0/16,10.30.1.0/24`. Empty means it
   refuses every target. Optional caps: `CARTOGRAPHER_SCANNER_MAX_ADDRESSES` (4096),
   `CARTOGRAPHER_SCANNER_MAX_RATE` (300 packets per second), `CARTOGRAPHER_SCANNER_MAX_SECONDS`
   (7200).
3. Start with the profile: `docker compose --profile discovery up -d`.
4. In a workspace, an administrator adds the authorized ranges on the Discovery page and ticks
   "Can scan" for the people who may scan on the Members page.

The scanner joins the `scan` network, a normal Docker bridge, so it reaches what the Docker host
can reach through NAT. To scan from an address on the target LAN instead, create a macvlan network
and attach the scanner to it in a Compose override. The TCP profiles need no extra privileges.
UDP and OS fingerprinting need raw sockets and are shown as unavailable; enabling them means
adding `NET_RAW` and dropping `no-new-privileges` for this container, which is not recommended.

To turn discovery off, set `CARTOGRAPHER_DISCOVERY_ENABLED=false` and stop the scanner with
`docker compose --profile discovery stop cartographer-scanner`. Earlier results stay as evidence.

## AI features (optional)

Off by default. The AI relay (profile `ai`) is the only container that talks to a language
model, and an optional Ollama server comes with the profile `ollama`. Setup, remote providers,
API keys and the request log are covered in [ai-setup.md](ai-setup.md) and ADR 0015.

## Troubleshooting

- `set CARTOGRAPHER_DB_PASSWORD in .env`: the `.env` file is missing a required value. Run
  `scripts/init-env.sh` to fill in the missing passwords.
- Web page shows "API unreachable": run `docker compose ps` and `docker compose logs cartographer-api`.
- Changing `CARTOGRAPHER_DB_PASSWORD` after first start does not change the password stored in the
  existing database volume. Change it in Postgres first, or recreate the volume.
- Building behind a TLS-inspecting proxy: pass the proxy CA as a build secret, for example
  `docker build --secret id=build_ca,src=/path/to/ca.pem -t cartographer-backend:dev apps/api`.
  The certificate is not copied into the image.

## Not yet covered

TLS termination inside the stack and the optional TShark profile. Offline installation from a
bundle of saved images, and backup and restore, are in the install guide (section 2 and
section 15).
