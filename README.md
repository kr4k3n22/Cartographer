# Cartographer

Cartographer is a self-hosted network intelligence platform for defensive analysts. It builds an
evidence-linked model of an unfamiliar network from manual notes, packet captures, logs, exports
and authorized scans, and keeps track of where every fact came from.

Cartographer is under active development and has not reached 1.0. The milestones and what is
left are in [ROADMAP.md](ROADMAP.md).

## What it does today

**Manual mapping.** You can sign in, create workspaces, and record assets, segments and
relationships by hand. They go on an editable map, assets can be searched, and every change is
recorded in the audit log. Analysts can keep notes on each device, with the author, time and edit
history kept.

**Evidence and imports.** Every file you upload is stored unchanged and identified by its SHA-256
hash. Nmap XML and inventory CSV files are parsed into observations, and an analyst accepts, links
or rejects each one before it changes the inventory. Evidence can be marked as derived from other
evidence so the same records are not counted twice.

**Packet captures and logs.** Zeek reads pcap and pcapng files and turns them into sessions and
DNS, HTTP, TLS, DHCP and SMB events. These show on the Traffic tab, with a tcpdump and a
Wireshark filter for each session. Zeek logs (TSV or JSON, gzipped or not) and flow CSV exports
from Splunk or firewalls go into the same tables. Column mappings can be saved and reused, and
there is a library of Splunk export queries. The Traffic tab can also compare two time windows.

**Live sources.** Zeek sensors and Windows hosts running Sysmon can push logs as they are
written, each with its own token. Sysmon process, connection, credential-access and DNS events
show on the Traffic tab. Setup is described in [docs/deployment.md](docs/deployment.md).

**Building the map.** By default, every import builds the map on its own. Hosts are placed in
segment boxes (an inferred /24 where no segment is recorded), gateways are inferred from next-hop
MAC addresses when the records include them, and observed connections are drawn. Anything
inferred is marked that way (ADR 0032).

**Duplicates.** The Resolution tab lists assets that look like the same device, with the evidence
for and against. An analyst can merge them, mark them as not the same, split them, or undo a merge.

**Baselines, detections and hunting.** The Baselines tab learns what normal looked like over a
training window and lists what a later window does differently. These differences are labelled
as inference and linked to the evidence behind them. The Detections tab runs ATT&CK-mapped rules
for living-off-the-land and credential-access activity over the stored Sysmon and Zeek records,
and shows the process chain behind each match. The Hunting page groups connection records into
leads: admin protocols used between hosts, internet-facing hosts and edge devices, rare
destinations, connections that repeat on a steady schedule, and how much of ATT&CK the rules and
views cover. Hunt notebooks hold a hypothesis, notes, saved views and a conclusion, and entries
cannot be edited once written.

**Device roles.** Each device gets a server score and a list of likely roles (web, database,
VoIP and so on) based on the services it answered. An analyst accepts or rejects each suggestion
on the Review tab.

**Device identification.** Fixed rules over the stored records suggest what each device is: its
device class, operating system, vendor and model. They draw on MAC vendors, DHCP names, mDNS
announcements, user agents, looked-up names, open ports and scan banners. Each suggestion shows its
evidence and a confidence level and stays marked as inferred. An analyst can accept it on the
Review tab, which sets the asset type as their own decision (ADR 0033).

**Reference data.** Operators can load their own ASN or country database so baselines can show
networks and countries. None is shipped with Cartographer and nothing is downloaded.

**Active discovery (optional).** Nmap runs from a scanner image the operator builds. It only
scans ranges a workspace administrator has authorized, only for people who were granted scanning,
and only with an authorization reference. Results are handled the same way as an uploaded scan.

**AI features (optional, off by default).** An operator-run relay forwards requests to a model
with an OpenAI-compatible API. That can be Ollama or another self-hosted server, or a paid
provider if you opt in explicitly. The AI can explain Sysmon command lines and suggest map
structure. Its answers are labelled as suggestions and every request is logged (ADR 0015).

**Display.** The interface has ten color themes, each with a light and a dark version, picked
under Appearance and saved in the browser. Times are stored in UTC and shown in the time zone set
on your account, which defaults to the browser's.

## Quick start

Requires Docker Engine 24+ with the Compose plugin. Nothing else is installed on the host.

```sh
git clone https://github.com/kr4k3n22/Cartographer.git
cd Cartographer
scripts/init-env.sh       # creates .env with generated database and queue passwords
docker compose up -d --build
```

There are no default passwords. `scripts/init-env.sh` copies `.env.example` to `.env` and fills in
the two required passwords with random values. It never changes a password that is already set,
so it is safe to run again. If you write `.env` by hand instead, Compose refuses to start until
`CARTOGRAPHER_DB_PASSWORD` and `CARTOGRAPHER_QUEUE_PASSWORD` are set.

On first start, get the one-time setup token and create the administrator account:

```sh
docker compose logs cartographer-migrate | grep "setup token"
```

Open <http://127.0.0.1:8080>, which redirects to the setup page, and enter the token. Service
health is at <http://127.0.0.1:8080/status>.

The UI only listens on `127.0.0.1` by default, so it opens on the server itself but not from your
laptop. To reach it over the LAN, set `CARTOGRAPHER_BIND_ADDRESS` in `.env` to the server's LAN
address (for example `192.168.0.114`) and run `docker compose up -d`. See the install guide,
section 6, before anyone else uses it.

To check the stack end to end (health, first-run setup, sign-in, workspace and asset creation,
worker round trip, no outbound network, persistence across restart) in a throwaway compose project:

```sh
scripts/smoke-test.sh
```

The full install guide is [docs/install.md](docs/install.md). It covers every `.env` setting,
HTTPS, the optional tools and what each one needs (the Nmap scanner image you build yourself,
Zeek and the JA3/JA4 packages, ASN and country files), forwarding Zeek and Sysmon from sensors
and Windows hosts with tested example configs, offline installation, upgrades, backups and
troubleshooting.
Reference notes on services, volumes and restart behavior are in
[docs/deployment.md](docs/deployment.md).

## Layout

| Path | Contents |
| --- | --- |
| `apps/api` | Python backend: FastAPI service, Celery worker and Alembic migrations (one image, three commands) |
| `apps/web` | Next.js web UI (strict TypeScript) |
| `apps/packets` | Packet analyzer image: unmodified Zeek plus a small HTTP wrapper |
| `docs/decisions` | Architecture decision records |
| `scripts` | Smoke test and license allowlist check |
| `docker-compose.yml` | Core stack |

## Development

Backend (needs [uv](https://docs.astral.sh/uv/)):

```sh
cd apps/api
uv sync
uv run pytest && uv run ruff check . && uv run mypy
```

Web:

```sh
cd apps/web
npm ci
npm run lint && npm run typecheck && npm test
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
