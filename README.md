# Cartographer

Cartographer is a self-hosted network intelligence platform for defensive analysts. It builds an
evidence-linked model of an unfamiliar network from manual notes, packet captures, logs, exports
and authorized scans, and keeps track of where every fact came from.

**Status: M4 plus live ingestion.** You can sign in, create workspaces, record assets,
segments and relationships by hand, lay them out on an editable map, search, and review an audit
log. Evidence files are stored unchanged by SHA-256; Nmap XML and inventory CSV files are parsed
into observations that an analyst accepts, links or rejects before they touch the inventory.
Packet captures (pcap and pcapng) are reconstructed by Zeek into sessions and DNS, HTTP, TLS, DHCP
and SMB events, shown on the Traffic tab with tcpdump and Wireshark filters for each session.
Zeek logs (TSV or JSON, gzip or plain) and flow CSV exports from Splunk or firewalls are imported
into the same tables, with reusable column mappings and a library of Splunk export queries. Evidence
can be marked as derived from other evidence so records are not counted twice, and the Traffic tab
compares two time windows. The Resolution tab lists assets that look like duplicates, with the
evidence for and against, and lets an analyst merge, mark as not the same, split and undo. Zeek
sensors and Windows hosts running Sysmon can push logs as they are written, each with its own
token, and Sysmon process, connection, credential-access and DNS events appear on the Traffic tab
(see [docs/deployment.md](docs/deployment.md)). Analysts can keep notes on each device, with
author, time and edit history. The Traffic tab's Live view shows the newest connections between
devices as live and folder sources deliver them, pair by pair and one by one, and the map can
follow along. The Baselines tab learns what normal looked like over a training window, or keeps
learning from each new batch, and lists what a later window does differently, labelled as
inference and linked to the evidence. The Detections tab runs ATT&CK-mapped rules for living-off-the-land and credential
access activity over the stored Sysmon and Zeek records and shows the process chain behind each
match. Operators can load their own ASN or country database to add networks and countries to
baselines; none is shipped or downloaded. Each device gets a
server score and likely roles (web, database, VoIP and so on) from the services it answered,
which an analyst accepts or rejects on the Review tab. The Hunting page groups connection
records into leads: admin protocol use between hosts, internet-facing hosts and edge devices,
rare destinations, connections on a steady clock, and ATT&CK coverage of the rules and views.
Hunt notebooks keep a hypothesis, notes, saved views and a conclusion, with append-only entries. The
interface has ten color themes, each
with light and dark palettes, chosen under Appearance and kept in the browser. Times are shown
in the time zone chosen on the account (the browser's by default) and stored in UTC. Optional
active discovery runs Nmap from a scanner image the operator builds, only inside ranges a
workspace administrator authorized, for people granted scanning, with an authorization reference;
results are handled like an uploaded scan. Every import builds the map on its own by default:
hosts are placed in segment boxes (inferred /24s where none is recorded), gateways are inferred
from next-hop MAC addresses when the records carry them, and observed connections are drawn,
with everything inferred marked as such (ADR 0032). AI features are optional and off by default: an
operator-run relay forwards to an OpenAI-compatible model (Ollama or another self-hosted server,
or a paid provider with an explicit opt-in), and the first feature explains Sysmon command lines
as labelled, logged suggestions (ADR 0015). See [ROADMAP.md](ROADMAP.md).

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
