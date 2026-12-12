# CARTOGRAPH

CARTOGRAPH is a self-hosted network intelligence platform for defensive analysts. It builds an
evidence-linked model of an unfamiliar network from manual notes, packet captures, logs, exports
and authorized scans, and keeps track of where every fact came from.

**Status: M0 (foundations).** The core services start, talk to each other and pass health checks.
Mapping, imports and analysis are not implemented yet. See [ROADMAP.md](ROADMAP.md).

## Quick start

Requires Docker Engine 24+ with the Compose plugin. Nothing else is installed on the host.

```sh
git clone https://github.com/kr4k3n22/Cartographer.git
cd Cartographer
cp .env.example .env      # then set CARTOGRAPH_DB_PASSWORD and CARTOGRAPH_QUEUE_PASSWORD
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. The page lists each core service and whether it is reachable.
Compose refuses to start until both passwords in `.env` are set; there are no default passwords.

To check a running stack end to end (health, worker round trip, no outbound network, persistence
across restart):

```sh
scripts/smoke-test.sh
```

More detail, including restart behavior, volumes and troubleshooting, is in
[docs/deployment.md](docs/deployment.md).

## Layout

| Path | Contents |
| --- | --- |
| `apps/api` | Python backend: FastAPI service, Celery worker and Alembic migrations (one image, three commands) |
| `apps/web` | Next.js web UI (strict TypeScript) |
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
