# Deployment (M0)

## Prerequisites

Docker Engine 24 or later with the Compose v2 plugin, on Linux, Docker Desktop or WSL2. About 2 GB
of free memory. No other host software.

## First run

1. `cp .env.example .env` and set `CARTOGRAPH_DB_PASSWORD` and `CARTOGRAPH_QUEUE_PASSWORD`.
2. `docker compose up -d --build`.
3. Open `http://127.0.0.1:8080` (change with `CARTOGRAPH_BIND_ADDRESS` and `CARTOGRAPH_HTTP_PORT`).

Start order is enforced with health checks: Postgres and Valkey become healthy, then
`cartograph-migrate` applies migrations and exits, then the API and worker start, then the web UI.
An administrator account and setup wizard arrive with authentication in M1.

## Services

| Service | Purpose | Network | Persistent data |
| --- | --- | --- | --- |
| cartograph-web | Web UI, proxies `/api/*` to the API | backend + frontend; publishes 8080 | none |
| cartograph-api | REST API | backend (internal) | none |
| cartograph-worker | Background jobs (Celery) | backend (internal) | none |
| cartograph-migrate | Runs `alembic upgrade head`, then exits | backend (internal) | none |
| cartograph-postgres | Authoritative data | backend (internal) | `postgres-data` volume |
| cartograph-redis | Job queue (Valkey) | backend (internal) | `queue-data` volume |

The `backend` network is marked internal, so those containers cannot reach the internet or the
host's LAN. Only the web container is reachable from the host.

## Health

- `GET /api/v1/health`: the API process is up.
- `GET /api/v1/ready`: the API can reach Postgres and the queue; returns 503 and names the failed
  dependency otherwise.
- `docker compose ps` shows each container's health.

## Restart and persistence

Every long-running service uses `restart: unless-stopped`. Data lives in the two named volumes and
survives `docker compose down` and host reboots. `docker compose down -v` deletes it.

## Troubleshooting

- `set CARTOGRAPH_DB_PASSWORD in .env`: the `.env` file is missing a required value.
- Web page shows "API unreachable": run `docker compose ps` and `docker compose logs cartograph-api`.
- Changing `CARTOGRAPH_DB_PASSWORD` after first start does not change the password stored in the
  existing database volume. Change it in Postgres first, or recreate the volume.
- Building behind a TLS-inspecting proxy: pass the proxy CA as a build secret, for example
  `docker build --secret id=build_ca,src=/path/to/ca.pem -t cartograph-backend:dev apps/api`.
  The certificate is not copied into the image.

## Not yet covered

Offline installation from saved images, backup and restore, TLS termination and the optional
profiles (scanner, packet analysis, AI) arrive in later milestones.
