# Changelog

## Unreleased

### Added
- M0 foundations: monorepo layout, Apache-2.0 license, project docs and ADRs.
- Backend image (FastAPI API, Celery worker, Alembic baseline migration) with liveness and
  readiness endpoints.
- Next.js web UI with a live service status page.
- Hardened Docker Compose core stack: Postgres 17, Valkey 9, migrations, API, worker, web.
- CI: lint, type checks, unit tests, license allowlist, CycloneDX SBOMs, Compose smoke test.
