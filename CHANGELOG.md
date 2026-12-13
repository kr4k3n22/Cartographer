# Changelog

## Unreleased

### Added
- M1 manual mapping core:
  - Local accounts with Argon2id, one-time setup token for the first administrator, cookie
    sessions with CSRF protection, lockout, password change and admin reset.
  - Accounts page for system administrators and an account page for changing your password.
  - Workspaces with workspace admin, lead analyst, analyst and reviewer roles, enforced in the API and by Postgres row-level
    security. Investigations as a workspace-scoped record.
  - Assets with time-scoped identifiers (IP, MAC, hostname, FQDN, serial and others), segments
    (subnet, VLAN, DMZ, external), and relationships with direction, protocol, port, confidence
    and verification state. Each record shows its source; manual entries are analyst assertions.
  - Duplicate warnings on create and import. Nothing is merged automatically.
  - Editable network map: place assets and segments, drag, resize segments, connect assets to
    create relationships, undo and redo moves, several maps per workspace.
  - Asset table with search, filters, sorting and paging; workspace search across assets,
    segments and identifiers.
  - Inventory CSV import with a dry-run preview, and CSV export with formula-injection guarding.
  - Append-only audit log with before and after values, viewable per workspace and per record.
- The smoke test now creates the administrator from the setup token, signs in, creates a
  workspace and asset, and checks they and the audit trail survive a restart.
- M0 foundations: monorepo layout, Apache-2.0 license, project docs and ADRs.
- Backend image (FastAPI API, Celery worker, Alembic baseline migration) with liveness and
  readiness endpoints.
- Next.js web UI with a live service status page.
- Hardened Docker Compose core stack: Postgres 17, Valkey 9, migrations, API, worker, web.
- CI: lint, type checks, unit tests, license allowlist, CycloneDX SBOMs, Compose smoke test.
