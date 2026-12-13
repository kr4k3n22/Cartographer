# Changelog

## Unreleased

### Added
- M2 evidence framework and file imports:
  - Write-once evidence store keyed by SHA-256, with uploader, time, description and source, and
    a database trigger that keeps content fields from changing. Downloads are attachments only.
  - Chunked uploads for large files (the web proxy buffers single requests), with progress in
    the UI.
  - Import jobs run by the worker as the uploading user, with status, counts, warnings, errors
    and retry. A file already imported is not imported again.
  - Nmap XML parser (hosts, addresses, hostnames, ports, services, OS guesses) and inventory CSV
    parser. Unsafe XML and truncated files are rejected whole.
  - Host and service observations kept apart from assets, with suggested matches. Analysts
    accept as new, link to an existing asset, or reject, one at a time or in bulk.
  - Accepted identifiers record the evidence they came from and the time they were seen; the
    asset panel lists the evidence and observed services for each asset.
  - ADR 0003 on evidence storage, jobs and observations.
- Fixed: after first-run setup the browser was sent back to the setup page by a cached answer.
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
