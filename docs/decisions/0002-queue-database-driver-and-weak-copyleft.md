# ADR 0002: Job queue, database driver and weak-copyleft libraries

- Status: proposed (2026-12-12); the weak-copyleft rule needs owner approval

## Queue server: Valkey instead of Redis

Redis 8 and later is offered under RSALv2, SSPLv1 or AGPLv3. Valkey is the Linux Foundation fork
of Redis 7.2 under BSD-3-Clause and speaks the same protocol. The Compose service keeps the name
`cartograph-redis` from the spec, but runs `valkey/valkey:9.2.2-alpine3.25`. Switching back is a
one-line image change.

## Job runner: Celery

The spec allowed Celery or Dramatiq. Dramatiq is LGPL-3.0; Celery is BSD-3-Clause and supports
late acknowledgment, retries and Redis-protocol brokers. Celery is used.

## Weak-copyleft libraries

ADR 0001 said copyleft code does not enter linked dependencies without approval. Two cases came up
in M0:

- `psycopg` 3 (LGPL-3.0): the standard PostgreSQL driver for SQLAlchemy and the only mature one
  with fast COPY support, which bulk evidence ingestion will need. The permissive alternatives are
  `pg8000` (BSD, pure Python, slower) and `asyncpg` (Apache-2.0, async only).
- `@img/sharp-libvips-*` (LGPL-3.0): optional native image library that Next.js installs.
- MPL-2.0 packages (`certifi`, `fqdn`, `pathspec`, build-time `lightningcss`): file-level copyleft,
  used unmodified.

Proposed rule: LGPL and MPL-2.0 libraries are allowed when used unmodified and loaded as separate,
replaceable packages, each listed in `scripts/check_licenses.py` with a reason. GPL and AGPL code is
never linked. This keeps CARTOGRAPH's own code Apache-2.0; the obligation is to ship the
libraries' license texts and not modify them without publishing the changes.
