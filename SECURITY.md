# Security policy

Cartographer stores sensitive incident evidence. Please report vulnerabilities privately through
GitHub's "Report a vulnerability" (Security tab) rather than opening a public issue.

Include what you found, how to reproduce it, and the version or commit. You will get an
acknowledgment, and fixes for confirmed issues are released with a note in CHANGELOG.md.

## Current security posture (M0)

- No default passwords: Compose will not start until database and queue passwords are set.
- Only the web container publishes a port, bound to 127.0.0.1 by default.
- API, worker, database and queue sit on an internal Docker network with no route out.
- All containers run with a read-only root filesystem, all capabilities dropped (Postgres gets
  back the few it needs to drop privileges at start), `no-new-privileges`, and memory and process
  limits. Application containers run as UID 10001.
- Strict Content-Security-Policy with no external origins.
- Local accounts with Argon2id password hashes, a one-time setup token for the first
  administrator, account lockout after repeated failures, idle and absolute session expiry, and
  CSRF tokens on every state-changing request.
- Workspace isolation is enforced twice: by membership checks in the API and by Postgres row-level
  security on every workspace-scoped table, so a missed check in code still returns no rows.
- Every change is written to an append-only audit table; a database trigger rejects updates and
  deletes on it.
- CSV export prefixes cells that start with `=`, `+`, `-`, `@` or a control character so
  spreadsheets do not evaluate them.
- Uploaded evidence is stored write-once by SHA-256 on a volume the worker mounts read-only, and
  is re-hashed before parsing. XML is parsed with DTDs and entities disabled; malformed files fail
  the whole import. Evidence is only ever served back as a download, never rendered.
- Parsed results are kept as observations until an analyst accepts them, and accepted values keep
  a pointer to the evidence they came from.
- Packet captures are analysed by unmodified Zeek in a separate container with no database
  credentials, read-only access to evidence, no network route out, and time and memory limits.
  The worker sends it only a hash. Values Zeek reports are length-capped and shown as text.
- Zeek logs and flow CSVs are read as text with line, row and decompressed-size limits; gzip
  input is capped at 8 GiB decompressed. The Splunk export queries are text for analysts to run
  themselves; Cartographer never connects to Splunk or any other log platform.
- Live sources push batches with a per-source bearer token. Only a SHA-256 of each token is
  stored, the token is shown once, and it can be replaced or revoked at any time. Each source acts
  as its own service account, which cannot sign in and is a member of one workspace only, so a
  leaked token can add evidence to that workspace and nothing else. Every batch is stored as
  evidence with an audit event. There is no per-source rate limit yet (ADR 0007).
- Sysmon command lines, paths and registry values are stored and shown as text and are never
  run or rendered as HTML.
- There is no TLS termination in the stack yet. Forwarders send tokens with every batch, so put
  live ingestion behind TLS before sensors send over a network you do not trust. Keep it bound to 127.0.0.1, or put it behind your
  own TLS reverse proxy and set `CARTOGRAPHER_COOKIE_SECURE=true`. Single sign-on and MFA are not
  implemented.

This project has not had an independent security assessment and makes no compliance claims.
