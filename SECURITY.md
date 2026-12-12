# Security policy

CARTOGRAPH stores sensitive incident evidence. Please report vulnerabilities privately through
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
- Authentication does not exist yet. It arrives in M1. Do not expose an M0 deployment to a network.

This project has not had an independent security assessment and makes no compliance claims.
