# ADR 0003: Evidence storage, import jobs and observations

- Status: accepted for M2 (2026-12-13)

## Context

From M2 on, facts enter the model from files: Nmap XML and inventory CSV now, packet captures and
logs later. The spec requires that every attribute can be traced to the evidence or analyst that
set it, that re-importing a file changes nothing, that malformed files are rejected with a reason
rather than half-imported, and that imported content is treated as untrusted.

## Decisions

**Content-addressed, write-once storage.** Uploaded bytes are stored on the `evidence-data` volume
under their SHA-256 (`ab/cd/<hash>`), made read-only, and never rewritten. The database row
(`evidence_items`) records the hash, size, uploader, time and the analyst's description of where
the file came from. A trigger rejects changes to the hash, size, name, format and uploader
columns. The worker mounts the volume read-only and re-checks the hash before parsing.

**One evidence record per file per workspace.** Uploading the same bytes again into a workspace
returns the existing record. The same bytes in another workspace get their own record, so
workspace isolation never depends on shared rows.

**Chunked uploads for anything over 8 MiB.** The Next.js server that fronts the API buffers each
request body in memory and truncates it at 10 MB. Large files therefore go up as 4 MiB chunks
appended in order (`POST /uploads`, `PUT /uploads/{id}?offset=N`, `POST /uploads/{id}/complete`);
the API hashes the assembled file on completion. A single-request upload must match its
Content-Length exactly, so a body cut off in transit is refused instead of stored. Measured: a
25 MiB file sent in chunks through the web proxy arrives with a matching hash; a 600 MiB single request through
a route handler exhausted a 300 MiB web container, which is why that approach was dropped.

**Jobs.** Parsing runs in the Celery worker as an `import_jobs` row (queued, running, succeeded,
failed) with the parser version, counts, warnings and error. The worker opens its database session
as the uploading user, so row-level security applies to the worker too. A succeeded import is not
repeated; a failed one can be retried and keeps its history. If the queue is down at upload time
the job stays queued and the Parse button resubmits it.

**Observations, not edits.** Parsers never write assets. Each host in a file becomes a
`host_observations` row (with `service_observations` for its ports) holding what the file said,
with a suggested match when an existing asset shares a MAC, hostname, FQDN or name (an IP alone is
reported but treated as weak). An analyst accepts it as a new asset, links it to an existing asset,
or rejects it. Accepting adds identifiers whose source is the observation and whose `source_ref`
is `evidence:<id>`, with `valid_from` set to the scan time. It never overwrites names, types,
criticality or other values an analyst set.

**Hostile input.** XML is parsed with defusedxml (PSF-2.0): DTDs and entities are refused, which
blocks entity expansion and external entity attacks. Strings are length-capped, host and port
counts are bounded, and a truncated or malformed file fails the whole job. Files with no parser
are stored and can be downloaded, always as `application/octet-stream` attachments with
`nosniff` and a sandboxing CSP, never rendered.

## Consequences

- The evidence volume must be backed up with the database; a backup of one without the other
  breaks the hash links. Backup tooling is M8.
- Deleting evidence is not offered yet. Retention and legal-hold rules need a decision first.
- Orphaned chunked uploads are cleaned up when the next upload starts in the same workspace after
  24 hours, not on a timer.
