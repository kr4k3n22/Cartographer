# ADR 0030: Folder sources, reading logs already on the host

- Status: accepted (2026-12-19).

## Context

Many sites already have Zeek running on the same box, or on a box whose log directory is
mounted there. Its rotated logs sit in `/opt/zeek/logs/<date>/conn.<from>-<to>.log.gz`. Until now
the only ways to get them into Cartographer were to upload each file or to set up a forwarder
that pushes them over HTTP (ADR 0007). Both copy data that is already on disk, and the forwarder
is one more thing to install and look after. Cartographer is not a SIEM: it needs the logs to
build and check the map, not to become their long-term home.

The rules still hold: every record traces back to hashed evidence, imported data is untrusted,
the core makes no outbound connections, and workspace isolation is enforced in the database.

## Decisions

**The operator mounts one folder read-only.** `CARTOGRAPHER_LOG_FOLDER` (default
`./log-folder`) is mounted at `/var/lib/cartographer/logs:ro` into the API and the worker.
Nothing in Cartographer can write to it, so files are never moved, renamed or deleted.

**A folder source is a live source with a folder instead of a token.** It has a name, a kind
(Zeek or Sysmon), a path under the log folder and its own service account, like a push source.
`ingest_sources` gains `folder_path`; a source has either a token hash or a folder, enforced by a
check constraint. Everything that already works per source carries over: batches listed on the
Live sources page, Traffic filtered by source, "Map it", no repeated host proposals.

**Read in place, verified by hash.** Each finished file is hashed and recorded as an evidence item
with `external_path` set to its path under the log folder. The bytes are not copied into the
evidence store. Parsing, CSV header reads and downloads all go through one function that resolves
the path, refuses anything that resolves outside the log folder (including through a symbolic
link), and the import job and the download re-check the SHA-256 first. If the file was changed or
removed, the job fails with that reason and the download answers 409; nothing is read from a file
that no longer matches its record. `external_path` is covered by the same trigger that keeps the
other content columns of an evidence item from changing.

**What counts as finished.** Zeek writes its open logs under `current/` and rotates them into
dated folders. A scan skips any folder named `current`, hidden files and folders, symbolic links
and anything that is not a regular file, and files modified within
`CARTOGRAPHER_FOLDER_SETTLE_SECONDS` (two minutes by default). Zeek sources read files named
after the logs the parser knows (`conn`, `dns`, `ssl`, `http`, `dhcp`, `smb_*`, `kerberos`,
`dce_rpc`, `rdp`, `ssh`, `weird`), plain or gzip, TSV or JSON. Sysmon sources read `.json`,
`.ndjson` and `.jsonl`, plain or gzip. The content is still sniffed; a file that is not the
source's format is skipped with a note.

**Each file is looked at once.** `folder_source_files` records every file a scan considered, by
path, size and modification time, with the outcome (read, duplicate, skipped, failed) and a note.
A later scan skips that exact version. A file whose bytes are already stored in the workspace is
recorded as a duplicate and points at that evidence. A file that changes later has a new size or
time and is read as new evidence. One scan reads at most `CARTOGRAPHER_FOLDER_MAX_FILES_PER_SCAN`
files (200) and files up to `CARTOGRAPHER_FOLDER_MAX_FILE_BYTES` (4 GiB), so a large backlog is
worked through over several scans.

**Scheduling.** The worker runs Celery's scheduler (`celery worker -B`). Every
`CARTOGRAPHER_FOLDER_SCAN_SECONDS` (60) it lists active folder sources through a
`SECURITY DEFINER` function that returns only source id, workspace and service account, the same
pattern as the token lookup in ADR 0007, and queues one scan per source. Each scan runs as that
source's service account under row-level security, and takes a transaction-level advisory lock so
two scans of one source never overlap. "Scan now" on the Live sources page queues one at once.

**Who may add one.** A workspace administrator who is also a system administrator. The log
folder belongs to the whole installation, so letting any workspace administrator point their
workspace at any part of it would cross workspace lines. The list of folders to choose from is
only shown to system administrators.

## Consequences

- Backups (ADR 0028) contain the database records and hashes of files read in place, but not the
  files: they stay in the operator's folder, under the operator's retention. If Zeek's log
  rotation deletes old files, the records and everything derived from them stay, but the original
  can no longer be downloaded or re-parsed. Sites that need Cartographer to keep its own copy
  should keep using a forwarder (ADR 0007) or upload the files.
- Packet captures are not read from folders: the packet analyzer reads only the evidence store.
- A file is parsed once it stops changing. Logs reach the map up to one rotation interval plus the
  settle time after they are written; a forwarder is the faster path when that matters.
- The worker container now also runs the scheduler. With more than one worker container, only one
  should run with `-B`.
