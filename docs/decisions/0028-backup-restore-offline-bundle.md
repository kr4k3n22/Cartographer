# ADR 0028: Backup, restore and offline bundle

- Status: accepted (2026-12-17).

## Context

The 1.0 milestone (M8) needs an install that works on a host with no internet access, and a
backup an operator can trust to bring the system back. Cartographer's data is in two places that
must stay in step: PostgreSQL and the evidence store, where files are named by SHA-256 and
database rows point at them. The install guide had manual `pg_dump` and `tar` steps that did
not check anything and needed a throwaway Alpine image.

## Decisions

- **One backup file.** A backup is a tar stream: `database.dump` (PostgreSQL custom format),
  `evidence/<sha256>` for every evidence file the database refers to, and `manifest.json` last,
  holding each member's size and SHA-256, the schema revision, the Cartographer version and
  time. Evidence that is missing from the store, or no longer matches its hash, is listed in the
  manifest and left out, so damage is reported rather than copied.
- **Who does what.** `pg_dump` and `pg_restore` run in the database container, so the client
  always matches the server version. A new `cartographer-ops` service (backend image, profile
  `ops`, same hardening as the other backend services) runs `python -m cartographer.cli backup`,
  `backup-verify` and `restore-evidence`, reading and writing the tar on stdin and stdout. It
  needs no scratch space or bind mount and writes nothing but the evidence volume.
- **Checked before it counts.** `scripts/backup.sh` reads the finished file back through
  `backup-verify` before reporting success and writes a `.sha256` next to it. Verification hashes
  every member, compares with the manifest, checks evidence against its own name, and refuses a
  schema revision this version does not know (a backup from a newer version).
- **Restore that can be undone.** `scripts/restore.sh` needs `--yes`. It verifies the backup,
  adds evidence files (each written to a temporary name, hashed, then moved into place; existing
  files are kept), restores the database into a temporary database, and only then stops the app,
  renames the current database to `cartographer_before_restore_<time>` and the restored one into
  place, runs migrations (so older backups are upgraded) and starts the services that were
  running. A failed `pg_restore` drops the temporary database and changes nothing.
- **Reading untrusted tar files.** The reader never calls `extractall`. Only regular files named
  `manifest.json`, `database.dump` or `evidence/<64 hex>` are accepted; links, directories and any
  other names stop the read. The manifest must be last and is size-capped.
- **Offline bundle.** `scripts/offline-bundle.sh` saves every image the stack runs with
  `docker save` (AI images with `--with-ai`), plus the compose file, docs, scripts and a
  `SHA256SUMS` file, into one tar with its own checksum. `compose.offline.yml` in the bundle sets
  `build: !reset null` and `pull_policy: never` on every service, so the target never builds or
  pulls. `scripts/offline-install.sh` checks every file, loads the images and writes `.env` with
  new random passwords. The Nmap scanner image is never in the bundle (ADR 0001); its source is,
  for the operator to build. Ollama models are not bundled.

## Limitations

- Restore replaces a whole install; there is no per-workspace export or import yet.
- The backup is not encrypted. Operators store it on encrypted media or wrap it with their own
  tooling; the install guide says to treat it as sensitive.
- Evidence files in the store but not in the backup are left in place after a restore. They are
  unreferenced and only use disk space.
- `!reset` needs Docker Compose 2.24 or newer on the target host.
- The bundle holds `linux/amd64` images when built on an amd64 host; there is no multi-arch
  bundle.
