#!/usr/bin/env bash
# Back up Cartographer: the database and the evidence store, in one verified tar file (ADR 0028).
#
# Usage: scripts/backup.sh [output-directory]        (default: ./backups)
#
# Run with the stack up. The API keeps serving: pg_dump takes a consistent snapshot, and evidence
# files are write-once. The queue (Valkey) holds only transient jobs and is not backed up.
# The backup holds every workspace's data and evidence: store it like the live system.
set -euo pipefail

outdir="$(realpath -m "${1:-./backups}")"
cd "$(dirname "$0")/.."
compose() { docker compose "$@"; }
ops() { compose --profile ops run --rm --no-deps -T cartographer-ops python -m cartographer.cli "$@"; }

umask 077
mkdir -p "$outdir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
final="$outdir/cartographer-$stamp.tar"
work="$(mktemp -d "$outdir/.cartographer-$stamp.XXXXXX")"
trap 'rm -rf "$work"' EXIT

echo "Dumping the database..."
compose exec -T cartographer-postgres \
  pg_dump -U cartographer -d cartographer --format=custom --no-password > "$work/database.dump"
size="$(wc -c < "$work/database.dump" | tr -d ' ')"

echo "Writing the backup (database and evidence)..."
ops backup --db-size "$size" < "$work/database.dump" > "$work/backup.tar"
rm -f "$work/database.dump"

echo "Verifying..."
ops backup-verify < "$work/backup.tar"

mv "$work/backup.tar" "$final"
(cd "$outdir" && sha256sum "$(basename "$final")" > "$(basename "$final").sha256")
echo "Backup: $final"
