#!/usr/bin/env bash
# Restore a backup made by scripts/backup.sh (ADR 0028). Replaces all data in this stack.
#
# Usage: scripts/restore.sh <cartographer-YYYYMMDDTHHMMSSZ.tar> --yes
#
# Steps: check the file's checksum and every file inside it, add its evidence to the store,
# restore the database under a temporary name, stop the app, swap the databases, apply any newer
# migrations, and start the app again. The previous database is kept, renamed, until you drop it.
# A backup made by a newer Cartographer than this one is refused.
set -euo pipefail

[ $# -ge 1 ] || { echo "Usage: $0 <backup.tar> --yes" >&2; exit 2; }
file="$(realpath "$1")"
[ -f "$file" ] || { echo "No such file: $file" >&2; exit 2; }
if [ "${2:-}" != "--yes" ]; then
  echo "This replaces all Cartographer data in this stack with the backup $file." >&2
  echo "The current database is kept under another name. Run again with --yes to go ahead." >&2
  exit 2
fi
cd "$(dirname "$0")/.."
compose() { docker compose "$@"; }
ops() { compose --profile ops run --rm --no-deps -T cartographer-ops python -m cartographer.cli "$@"; }
sql() { compose exec -T cartographer-postgres psql -U cartographer -d postgres -v ON_ERROR_STOP=1 -qAt "$@"; }

if [ -f "$file.sha256" ]; then
  echo "Checking the file checksum..."
  (cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256")
fi

compose up -d --wait cartographer-postgres
echo "Verifying every file in the backup..."
ops backup-verify < "$file"

echo "Adding the backup's evidence to the store..."
ops restore-evidence < "$file"

stamp="$(date -u +%Y%m%d%H%M%S)"
staging="cartographer_restore_$stamp"
previous="cartographer_before_restore_$stamp"
echo "Restoring the database as $staging..."
sql -c "CREATE DATABASE $staging OWNER cartographer"
if ! tar -xOf "$file" database.dump \
  | compose exec -T cartographer-postgres pg_restore -U cartographer -d "$staging" --exit-on-error --single-transaction; then
  sql -c "DROP DATABASE IF EXISTS $staging"
  echo "The database restore failed; nothing was changed." >&2
  exit 1
fi

running="$(compose ps --services --status running | grep -v '^cartographer-postgres$' || true)"
echo "Stopping the app..."
# shellcheck disable=SC2086
[ -z "$running" ] || compose --profile '*' stop $running
sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'cartographer' AND pid <> pg_backend_pid()" >/dev/null
sql -c "ALTER DATABASE cartographer RENAME TO $previous"
sql -c "ALTER DATABASE $staging RENAME TO cartographer"

echo "Applying migrations and starting the app..."
compose run --rm cartographer-migrate >/dev/null
if [ -n "$running" ]; then
  # shellcheck disable=SC2086
  compose --profile '*' up -d --wait $running
else
  compose up -d --wait
fi
echo "Restored from $file."
echo "The previous database is kept as $previous. When you are satisfied, drop it with:"
echo "  docker compose exec cartographer-postgres dropdb -U cartographer $previous"
