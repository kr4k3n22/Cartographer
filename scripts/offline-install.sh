#!/usr/bin/env bash
# Install Cartographer from an unpacked offline bundle (ADR 0028). Makes no network connections.
#
# Usage (from the unpacked bundle):  scripts/offline-install.sh
#
# Checks every file against SHA256SUMS, loads the images, and writes .env with new random
# passwords if there is none. Then start the stack with `docker compose up -d`.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f SHA256SUMS ] && [ -f images.tar.gz ] || { echo "Run this from an unpacked offline bundle." >&2; exit 2; }

echo "Checking files..."
sha256sum --quiet --strict -c SHA256SUMS
echo "Loading images..."
gunzip -c images.tar.gz | docker load

secret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
if [ ! -f .env ]; then
  umask 077
  sed -e "s/^CARTOGRAPHER_DB_PASSWORD=.*/CARTOGRAPHER_DB_PASSWORD=$(secret)/" \
      -e "s/^CARTOGRAPHER_QUEUE_PASSWORD=.*/CARTOGRAPHER_QUEUE_PASSWORD=$(secret)/" .env.example > .env
  cat offline.env >> .env
  echo "Wrote .env with new database and queue passwords."
elif ! grep -q '^COMPOSE_FILE=.*compose.offline.yml' .env; then
  cat offline.env >> .env
  echo "Added the offline settings to the existing .env."
fi
echo
echo "Next: docker compose up -d"
echo "Then read the one-time setup token with: docker compose logs cartographer-migrate"
