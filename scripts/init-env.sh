#!/usr/bin/env bash
# Create .env for a new install, with generated passwords.
#
# Usage: scripts/init-env.sh
#
# Copies .env.example to .env if there is no .env yet, then fills in CARTOGRAPHER_DB_PASSWORD
# and CARTOGRAPHER_QUEUE_PASSWORD where they are empty. A password that is already set is never
# changed: the database keeps the password from its first start, so changing it in .env alone
# would lock the stack out of its own data. Safe to run again.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example."
fi
chmod 600 .env

random_password() {
  # 32 letters and digits from the kernel's random source; no other tools needed.
  local out=""
  while [ "${#out}" -lt 32 ]; do
    out="$out$(head -c 64 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${out:0:32}"
}

fill() {
  local name="$1" value tmp
  if grep -Eq "^${name}=.+" .env; then
    echo "$name is already set; left as it is."
    return
  fi
  value="$(random_password)"
  tmp="$(mktemp .env.XXXXXX)"
  if grep -Eq "^${name}=" .env; then
    awk -v n="$name" -v v="$value" 'index($0, n "=") == 1 { print n "=" v; next } { print }' .env > "$tmp"
  else
    { cat .env; printf '%s=%s\n' "$name" "$value"; } > "$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" .env
  echo "Generated $name."
}

fill CARTOGRAPHER_DB_PASSWORD
fill CARTOGRAPHER_QUEUE_PASSWORD

echo "Done. Review the other settings in .env, then run: docker compose up -d --build"
