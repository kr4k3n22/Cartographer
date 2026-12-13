#!/usr/bin/env bash
# Brings up the core stack and checks that it is healthy, isolated and persistent.
# Usage: scripts/smoke-test.sh   (expects a populated .env and built images)
# Runs as its own compose project with fresh volumes, which are removed afterwards.
# Stop any other Cartographer stack on the same port first.
set -euo pipefail

project="${CARTOGRAPHER_SMOKE_PROJECT:-cartographer-smoke}"
compose() { docker compose -p "$project" "$@"; }
jar="$(mktemp)"
trap 'compose down -v >/dev/null 2>&1 || true; rm -f "$jar"' EXIT
port="${CARTOGRAPHER_HTTP_PORT:-8080}"
base="http://127.0.0.1:${port}"

fail() { echo "FAIL: $*" >&2; compose ps -a >&2; compose logs --tail=50 >&2; exit 1; }

wait_healthy() {
  for _ in $(seq 1 60); do
    if [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$base/api/v1/ready")" = "200" ]; then
      return 0
    fi
    sleep 2
  done
  fail "stack did not become ready"
}

compose up -d --wait --wait-timeout 180 || fail "compose up --wait"
wait_healthy
echo "ok: stack ready"

curl -s --noproxy '*' "$base/status" | grep -q "Service status" || fail "web status page"
echo "ok: web serves status page"

# First run: the migrate job prints a one-time setup token; use it to create the administrator.
token="$(compose logs cartographer-migrate 2>/dev/null | grep -o 'valid 24 hours): [A-Za-z0-9_-]*' | tail -1 | awk '{print $NF}')"
[ -n "$token" ] || fail "migrate job did not print a setup token"
pw="smoke-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
me="$(curl -s --noproxy '*' -c "$jar" -X POST -H 'Content-Type: application/json' "$base/api/v1/setup" --data "{\"token\":\"$token\",\"username\":\"smokeadmin\",\"display_name\":\"Smoke admin\",\"password\":\"$pw\"}")"
csrf="$(printf '%s' "$me" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')" \
  || fail "first-run setup: $me"
api() { curl -s --noproxy '*' -b "$jar" -c "$jar" -X "$1" -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $csrf" ${3:+--data "$3"} "$base/api/v1$2"; }
ws="$(api POST /workspaces '{"name":"Smoke workspace"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" \
  || fail "create workspace"
api POST "/workspaces/$ws/assets" \
  '{"name":"smoke-host","asset_type":"server","identifiers":[{"kind":"ipv4","value":"192.0.2.10"}]}' \
  | grep -q '"smoke-host"' || fail "create asset"
[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$base/api/v1/workspaces/$ws/assets")" = "401" ] \
  || fail "anonymous request was not rejected"
echo "ok: first-run setup, login session, workspace and asset"

[ "$(compose exec -T cartographer-worker python -c \
  'from cartographer.worker.tasks import ping; print(ping.delay().get(timeout=20))')" = "pong" ] \
  || fail "worker round trip"
echo "ok: worker round trip"

if compose exec -T cartographer-api python -c \
  "import urllib.request; urllib.request.urlopen('https://example.com', timeout=3)" 2>/dev/null; then
  fail "API container reached the internet; backend network must be internal"
fi
echo "ok: backend has no outbound route"

compose exec -T cartographer-postgres psql -U cartographer -d cartographer -qtAc \
  "CREATE TABLE IF NOT EXISTS smoke_persistence (v text); INSERT INTO smoke_persistence VALUES ('kept');" >/dev/null
compose down
compose up -d --wait --wait-timeout 180 || fail "compose up after restart"
wait_healthy
[ "$(compose exec -T cartographer-postgres psql -U cartographer -d cartographer -qtAc \
  "SELECT v FROM smoke_persistence LIMIT 1; DROP TABLE smoke_persistence;")" = "kept" ] \
  || fail "data did not survive restart"
api GET "/workspaces/$ws/assets" | grep -q '"smoke-host"' || fail "asset did not survive restart"
api GET "/workspaces/$ws/audit" | grep -q 'asset.created' || fail "audit trail missing after restart"
echo "ok: data, session and audit trail persist across restart"

[ "$(compose exec -T cartographer-postgres psql -U cartographer -d cartographer -qtAc \
  "SELECT version_num FROM alembic_version")" = "0002_m1_core" ] || fail "migrations not applied"
echo "ok: migrations at head"
echo "smoke test passed"
