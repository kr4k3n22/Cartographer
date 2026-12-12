#!/usr/bin/env bash
# Brings up the core stack and checks that it is healthy, isolated and persistent.
# Usage: scripts/smoke-test.sh   (expects a populated .env and built images)
set -euo pipefail

compose() { docker compose "$@"; }
port="${CARTOGRAPH_HTTP_PORT:-8080}"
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

curl -s --noproxy '*' "$base/" | grep -q "Service status" || fail "web status page"
echo "ok: web serves status page"

[ "$(compose exec -T cartograph-worker python -c \
  'from cartograph.worker.tasks import ping; print(ping.delay().get(timeout=20))')" = "pong" ] \
  || fail "worker round trip"
echo "ok: worker round trip"

if compose exec -T cartograph-api python -c \
  "import urllib.request; urllib.request.urlopen('https://example.com', timeout=3)" 2>/dev/null; then
  fail "API container reached the internet; backend network must be internal"
fi
echo "ok: backend has no outbound route"

compose exec -T cartograph-postgres psql -U cartograph -d cartograph -qtAc \
  "CREATE TABLE IF NOT EXISTS smoke_persistence (v text); INSERT INTO smoke_persistence VALUES ('kept');" >/dev/null
compose down
compose up -d --wait --wait-timeout 180 || fail "compose up after restart"
wait_healthy
[ "$(compose exec -T cartograph-postgres psql -U cartograph -d cartograph -qtAc \
  "SELECT v FROM smoke_persistence LIMIT 1; DROP TABLE smoke_persistence;")" = "kept" ] \
  || fail "data did not survive restart"
echo "ok: data persists across restart"

[ "$(compose exec -T cartograph-postgres psql -U cartograph -d cartograph -qtAc \
  "SELECT version_num FROM alembic_version")" = "0001_baseline" ] || fail "migrations not applied"
echo "ok: migrations at head"
echo "smoke test passed"
