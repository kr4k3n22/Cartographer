#!/usr/bin/env bash
# Brings up the core stack and checks that it is healthy, isolated and persistent.
# Usage: scripts/smoke-test.sh   (expects a populated .env and built images)
# Runs as its own compose project with fresh volumes, which are removed afterwards.
# Stop any other Cartographer stack on the same port first.
set -euo pipefail

project="${CARTOGRAPHER_SMOKE_PROJECT:-cartographer-smoke}"
compose() { docker compose -p "$project" "$@"; }
jar="$(mktemp)"
# A throwaway reference folder holding the test MMDB (documentation address ranges only).
refdir="$(mktemp -d)"
backupdir="$(mktemp -d)"
cp apps/api/tests/fixtures/reference_test.mmdb "$refdir/"
chmod 755 "$refdir" && chmod 644 "$refdir/reference_test.mmdb"
export CARTOGRAPHER_REFERENCE_PATH="$refdir"
target="${project}-scan-target"
trap 'docker rm -f "$target" >/dev/null 2>&1 || true; compose --profile discovery down -v >/dev/null 2>&1 || true; rm -f "$jar"; rm -rf "$refdir" "$backupdir"' EXIT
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

page="$(curl -s --noproxy '*' "$base/login")"
for t in harbor graphite evergreen ember lagoon dusk sandstone glacier rosewood contrast; do
  printf '%s' "$page" | grep -qF "[data-theme=\"$t\"][data-mode=\"dark\"]" || fail "theme $t missing from page"
done
printf '%s' "$page" | grep -Eq 'https?://[^"]*\.(css|woff2?)' && fail "page references an external stylesheet or font"
echo "ok: all ten themes served inline, no external styles or fonts"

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

# Evidence: upload an Nmap XML file through the web proxy, let the worker parse it, and check
# that automatic map building (ADR 0032, on by default) accepted the new hosts and placed them
# in an inferred segment on the workspace's Network map.
upload() { curl -s --noproxy '*' -b "$jar" -c "$jar" -X POST -H "X-CSRF-Token: $csrf" \
  -H 'Content-Type: application/octet-stream' --data-binary "@$1" \
  "$base/api/v1/workspaces/$ws/evidence?filename=$(basename "$1")"; }
ev="$(upload apps/api/tests/fixtures/nmap_small.xml | python3 -c 'import json,sys; print(json.load(sys.stdin)["evidence"]["id"])')" \
  || fail "evidence upload"
for _ in $(seq 1 30); do
  st="$(api GET "/workspaces/$ws/evidence/$ev" | python3 -c 'import json,sys; print(json.load(sys.stdin)["latest_job"]["status"])')"
  [ "$st" = "succeeded" ] && break
  [ "$st" = "failed" ] && fail "import job failed"
  sleep 1
done
[ "$st" = "succeeded" ] || fail "import job did not finish (status $st)"
[ "$(api GET "/workspaces/$ws/observations?state=accepted" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')" = "2" ] \
  || fail "expected 2 accepted observations"
[ "$(api GET "/workspaces/$ws/observations?state=pending" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')" = "0" ] \
  || fail "automatic map building left new hosts pending"
auto_map="$(api GET "/workspaces/$ws/maps" | python3 -c 'import json,sys; print(next(m["id"] for m in json.load(sys.stdin) if m["auto_built"]))')" \
  || fail "no automatically built map"
api GET "/workspaces/$ws/maps/$auto_map" | python3 -c '
import json, sys
d = json.load(sys.stdin)
boxes = [n for n in d["nodes"] if n["segment_id"]]
hosts = [n for n in d["nodes"] if n["asset_id"]]
assert len(boxes) == 1 and len(hosts) == 2, d["nodes"]
assert d["segments"][0]["source_kind"] == "inference", d["segments"]
' || fail "unexpected automatically built map"
echo "ok: evidence stored, parsed by the worker, hosts placed in an inferred segment on the map"

# Packet capture: the worker hands it to the Zeek analyzer container and stores what it reports.
pc="$(upload apps/api/tests/fixtures/synthetic.pcap | python3 -c 'import json,sys; print(json.load(sys.stdin)["evidence"]["id"])')" \
  || fail "capture upload"
for _ in $(seq 1 60); do
  st="$(api GET "/workspaces/$ws/evidence/$pc" | python3 -c 'import json,sys; j=json.load(sys.stdin)["latest_job"]; print(j["status"] if j else "none")')"
  [ "$st" = "succeeded" ] && break
  [ "$st" = "failed" ] && fail "capture import failed: $(api GET "/workspaces/$ws/evidence/$pc")"
  sleep 1
done
[ "$st" = "succeeded" ] || fail "capture import did not finish (status $st)"
summary="$(api GET "/workspaces/$ws/traffic/summary?evidence_id=$pc")"
printf '%s' "$summary" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["conversations"] == 4, s
# tcp_syn: the SYN and SYN-ACK header values from tcp-syn.zeek (ADR 0037).
assert s["events_by_protocol"] == {"dns": 1, "http": 1, "tls": 1, "tcp_syn": 2}, s
' || fail "unexpected traffic summary: $summary"
echo "ok: packet capture reconstructed by Zeek (4 sessions, DNS, HTTP, TLS and TCP SYN events)"

# Historical imports: a Zeek conn.log and a Splunk tstats export, then a two-window comparison.
wait_job() {
  for _ in $(seq 1 30); do
    st="$(api GET "/workspaces/$ws/evidence/$1" | python3 -c 'import json,sys; j=json.load(sys.stdin)["latest_job"]; print(j["status"] if j else "none")')"
    [ "$st" = "succeeded" ] && return 0
    [ "$st" = "failed" ] && fail "import of $1 failed: $(api GET "/workspaces/$ws/evidence/$1")"
    sleep 1
  done
  fail "import of $1 did not finish (status $st)"
}
zl="$(upload apps/api/tests/fixtures/zeek_conn.log | python3 -c 'import json,sys; print(json.load(sys.stdin)["evidence"]["id"])')" \
  || fail "zeek log upload"
wait_job "$zl"
sp="$(upload apps/api/tests/fixtures/splunk_tstats_pairs.csv | python3 -c 'import json,sys; e=json.load(sys.stdin)["evidence"]; assert e["detected_format"]=="flow_csv", e; print(e["id"])')" \
  || fail "flow csv upload"
wait_job "$sp"
cmp_out="$(api GET "/workspaces/$ws/traffic/compare?a_start=2025-12-12T00:00:00Z&a_end=2025-12-13T00:00:00Z&b_start=2025-12-13T00:00:00Z&b_end=2025-12-14T00:00:00Z&evidence_id=$sp")"
printf '%s' "$cmp_out" | python3 -c '
import json, sys
c = json.load(sys.stdin)
assert c["new_in_b"]["total"] == 1 and c["not_seen_in_b"]["total"] == 1, c
assert c["changed"]["items"][0]["b_records"] == 40, c
' || fail "unexpected window comparison: $cmp_out"
echo "ok: Zeek log and Splunk export imported; time windows compared"

# Entity resolution: a shared MAC is proposed, merged, and the merge undone.
for n in smoke-dup-a smoke-dup-b; do
  api POST "/workspaces/$ws/assets" \
    "{\"name\":\"$n\",\"asset_type\":\"plc\",\"identifiers\":[{\"kind\":\"mac\",\"value\":\"02:00:00:5e:00:01\"}]}" \
    | grep -q "\"$n\"" || fail "create $n"
done
pair="$(api GET "/workspaces/$ws/resolution/candidates" | python3 -c '
import json, sys
c = [x for x in json.load(sys.stdin) if x["asset_a"]["name"].startswith("smoke-dup")]
assert len(c) == 1 and c[0]["confidence"] == "high", c
print(c[0]["asset_a"]["id"], c[0]["asset_b"]["id"])')" || fail "merge candidate not proposed"
read -r dup_a dup_b <<<"$pair"
action="$(api POST "/workspaces/$ws/resolution/merge" "{\"source_asset_id\":\"$dup_a\",\"target_asset_id\":\"$dup_b\",\"reason\":\"smoke test\"}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || fail "merge"
[ "$(curl -s --noproxy '*' -b "$jar" -o /dev/null -w '%{http_code}' "$base/api/v1/workspaces/$ws/assets/$dup_a")" = "404" ] \
  || fail "merged asset still listed"
api POST "/workspaces/$ws/resolution/actions/$action/undo" | grep -q '"not_restored":{}' || fail "undo merge"
api GET "/workspaces/$ws/assets/$dup_a" | grep -q '"smoke-dup' || fail "merged asset not restored"
echo "ok: duplicate proposed with evidence, merged, and merge undone"

# Baselines: learn one day of the imported traffic, then list what the next day added.
bl="$(api POST "/workspaces/$ws/baselines" '{"name":"Smoke day one","train_start":"2025-12-12T00:00:00Z","train_end":"2025-12-13T00:00:00Z"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || fail "create baseline"
for _ in $(seq 1 30); do
  st="$(api GET "/workspaces/$ws/baselines/$bl" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
  [ "$st" = "ready" ] && break
  [ "$st" = "failed" ] && fail "baseline failed: $(api GET "/workspaces/$ws/baselines/$bl")"
  sleep 1
done
[ "$st" = "ready" ] || fail "baseline did not finish (status $st)"
api GET "/workspaces/$ws/baselines/$bl/deviations?start=2025-12-13T00:00:00Z&end=2025-12-14T00:00:00Z" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["total"] > 0 and all(x["reason"] for x in d["items"]), d
' || fail "baseline deviations"
echo "ok: baseline computed by the worker and the next day compared with it"

# Reference data: the administrator loads the MMDB from the read-only folder through the worker.
ref="$(api POST /admin/ip-reference '{"filename":"reference_test.mmdb","attribution":"smoke"}')"
ref_id="$(printf '%s' "$ref" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || fail "load reference: $ref"
for _ in $(seq 1 30); do
  st="$(api GET /admin/ip-reference | python3 -c "import json,sys; print(next(s['status'] for s in json.load(sys.stdin)['sets'] if s['id']=='$ref_id'))")"
  [ "$st" = "ready" ] && break
  [ "$st" = "failed" ] && fail "reference load failed: $(api GET /admin/ip-reference)"
  sleep 1
done
[ "$st" = "ready" ] || fail "reference load did not finish"
echo "ok: ASN and country data loaded from the read-only reference folder"

# Device notes: a note is written, edited with its history kept, and recorded in the audit log.
asset_id="$(api GET "/workspaces/$ws/assets?q=smoke-host" | python3 -c 'import json,sys; print(json.load(sys.stdin)["items"][0]["id"])')" \
  || fail "find smoke-host"
note="$(api POST "/workspaces/$ws/assets/$asset_id/notes" '{"body":"Racked in cabinet 2"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" \
  || fail "create note"
api PATCH "/workspaces/$ws/notes/$note" '{"body":"Racked in cabinet 3","version":1}' | grep -q '"revisions":1' || fail "edit note"
api GET "/workspaces/$ws/notes/$note/revisions" | grep -q 'cabinet 2' || fail "note history"
api GET "/workspaces/$ws/audit?object_id=$note" | grep -q 'asset_note.updated' || fail "note audit"
echo "ok: device note written, edited with history, and audited"

# Device profile and network overview come back for the asset and the baseline built above.
api GET "/workspaces/$ws/assets/$asset_id/profile" | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert p["baseline"] is not None and isinstance(p["accounts"], list), p
' || fail "device profile"
api GET "/workspaces/$ws/baselines/$bl/summary" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s and all("top" in f for f in s.values()), s
' || fail "baseline network overview"
echo "ok: device profile and network overview"

# Server roles: an assessment runs over the stored traffic and its results are listed.
api POST "/workspaces/$ws/role-assessments" '{}' | python3 -c '
import json, sys
r = json.load(sys.stdin)
assert r["assessed"] >= 1, r
' || fail "role assessment"
api GET "/workspaces/$ws/role-assessments" | python3 -c '
import json, sys
p = json.load(sys.stdin)
assert p["total"] >= 1 and all(0 <= i["server_score"] <= 1 for i in p["items"]), p
' || fail "list role assessments"
echo "ok: server roles assessed from stored traffic"

# Hunting views read the stored connections; coverage lists techniques by tactic.
for view in admin edge rare; do
  api GET "/workspaces/$ws/hunting/$view" | python3 -c '
import json, sys
r = json.load(sys.stdin)
assert isinstance(r["records"], int) and r["truncated"] is False, r
' || fail "hunting view $view"
done
api GET "/workspaces/$ws/hunting/coverage" | python3 -c '
import json, sys
r = json.load(sys.stdin)
ids = {t["technique"] for t in r["techniques"]}
assert {"T1021.001", "T1003.001"} <= ids and "MITRE" in r["attribution"], r
' || fail "ATT&CK coverage"
echo "ok: hunting views and ATT&CK coverage"

# Hunt notebook: a hunt, a note and a saved view computed by the server, then concluded.
hunt="$(api POST "/workspaces/$ws/hunts" '{"title":"Smoke hunt","techniques":["T1071"]}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["hunt"]["id"])')" || fail "create hunt"
api POST "/workspaces/$ws/hunts/$hunt/entries" '{"kind":"note","body":"Checked the latest week."}' \
  | grep -q '"kind":"note"' || fail "hunt note"
api POST "/workspaces/$ws/hunts/$hunt/entries" '{"kind":"view","view":"rare"}' | python3 -c '
import json, sys
e = json.load(sys.stdin)["entries"][-1]
assert e["view"] == "rare" and e["snapshot_records"] >= 1 and e["window_start"], e
' || fail "save view to hunt"
api POST "/workspaces/$ws/hunts/$hunt/conclude" '{"outcome":"nothing_found","conclusion":"Smoke.","version":1}' \
  | grep -q '"status":"concluded"' || fail "conclude hunt"
echo "ok: hunt notebook with a note and a saved view, concluded"

# Display time zone: saved on the account, checked again after the restart below.
api PUT /auth/me/preferences '{"time_zone":"America/New_York"}' \
  | grep -q '"time_zone":"America/New_York"' || fail "save time zone"
[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -b "$jar" -X PUT \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" \
  --data '{"time_zone":"Not a zone"}' "$base/api/v1/auth/me/preferences")" = "422" ] \
  || fail "invalid time zone was accepted"
echo "ok: time zone preference"

# Active discovery is off by default: nothing can be scanned.
api GET "/workspaces/$ws/discovery/status" | grep -q '"enabled":false' || fail "discovery should be off"
[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -b "$jar" -X POST -H 'Content-Type: application/json' \
  -H "X-CSRF-Token: $csrf" --data '{"profile":"inventory","targets":["192.0.2.1"],"authorization":"smoke test","acknowledged":true}' \
  "$base/api/v1/workspaces/$ws/scan-jobs")" = "409" ] || fail "scan accepted while discovery is off"
echo "ok: active discovery off by default"

# With a locally built scanner image (never published; see ADR 0014), run one real scan of a
# throwaway container on the scanner's network.
if docker image inspect cartographer-scanner:local >/dev/null 2>&1; then
  uid="$(printf '%s' "$me" | python3 -c 'import json,sys; print(json.load(sys.stdin)["user"]["id"])')"
  CARTOGRAPHER_DISCOVERY_ENABLED=true compose --profile discovery up -d --wait --wait-timeout 180 \
    || fail "start with discovery"
  wait_healthy
  docker run -d --name "$target" --network "${project}_scan" --read-only --cap-drop ALL \
    --entrypoint python3 "cartographer-backend:${CARTOGRAPHER_VERSION:-dev}" -m http.server 8080 >/dev/null \
    || fail "start scan target"
  tip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$target")"
  CARTOGRAPHER_DISCOVERY_ENABLED=true CARTOGRAPHER_SCANNER_ALLOWED="$tip/32" \
    compose --profile discovery up -d --wait --wait-timeout 120 cartographer-scanner || fail "scanner"
  api POST "/workspaces/$ws/discovery/scopes" "{\"cidr\":\"$tip/32\",\"kind\":\"allow\"}" \
    | grep -q '"kind":"allow"' || fail "add discovery scope"
  api PUT "/workspaces/$ws/members/$uid/scanning" '{"allowed":true}' | grep -q '"can_scan":true' \
    || fail "grant scanning"
  api POST "/workspaces/$ws/scan-jobs" "{\"profile\":\"tcp_services\",\"targets\":[\"$tip\"],\"ports\":\"8080\",\"authorization\":\"smoke test scan\",\"acknowledged\":true}" \
    | grep -q '"status":"queued"' || fail "request scan"
  for _ in $(seq 1 60); do
    jobs="$(api GET "/workspaces/$ws/scan-jobs")"
    printf '%s' "$jobs" | grep -q '"import_status":"succeeded"' && break
    printf '%s' "$jobs" | grep -q '"status":"failed"' && fail "scan failed: $jobs"
    sleep 2
  done
  printf '%s' "$jobs" | grep -q '"observations":1' || fail "scan result not parsed: $jobs"
  api GET "/workspaces/$ws/audit" | grep -q 'scan_job.succeeded' || fail "scan not audited"
  docker rm -f "$target" >/dev/null
  compose --profile discovery rm -sf cartographer-scanner >/dev/null 2>&1
  compose up -d --wait --wait-timeout 180 || fail "back to discovery off"
  wait_healthy
  echo "ok: authorized scan of a test container, stored as evidence and parsed for review"
else
  echo "skip: no locally built cartographer-scanner:local image, real scan not run"
fi

# Live ingestion: a Sysmon source pushes a gzip batch through the web origin with its token.
src="$(api POST "/workspaces/$ws/ingest-sources" '{"name":"Smoke Sysmon","kind":"sysmon"}')"
ingest_token="$(printf '%s' "$src" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')" || fail "create live source: $src"
src_id="$(printf '%s' "$src" | python3 -c 'import json,sys; print(json.load(sys.stdin)["source"]["id"])')"
batch="$(mktemp)"
gzip -c apps/api/tests/fixtures/sysmon_winlogbeat.ndjson > "$batch"
push() { curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $1" \
  -H 'Content-Type: application/x-ndjson' -H 'Content-Encoding: gzip' --data-binary "@$batch" "$base/api/v1/ingest"; }
[ "$(push "$ingest_token")" = "202" ] || fail "live batch was not accepted"
[ "$(push cgi_not-a-real-token)" = "401" ] || fail "bad ingest token was not rejected"
for _ in $(seq 1 30); do
  n="$(api GET "/workspaces/$ws/traffic/endpoint-events?ingest_source_id=$src_id" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')"
  [ "$n" != "0" ] && break
  sleep 1
done
[ "$n" = "7" ] || fail "expected 7 endpoint events from the live batch, got $n"
api GET "/workspaces/$ws/traffic/summary?ingest_source_id=$src_id" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["conversations"] == 2 and s["sources"][0]["batches"] == 1, s
' || fail "live batch traffic summary"
api POST "/workspaces/$ws/ingest-sources/$src_id/revoke" | grep -q '"revoked_at":"' || fail "revoke live source"
[ "$(push "$ingest_token")" = "401" ] || fail "revoked token still accepted"
rm -f "$batch"
echo "ok: live Sysmon batch pushed with a token, parsed, and the token revoked"

# Detections over the live Sysmon batch: Word starting an encoded PowerShell is two rule matches,
# and the process chain for that PowerShell comes back from its GUID.
api GET "/workspaces/$ws/detections?start=2025-12-12T00:00:00Z&end=2025-12-13T00:00:00Z" | python3 -c '
import json, sys
rules = {h["rule"] for h in json.load(sys.stdin)["items"]}
assert {"office_child_shell", "lolbin_command"} <= rules, rules
' || fail "detections over the live batch"
api GET "/workspaces/$ws/traffic/process-tree?process_guid=%7B11111111-0000-0000-0000-000000000001%7D" | python3 -c '
import json, sys
t = json.load(sys.stdin)
assert t["process"]["image"].lower().endswith("powershell.exe") and t["missing_parent"], t
' || fail "process chain"
echo "ok: detection rules matched the live batch and the process chain was rebuilt"

# A 25 MB file goes up in chunks (the web server buffers single bodies) and must arrive intact.
big="$(mktemp)"
head -c 26214400 /dev/urandom > "$big"
want="$(sha256sum "$big" | cut -d' ' -f1)"
sess="$(api POST "/workspaces/$ws/uploads" "{\"filename\":\"big.bin\",\"size\":26214400}")"
up="$(printf '%s' "$sess" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || fail "start upload: $sess"
chunk="$(printf '%s' "$sess" | python3 -c 'import json,sys; print(json.load(sys.stdin)["chunk_size"])')"
part="$(mktemp)"
for ((off = 0; off < 26214400; off += chunk)); do
  dd if="$big" of="$part" bs="$chunk" skip=$((off / chunk)) count=1 status=none
  code="$(curl -s --noproxy '*' -b "$jar" -o /dev/null -w '%{http_code}' -X PUT -H "X-CSRF-Token: $csrf" \
    -H 'Content-Type: application/octet-stream' --data-binary "@$part" \
    "$base/api/v1/workspaces/$ws/uploads/$up?offset=$off")"
  [ "$code" = "200" ] || fail "chunk at $off returned $code"
done
got="$(api POST "/workspaces/$ws/uploads/$up/complete" | python3 -c 'import json,sys; print(json.load(sys.stdin)["evidence"]["sha256"])')" || true
rm -f "$big" "$part"
[ "$got" = "$want" ] || fail "25 MB chunked upload arrived altered (got ${got:-nothing})"
echo "ok: 25 MB chunked upload stored with matching SHA-256"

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
api GET /auth/me | grep -q '"time_zone":"America/New_York"' || fail "time zone lost across restart"
api GET "/workspaces/$ws/evidence/$ev/content" | cmp -s - apps/api/tests/fixtures/nmap_small.xml \
  || fail "stored evidence changed or was lost across restart"
echo "ok: data, session and audit trail persist across restart"

# Backup and restore (ADR 0028): back up, change something, restore, and check the change is gone
# while everything from before the backup, evidence included, is back.
COMPOSE_PROJECT_NAME="$project" scripts/backup.sh "$backupdir" >/dev/null || fail "backup"
api POST "/workspaces/$ws/assets" '{"name":"after-backup","asset_type":"server"}' \
  | grep -q '"after-backup"' || fail "create asset after backup"
COMPOSE_PROJECT_NAME="$project" scripts/restore.sh "$backupdir"/cartographer-*.tar --yes >/dev/null \
  || fail "restore"
wait_healthy
assets="$(api GET "/workspaces/$ws/assets")"
printf '%s' "$assets" | grep -q '"smoke-host"' || fail "asset missing after restore"
printf '%s' "$assets" | grep -q '"after-backup"' && fail "restore did not roll back a later change"
api GET "/workspaces/$ws/evidence/$ev/content" | cmp -s - apps/api/tests/fixtures/nmap_small.xml \
  || fail "evidence differs after restore"
previous="$(compose exec -T cartographer-postgres psql -U cartographer -d postgres -qtAc \
  "SELECT datname FROM pg_database WHERE datname LIKE 'cartographer_before_restore_%'")"
[ -n "$previous" ] || fail "previous database was not kept"
compose exec -T cartographer-postgres dropdb -U cartographer "$previous"
echo "ok: backup and restore round trip"

# The head revision: the one no other migration revises. Numbers alone are not enough, because
# a branch merged out of order is re-chained after a higher-numbered revision.
revisions=$(sed -n 's/^revision: str = "\(.*\)"$/\1/p' apps/api/migrations/versions/*.py | sort)
parents=$(sed -n 's/^down_revision: str | None = "\(.*\)"$/\1/p' apps/api/migrations/versions/*.py | sort -u)
head=$(comm -23 <(printf '%s\n' "$revisions") <(printf '%s\n' "$parents"))
[ "$(printf '%s\n' "$head" | wc -l)" -eq 1 ] || fail "expected one migration head, found: $head"
[ "$(compose exec -T cartographer-postgres psql -U cartographer -d cartographer -qtAc \
  "SELECT version_num FROM alembic_version")" = "$head" ] || fail "migrations not applied (expected $head)"
echo "ok: migrations at head"
echo "smoke test passed"
