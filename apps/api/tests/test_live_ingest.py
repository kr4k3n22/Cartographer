"""Live ingest: Sysmon and Zeek parsing, the push endpoint, tokens and isolation."""

import gzip
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db

from cartographer.core.evidence import detect_format
from cartographer.core.models import EvidenceFormat
from cartographer.core.parsers import sysmon, zeek_log

FIXTURES = Path(__file__).parent / "fixtures"
WINLOGBEAT = FIXTURES / "sysmon_winlogbeat.ndjson"


def _by_log(records: list[dict[str, Any]], log: str) -> list[dict[str, Any]]:
    return [r for r in records if r.get("_log") == log]


def test_sysmon_winlogbeat_events_become_connections_dns_and_endpoint_events() -> None:
    recs = list(sysmon.records(WINLOGBEAT))
    summary = recs[-1]["_summary"]
    assert summary["process_creations"] == 1 and summary["network_connections"] == 2
    assert summary["process_access"] == 1 and summary["file_creations"] == 1
    assert summary["registry_changes"] == 1 and summary["dns_queries"] == 1
    # Event 5, the notes.txt file and the Security-log event are skipped and counted.
    assert summary["skipped_events"] == 2 and summary["not_sysmon"] == 1
    assert summary["malformed"] == 1 and summary["computers"] == ["ws-07.corp.test"]

    conns = _by_log(recs, "conn")
    assert [(c["id.orig_h"], c["id.resp_h"], c["id.resp_p"]) for c in conns] == [
        ("10.20.1.7", "203.0.113.50", 443),
        ("10.20.1.9", "10.20.1.7", 3389),
    ]
    kinds = [e["kind"] for e in _by_log(recs, "endpoint")]
    assert kinds == [
        "process_create",
        "network_connect",
        "network_connect",
        "process_access",
        "file_create",
        "registry_set",
        "dns_query",
    ]
    proc = _by_log(recs, "endpoint")[0]
    assert proc["parent_image"].endswith("WINWORD.EXE") and "-enc" in proc["command_line"]
    access = next(e for e in _by_log(recs, "endpoint") if e["kind"] == "process_access")
    assert access["target"].endswith("lsass.exe") and access["granted_access"] == "0x1010"
    # The logging machine's name goes to the local end: the source when it initiated the
    # connection, the destination when it accepted one.
    hints = _by_log(recs, "host_hint")
    assert {"ip": "10.20.1.7", "host_name": "ws-07.corp.test"} in [
        {k: h[k] for k in ("ip", "host_name") if k in h} for h in hints
    ]
    assert any(
        h.get("ip") == "10.20.1.9" and h.get("dns_name") == "admin-01.corp.test" for h in hints
    )
    dns = _by_log(recs, "dns")[0]
    assert dns["query"] == "update.example-cdn.test"
    assert dns["answers"] == ["edge.example-cdn.test", "203.0.113.50"]


def test_sysmon_other_shapes() -> None:
    recs = list(sysmon.records(FIXTURES / "sysmon_events_utf16.json"))
    conn = _by_log(recs, "conn")[0]
    assert (conn["id.orig_h"], conn["id.resp_p"], conn["proto"]) == ("10.30.0.4", 53, "udp")
    recs = list(sysmon.records(FIXTURES / "sysmon_fluentbit.ndjson"))
    ep = _by_log(recs, "endpoint")[0]
    assert ep["image"].endswith("certutil.exe") and ep["resp_h"] == "198.51.100.7"
    assert _by_log(recs, "host_hint")[0]["host_name"] == "hmi-02"


def test_detection_tells_sysmon_from_zeek() -> None:
    assert detect_format(WINLOGBEAT.read_bytes()[:8192], "x.json") == EvidenceFormat.SYSMON
    head = (FIXTURES / "sysmon_events_utf16.json").read_bytes()[:8192]
    assert detect_format(head, "export.json") == EvidenceFormat.SYSMON
    gz = gzip.compress(WINLOGBEAT.read_bytes())[:8192]
    assert detect_format(gz, "batch.json.gz") == EvidenceFormat.SYSMON


ZEEK_BATCH = [
    {"_path": "conn", "ts": 1765530000.0, "uid": "Ck1", "id.orig_h": "10.20.1.7",
     "id.orig_p": 50000, "id.resp_h": "10.20.0.10", "id.resp_p": 88, "proto": "tcp",
     "conn_state": "SF", "orig_bytes": 400, "resp_bytes": 1200},
    {"ts": 1765530000.1, "uid": "Ck1", "id.orig_h": "10.20.1.7", "id.orig_p": 50000,
     "id.resp_h": "10.20.0.10", "id.resp_p": 88, "request_type": "TGS",
     "client": "alice/CORP.TEST", "service": "MSSQLSvc/db01.corp.test:1433", "success": True,
     "cipher": "rc4-hmac"},
    {"ts": 1765530001.0, "uid": "Cd1", "id.orig_h": "10.20.1.7", "id.orig_p": 50001,
     "id.resp_h": "10.20.0.10", "id.resp_p": 135, "endpoint": "drsuapi",
     "operation": "DRSGetNCChanges", "named_pipe": "135"},
]  # fmt: skip


def test_zeek_batches_as_array_or_wrapped_lines(tmp_path: Path) -> None:
    array = tmp_path / "batch.json"
    array.write_text(json.dumps(ZEEK_BATCH))
    recs = list(zeek_log.records(array, array.name))
    assert [r["_log"] for r in recs[:-1]] == ["conn", "kerberos", "dce_rpc"]
    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(
        "\n".join(json.dumps({"message": json.dumps(r), "host": "sensor-1"}) for r in ZEEK_BATCH)
    )
    recs = list(zeek_log.records(wrapped, wrapped.name))
    assert [r["_log"] for r in recs[:-1]] == ["conn", "kerberos", "dce_rpc"]


# --- API ------------------------------------------------------------------------------------


def _push(admin: Client, token: str | None, body: bytes, **headers: str) -> Any:
    h = {"Content-Type": "application/x-ndjson", **headers}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    return admin.http.post("/api/v1/ingest", content=body, headers=h)


@requires_db
def test_live_source_lifecycle(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    reviewer = member(api, admin, ws, "reviewer")
    denied = reviewer.post(f"{base}/ingest-sources", json={"name": "x", "kind": "sysmon"})
    assert denied.status_code == 403

    r = admin.post(f"{base}/ingest-sources", json={"name": "Plant Windows hosts", "kind": "sysmon"})
    assert r.status_code == 201, r.text
    token = r.json()["token"]
    source = r.json()["source"]
    assert token.startswith("cgi_") and source["token_prefix"] == token[:8]
    assert "token" not in reviewer.get(f"{base}/ingest-sources").json()[0]
    dup = admin.post(f"{base}/ingest-sources", json={"name": "Plant Windows hosts", "kind": "zeek"})
    assert dup.status_code == 409

    body = WINLOGBEAT.read_bytes()
    assert _push(admin, None, body).status_code == 401
    assert _push(admin, "cgi_wrong", body).status_code == 401
    r = _push(admin, token, body)
    assert r.status_code == 202, r.text
    first = r.json()
    assert first["queued"] is True and inline_worker == ["succeeded"]
    again = _push(admin, token, body).json()
    assert again == {"evidence_id": first["evidence_id"], "duplicate": True, "queued": False}

    # Live batches stay out of the evidence list unless asked for by source.
    assert admin.get(f"{base}/evidence").json() == []
    batches = admin.get(f"{base}/evidence", params={"ingest_source_id": source["id"]}).json()
    assert len(batches) == 1 and batches[0]["detected_format"] == "sysmon"
    assert batches[0]["uploaded_by_name"] == "Live source: Plant Windows hosts"
    assert batches[0]["latest_job"]["stats"]["endpoint_events"] == 7

    events = admin.get(f"{base}/traffic/endpoint-events", params={"kind": "process_access"}).json()
    assert events["total"] == 1 and events["items"][0]["target"].endswith("lsass.exe")
    chain = admin.get(
        f"{base}/traffic/endpoint-events",
        params={"process_guid": "{11111111-0000-0000-0000-000000000001}"},
    ).json()
    assert {e["kind"] for e in chain["items"]} >= {"process_create", "network_connect"}
    summary = admin.get(f"{base}/traffic/summary", params={"ingest_source_id": source["id"]}).json()
    assert summary["conversations"] == 2
    assert [s["filename"] for s in summary["sources"]] == ["Plant Windows hosts (live)"]
    obs = admin.get(f"{base}/observations").json()["items"]
    ws07 = next(o for o in obs if o["label"] == "ws-07.corp.test")
    assert {"kind": "hostname", "value": "ws-07"} not in ws07["data"]["identifiers"]
    assert {"kind": "fqdn", "value": "ws-07.corp.test"} in ws07["data"]["identifiers"]
    assert ws07["data"]["hostnames"][0]["type"] == "reported by the host"

    # A later batch with the same hosts does not propose them again.
    later = body.replace(b"2025-12-12 09:00:02.500", b"2025-12-12 09:30:02.500")
    r = _push(admin, token, gzip.compress(later), **{"Content-Encoding": "gzip"})
    assert r.status_code == 202, r.text
    batch = admin.get(f"{base}/evidence/{r.json()['evidence_id']}").json()
    assert batch["latest_job"]["stats"]["hosts_already_proposed"] >= 1
    assert batch["filename"].endswith(".json.gz")
    assert len(admin.get(f"{base}/observations").json()["items"]) == len(obs)

    # The service account cannot sign in or be given a password.
    service = admin.get("/api/v1/users").json()
    svc = next(u for u in service if u["id"] == source["service_user_id"])
    assert svc["is_service"] is True
    login = admin.http.post(
        "/api/v1/auth/login", json={"username": svc["username"], "password": "anything at all"}
    )
    assert login.status_code == 401
    reset = admin.post(
        f"/api/v1/users/{svc['id']}/password", json={"new_password": "a long new password 1"}
    )
    assert reset.status_code == 409
    assert admin.patch(f"/api/v1/users/{svc['id']}", json={"is_active": True}).status_code == 409
    members = admin.get(f"{base}/members").json()
    assert next(m for m in members if m["user_id"] == svc["id"])["is_service"] is True
    assert (
        admin.put(f"{base}/members/{svc['id']}", json={"role": "workspace_admin"}).status_code
        == 409
    )
    assert admin.delete(f"{base}/members/{svc['id']}").status_code == 409
    assert svc["id"] not in {u["id"] for u in admin.get("/api/v1/directory").json()}

    # A new token replaces the old one; revoking stops the source.
    r = admin.post(f"{base}/ingest-sources/{source['id']}/token")
    new_token = r.json()["token"]
    assert _push(admin, token, b'{"a":1}\n').status_code == 401
    assert _push(admin, new_token, b'{"a":1}\n').status_code == 202
    assert admin.post(f"{base}/ingest-sources/{source['id']}/revoke").json()["revoked_at"]
    assert _push(admin, new_token, b'{"a":2}\n').status_code == 401
    listed = admin.get(f"{base}/ingest-sources").json()[0]
    # A batch with nothing this parser reads is a warning on the job, not a failure.
    assert listed["batches"] == 3 and listed["failed_jobs"] == 0 and listed["last_error"] == ""

    actions = {e["action"] for e in admin.get(f"{base}/audit").json()["items"]}
    assert {"ingest_source.created", "ingest_source.token_replaced", "ingest_source.revoked",
            "evidence.received"} <= actions  # fmt: skip


@requires_db
def test_live_batches_stay_in_their_workspace(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    other = admin.post("/api/v1/workspaces", json={"name": "Other site"}).json()
    token = admin.post(
        f"/api/v1/workspaces/{ws}/ingest-sources", json={"name": "Sensor", "kind": "zeek"}
    ).json()["token"]
    body = "\n".join(json.dumps(r) for r in ZEEK_BATCH).encode()
    r = _push(admin, token, body)
    assert r.status_code == 202, r.text
    assert inline_worker == ["succeeded"]
    kerb = admin.get(
        f"/api/v1/workspaces/{ws}/traffic/events", params={"protocol": "kerberos"}
    ).json()
    assert kerb["total"] == 1 and "rc4-hmac" in kerb["items"][0]["summary"]
    rpc = admin.get(
        f"/api/v1/workspaces/{ws}/traffic/events", params={"protocol": "dce_rpc"}
    ).json()
    assert rpc["items"][0]["detail"]["operation"] == "DRSGetNCChanges"

    assert (
        admin.get(f"/api/v1/workspaces/{other['id']}/traffic/summary").json()["conversations"] == 0
    )
    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(f"/api/v1/workspaces/{ws}/ingest-sources").status_code == 404
    assert (
        outsider.get(
            f"/api/v1/workspaces/{other['id']}/evidence", params={"ingest_source_id": ws}
        ).json()
        == []
    )


@requires_db
def test_batch_limits(admin: Client, workspace: dict[str, Any]) -> None:
    token = admin.post(
        f"/api/v1/workspaces/{workspace['id']}/ingest-sources",
        json={"name": "Limits", "kind": "zeek"},
    ).json()["token"]
    assert _push(admin, token, b"").status_code == 422
    big = b"x" * (8 * 1024 * 1024 + 1)
    assert _push(admin, token, big).status_code == 413
    assert _push(admin, token, b"{}", **{"Content-Encoding": "br"}).status_code == 415
    assert _push(admin, token, b"{}", **{"Content-Encoding": "gzip"}).status_code == 422


@pytest.mark.parametrize("value", ["Basic abc", "Bearer", "bearer cgi_"])
@requires_db
def test_bad_authorization_headers(admin: Client, value: str) -> None:
    r = admin.http.post("/api/v1/ingest", content=b"{}", headers={"Authorization": value})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
