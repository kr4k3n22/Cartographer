import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _push

pytestmark = requires_db

T0 = datetime(2026, 10, 5, 9, tzinfo=UTC)


def _conn(n: int, orig: str, resp: str, port: int, proto: str = "tcp", state: str = "SF") -> str:
    ts = T0 + timedelta(minutes=n)
    return json.dumps(
        {
            "ts": ts.timestamp(), "uid": f"C{n}{orig}{port}", "id.orig_h": orig,
            "id.orig_p": 50000 + n, "id.resp_h": resp, "id.resp_p": port, "proto": proto,
            "duration": 1.0, "orig_bytes": 100, "resp_bytes": 200, "conn_state": state,
        }
    )  # fmt: skip


def _kerberos(n: int, orig: str, dc: str) -> str:
    return json.dumps(
        {
            "ts": (T0 + timedelta(minutes=n)).timestamp(), "uid": f"K{n}", "id.orig_h": orig,
            "id.orig_p": 49000, "id.resp_h": dc, "id.resp_p": 88, "request_type": "AS",
            "client": f"user{n}@CORP.TEST", "service": "krbtgt/CORP.TEST", "success": True,
        }
    )  # fmt: skip


def _records() -> bytes:
    lines, n = [], 0
    for c in range(12):
        client = f"10.30.1.{c + 10}"
        lines.append(_conn(n := n + 1, client, "10.30.0.10", 443))  # web
        lines.append(_conn(n := n + 1, client, "10.30.0.30", 88))  # DC
        lines.append(_conn(n := n + 1, client, "10.30.0.30", 389))
        lines.append(_kerberos(n := n + 1, client, "10.30.0.30"))
        if c < 6:
            lines.append(_conn(n := n + 1, client, "10.30.0.40", 5060, "udp"))  # VoIP
        if c < 4:
            lines.append(_conn(n := n + 1, client, "10.30.0.20", 1433))  # SQL Server
    # The workstation only connects out; refused attempts to it are not "answered".
    for peer in ("10.30.0.10", "10.30.0.20", "10.30.0.30"):
        lines.append(_conn(n := n + 1, "10.30.0.50", peer, 443))
    lines.append(_conn(n := n + 1, "10.30.1.10", "10.30.0.50", 22, state="REJ"))
    return ("\n".join(lines) + "\n").encode()


def _asset(admin: Client, base: str, name: str, kind: str, ip: str) -> str:
    r = admin.post(
        f"{base}/assets",
        json={"name": name, "asset_type": kind, "identifiers": [{"kind": "ipv4", "value": ip}]},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["asset"]["id"])


def test_server_role_inference_and_review(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ids = {
        "web": _asset(admin, base, "web-01", "unknown", "10.30.0.10"),
        "db": _asset(admin, base, "db-01", "database_server", "10.30.0.20"),
        "dc": _asset(admin, base, "dc-01", "unknown", "10.30.0.30"),
        "pbx": _asset(admin, base, "pbx", "unknown", "10.30.0.40"),
        "ws": _asset(admin, base, "ws-50", "workstation", "10.30.0.50"),
    }
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _records())
    assert inline_worker == ["succeeded"]

    reviewer = member(api, admin, ws, "reviewer")
    assert reviewer.post(f"{base}/role-assessments", json={}).status_code == 403
    r = admin.post(f"{base}/role-assessments", json={})
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["assessed"] == 5 and run["pending"] == 3
    # The default window is the 30 days up to the newest session.
    assert datetime.fromisoformat(run["window_end"]) > T0

    items = reviewer.get(f"{base}/role-assessments", params={"limit": 50}).json()["items"]
    by = {i["asset_name"]: i for i in items}
    web, dc, db, pbx, wks = by["web-01"], by["dc-01"], by["db-01"], by["pbx"], by["ws-50"]
    assert web["state"] == "pending" and web["suggested_type"] == "web_server"
    assert web["roles"][0]["role"] == "web" and web["server_score"] > 0.6
    signal = web["roles"][0]["signals"][0]
    assert signal["clients"] == 13 and signal["evidence_ids"] and "443/tcp" in signal["detail"]
    assert (
        dc["roles"][0]["role"] == "domain_controller"
        and dc["suggested_type"] == "domain_controller"
    )
    assert any(s["kind"] == "protocol" for s in dc["roles"][0]["signals"])
    assert pbx["roles"][0]["role"] == "voip" and pbx["suggested_type"] == "voip_server"
    # Already recorded as a database server: shown for reference, nothing to review.
    assert db["state"] == "informational" and db["roles"][0]["role"] == "database"
    assert wks["state"] == "informational" and wks["roles"] == [] and wks["server_score"] < 0.2
    assert wks["basis"]["outbound_peers"] == 3 and wks["basis"]["inbound_clients"] == 0

    pending = reviewer.get(f"{base}/role-assessments", params={"state": "pending"}).json()
    assert pending["total"] == 3
    scores = [i["server_score"] for i in pending["items"]]
    assert scores == sorted(scores, reverse=True)

    # Nothing changed the assets yet.
    assert admin.get(f"{base}/assets/{ids['web']}").json()["asset_type"] == "unknown"
    assert reviewer.post(f"{base}/role-assessments/{web['id']}/accept", json={}).status_code == 403

    r = admin.post(f"{base}/role-assessments/{web['id']}/accept", json={"note": "checked IIS"})
    assert r.status_code == 200 and r.json()["state"] == "accepted"
    assert admin.get(f"{base}/assets/{ids['web']}").json()["asset_type"] == "web_server"
    assert admin.post(f"{base}/role-assessments/{web['id']}/accept", json={}).status_code == 409
    r = admin.post(f"{base}/role-assessments/{dc['id']}/accept", json={"asset_type": "server"})
    assert r.status_code == 200
    assert admin.get(f"{base}/assets/{ids['dc']}").json()["asset_type"] == "server"
    r = admin.post(
        f"{base}/role-assessments/{pbx['id']}/reject", json={"note": "SIP trunk test box"}
    )
    assert r.json()["state"] == "rejected"
    assert admin.get(f"{base}/assets/{ids['pbx']}").json()["asset_type"] == "unknown"

    events = admin.get(f"{base}/audit", params={"limit": 100}).json()["items"]
    actions = [e["action"] for e in events]
    assert "role_assessment.run" in actions and "role_assessment.rejected" in actions
    assert actions.count("role_assessment.accepted") == 2
    assert any(
        e["action"] == "asset.updated" and "role assessment" in json.dumps(e.get("new") or {})
        for e in events
    )

    # Running again does not ask about a type an analyst already rejected.
    again = admin.post(f"{base}/role-assessments", json={"asset_ids": [ids["pbx"]]}).json()
    assert again["assessed"] == 1 and again["pending"] == 0
    latest = reviewer.get(f"{base}/role-assessments", params={"asset_id": ids["pbx"]}).json()
    assert latest["items"][0]["state"] == "informational"
    assert latest["items"][0]["basis"]["previously_rejected"] == "voip_server"

    bad = admin.post(
        f"{base}/role-assessments",
        json={"start": T0.isoformat(), "end": (T0 + timedelta(days=100)).isoformat()},
    )
    assert bad.status_code == 422

    other = admin.post("/api/v1/workspaces", json={"name": "Other roles ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    obase = f"/api/v1/workspaces/{other['id']}"
    assert outsider.get(f"{base}/role-assessments").status_code == 404
    assert outsider.post(f"{obase}/role-assessments/{dc['id']}/reject", json={}).status_code == 404
    assert (
        outsider.post(f"{obase}/role-assessments", json={"asset_ids": [ids["web"]]}).status_code
        == 404
    )
