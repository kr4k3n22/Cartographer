import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _push
from test_roles import _asset

from cartographer.core import hunting

pytestmark = requires_db

T0 = datetime(2026, 11, 2, 8, tzinfo=UTC)
_n = 0


def _c(ts: datetime, orig: str, resp: str, port: int, state: str = "SF", size: int = 300) -> str:
    global _n
    _n += 1
    return json.dumps(
        {
            "ts": ts.timestamp(), "uid": f"H{_n}", "id.orig_h": orig,
            "id.orig_p": 40000 + _n % 9000,
            "id.resp_h": resp, "id.resp_p": port, "proto": "tcp", "duration": 0.5,
            "orig_bytes": size // 3, "resp_bytes": size - size // 3, "conn_state": state,
        }
    )  # fmt: skip


def _records() -> bytes:
    m = lambda k: T0 + timedelta(minutes=k)  # noqa: E731
    lines = [
        # Earlier week: the helpdesk host already used RDP on the DC.
        _c(T0 - timedelta(days=8), "10.30.1.10", "10.30.0.30", 3389),
        # This week: the same pair again (not new) ...
        _c(m(1), "10.30.1.10", "10.30.0.30", 3389),
        # ... an external source using SSH on an internal host ...
        _c(m(2), "192.0.2.50", "10.30.0.5", 22),
        # ... a refused RDP attempt, which is not activity.
        _c(m(3), "10.30.1.11", "10.30.0.31", 3389, state="REJ"),
    ]
    # One workstation reaching six hosts over SMB: fan-out, all new.
    lines += [_c(m(10 + i), "10.30.1.66", f"10.30.0.{40 + i}", 445) for i in range(6)]
    # Edge: two outside sources reach a web host; the firewall talks out and is managed over SSH.
    lines += [
        _c(m(20), "198.51.100.7", "10.30.0.80", 443),
        _c(m(21), "203.0.113.9", "10.30.0.80", 443),
        _c(m(22), "203.0.113.9", "10.30.0.90", 23, state="REJ"),
        _c(m(23), "10.30.0.1", "203.0.113.77", 4444),
        _c(m(24), "10.30.1.10", "10.30.0.1", 22),
    ]
    # A steady beacon every 15 minutes for three hours to a destination only one host uses.
    lines += [_c(m(30 + 15 * i), "10.30.1.20", "203.0.113.200", 443, size=180) for i in range(13)]
    # A destination three hosts use is not rare.
    lines += [_c(m(40 + i), f"10.30.1.{30 + i}", "198.51.100.10", 443) for i in range(3)]
    # Irregular gaps are not periodic.
    gaps = [0, 1, 9, 10, 40, 41, 90, 160, 161, 230]
    lines += [_c(m(50 + g), "10.30.1.21", "198.51.100.99", 80) for g in gaps]
    return ("\n".join(lines) + "\n").encode()


def test_periodicity_math() -> None:
    steady = [T0 + timedelta(minutes=15 * i) for i in range(10)]
    p = hunting.periodicity(steady)
    assert p == {"median_gap_seconds": 900.0, "gap_cv": 0.0}
    assert hunting.periodicity(steady[:5]) is None  # too few
    short = [T0 + timedelta(minutes=i) for i in range(10)]
    assert hunting.periodicity(short) is None  # spans under two hours


def test_hunting_views(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    _asset(admin, base, "fw-edge", "firewall", "10.30.0.1")
    _asset(admin, base, "dc-01", "domain_controller", "10.30.0.30")
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _records())
    assert inline_worker == ["succeeded"]
    reader = member(api, admin, ws, "reviewer")

    adm = reader.get(f"{base}/hunting/admin").json()
    assert adm["earlier_records"] == 1
    pairs = {(p["source"]["address"], p["target"]["address"], p["port"]): p for p in adm["pairs"]}
    rdp = pairs[("10.30.1.10", "10.30.0.30", 3389)]
    assert rdp["new"] is False and rdp["protocol"] == "RDP" and rdp["technique"] == "T1021.001"
    assert rdp["target"]["asset_name"] == "dc-01" and rdp["evidence_ids"]
    assert pairs[("192.0.2.50", "10.30.0.5", 22)]["source_external"] is True
    assert ("10.30.1.11", "10.30.0.31", 3389) not in pairs
    assert pairs[("10.30.1.66", "10.30.0.40", 445)]["new"] is True
    assert adm["fan_out"] == [
        {"source": {"address": "10.30.1.66", "asset_id": None, "asset_name": None,
                    "asset_type": None}, "targets": 6}
    ]  # fmt: skip
    assert adm["pairs"][0]["source"]["address"] == "10.30.1.66"  # new pairs and fan-out first

    edge = reader.get(f"{base}/hunting/edge").json()
    assert edge["edge_devices"] == 1
    exposed = {(e["host"]["address"], e["port"]): e for e in edge["exposed"]}
    assert exposed[("10.30.0.80", 443)]["external_sources"] == 2
    assert ("10.30.0.90", 23) not in exposed  # refused
    assert exposed[("10.30.0.5", 22)]["external_sources"] == 1
    out = edge["edge_outbound"]
    assert [(o["device"]["asset_name"], o["destination"], o["port"]) for o in out] == [
        ("fw-edge", "203.0.113.77", 4444)
    ]
    mgmt = edge["edge_management"]
    assert [(m["source"]["address"], m["device"]["asset_name"], m["port"]) for m in mgmt] == [
        ("10.30.1.10", "fw-edge", 22)
    ]

    rare = reader.get(f"{base}/hunting/rare").json()
    rare_dests = {r["destination"] for r in rare["rare"]}
    assert "203.0.113.200" in rare_dests and "198.51.100.99" in rare_dests
    assert "198.51.100.10" not in rare_dests
    periodic = rare["periodic"]
    assert [(p["source"]["address"], p["destination"]) for p in periodic] == [
        ("10.30.1.20", "203.0.113.200")
    ]
    beacon = periodic[0]
    assert beacon["count"] == 13 and beacon["median_gap_seconds"] == 900
    assert beacon["regularity"] == 1.0 and beacon["destination_sources"] == 1
    assert beacon["bytes_per_connection"] == 180

    cov = reader.get(f"{base}/hunting/coverage").json()
    rows = {r["technique"]: r for r in cov["techniques"]}
    assert rows["T1021.001"]["state"] == "view_with_data"
    assert rows["T1021.001"]["tactic"] == "Lateral Movement"
    assert rows["T1003.001"]["state"] == "no_data"  # no Sysmon in this workspace
    assert rows["T1003.001"]["rules"][0]["id"] == "lsass_access"
    assert "MITRE" in cov["attribution"]
    tactics = [r["tactic"] for r in cov["techniques"]]
    assert tactics.index("Initial Access") < tactics.index("Exfiltration")

    # Explicit windows: an earlier week holds only the first RDP session.
    w = {"start": (T0 - timedelta(days=9)).isoformat(), "end": (T0 - timedelta(days=2)).isoformat()}
    early = reader.get(f"{base}/hunting/admin", params=w).json()
    assert early["records"] == 1 and early["pairs"][0]["new"] is False  # no earlier data
    bad = {"start": T0.isoformat(), "end": (T0 - timedelta(hours=1)).isoformat()}
    assert reader.get(f"{base}/hunting/admin", params=bad).status_code == 422
    long = {"start": T0.isoformat(), "end": (T0 + timedelta(days=100)).isoformat()}
    assert reader.get(f"{base}/hunting/rare", params=long).status_code == 422

    other = admin.post("/api/v1/workspaces", json={"name": "Other hunting ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    for view in ("admin", "edge", "rare", "coverage"):
        assert outsider.get(f"{base}/hunting/{view}").status_code == 404
        mine = outsider.get(f"/api/v1/workspaces/{other['id']}/hunting/{view}")
        assert mine.status_code == 200
    assert outsider.get(f"/api/v1/workspaces/{other['id']}/hunting/admin").json()["pairs"] == []
