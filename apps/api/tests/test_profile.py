import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _push, baseline_worker  # noqa: F401  (fixture)

pytestmark = requires_db

FIXTURES = Path(__file__).parent / "fixtures"
DAY = datetime(2025, 12, 12, tzinfo=UTC)


def _kerberos(ts: datetime, client: str, service: str, orig: str = "10.20.1.7") -> str:
    return json.dumps(
        {
            "ts": ts.timestamp(),
            "uid": f"K{int(ts.timestamp())}{service}{client}",
            "id.orig_h": orig,
            "id.orig_p": 49000,
            "id.resp_h": "10.20.0.10",
            "id.resp_p": 88,
            "request_type": "TGS",
            "client": client,
            "service": service,
            "success": True,
        }
    )


def _zeek() -> bytes:
    lines = [
        _kerberos(DAY + timedelta(hours=9), "alice@CORP.TEST", "cifs/fs01"),
        _kerberos(DAY + timedelta(hours=10), "alice@CORP.TEST", "http/intranet"),
        _kerberos(DAY + timedelta(hours=11), "WS-07$@CORP.TEST", "host/dc01"),
        _kerberos(DAY + timedelta(hours=12), "bob@CORP.TEST", "cifs/fs01", orig="10.20.1.99"),
    ]
    return ("\n".join(lines) + "\n").encode()


def test_device_profile_and_network_summary(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],  # noqa: F811
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    asset = admin.post(
        f"{base}/assets",
        json={
            "name": "Engineering laptop",
            "asset_type": "workstation",
            "identifiers": [
                {"kind": "ipv4", "value": "10.20.1.7"},
                {"kind": "fqdn", "value": "WS-07.corp.test"},
            ],
        },
    )
    assert asset.status_code == 201, asset.text
    asset = asset.json()["asset"]
    sysmon = admin.post(f"{base}/ingest-sources", json={"name": "hosts", "kind": "sysmon"}).json()
    zeek = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, sysmon["token"], (FIXTURES / "sysmon_winlogbeat.ndjson").read_bytes())
    _push(admin, zeek["token"], _zeek())
    assert inline_worker == ["succeeded", "succeeded"]

    reviewer = member(api, admin, ws, "reviewer")
    path = f"{base}/assets/{asset['id']}/profile"

    # No baseline yet: accounts are still listed, the baseline part is empty.
    p = reviewer.get(path).json()
    assert p["baseline"] is None and p["facets"] == {}
    assert p["addresses"] == ["10.20.1.7"] and "ws-07" in p["names"]
    seen = {(a["account"], a["source"]): a for a in p["accounts"]}
    assert ("corp\\alice", "sysmon") in seen and ("alice@corp.test", "kerberos") in seen
    assert seen[("alice@corp.test", "kerberos")]["count"] == 2
    assert seen[("alice@corp.test", "kerberos")]["detail"] == "2 services"
    assert seen[("nt authority\\network service", "sysmon")]["system"]
    assert seen[("ws-07$@corp.test", "kerberos")]["system"]
    assert ("bob@corp.test", "kerberos") not in seen  # another address
    assert all(a["evidence_ids"] for a in p["accounts"])
    # System accounts sort after people.
    assert [a["system"] for a in p["accounts"]] == sorted(a["system"] for a in p["accounts"])
    later = reviewer.get(path, params={"start": (DAY + timedelta(hours=9, minutes=30)).isoformat()})
    assert {a["account"] for a in later.json()["accounts"]} == {
        "alice@corp.test",
        "ws-07$@corp.test",
    }
    bad = reviewer.get(path, params={"start": DAY.isoformat(), "end": DAY.isoformat()})
    assert bad.status_code == 422

    r = admin.post(
        f"{base}/baselines",
        json={
            "name": "Day one",
            "train_start": DAY.isoformat(),
            "train_end": (DAY + timedelta(days=1)).isoformat(),
        },
    )
    assert r.status_code == 201, r.text
    bl = r.json()["id"]
    assert baseline_worker == ["ready"]

    p = reviewer.get(path).json()
    assert p["baseline"]["id"] == bl
    facets = p["facets"]
    assert {e["value"] for e in facets["account_host"]["items"]} == {"ws-07.corp.test"}
    assert {e["subject"] for e in facets["account_host"]["items"]} >= {"corp\\alice"}
    assert facets["process_port"]["total"] >= 1
    assert reviewer.get(path, params={"baseline_id": bl}).json()["baseline"]["id"] == bl

    summary = reviewer.get(f"{base}/baselines/{bl}/summary").json()
    assert summary["account_host"]["subjects"] >= 1
    assert summary["account_host"]["top"][0]["value"] == "ws-07.corp.test"
    assert "port_out_group" not in summary

    # Another workspace's member sees nothing of this one.
    other = admin.post("/api/v1/workspaces", json={"name": "Other profile ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(path).status_code == 404
    assert outsider.get(f"{base}/baselines/{bl}/summary").status_code == 404
    assert (
        outsider.get(f"/api/v1/workspaces/{other['id']}/assets/{asset['id']}/profile").status_code
        == 404
    )
