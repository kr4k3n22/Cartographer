from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _push, baseline_worker  # noqa: F401  (fixture)
from test_profile import _zeek

pytestmark = requires_db

FIXTURES = Path(__file__).parent / "fixtures"


def _setup(admin: Client, ws: str) -> dict[str, Any]:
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
    sysmon = admin.post(f"{base}/ingest-sources", json={"name": "hosts", "kind": "sysmon"}).json()
    zeek = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, sysmon["token"], (FIXTURES / "sysmon_winlogbeat.ndjson").read_bytes())
    _push(admin, zeek["token"], _zeek())
    return dict(asset.json()["asset"])


def _edges(body: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {(e["source"], e["kind"], e["target"]): e for e in body["edges"]}


def test_expand_asset_account_process_and_ip(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
) -> None:
    ws = workspace["id"]
    asset = _setup(admin, ws)
    assert inline_worker == ["succeeded", "succeeded"]
    reader = member(api, admin, ws, "reviewer")
    url = f"/api/v1/workspaces/{ws}/graph/expand"
    me = f"asset:{asset['id']}"

    body = reader.get(url, params={"node": me}).json()
    assert body["node"]["key"] == me and body["node"]["type"] == "asset"
    edges = _edges(body)
    assert edges[(me, "has address", "ip:10.20.1.7")]["basis"] == "asserted"
    seen = edges[("account:corp\\alice", "seen on", me)]
    assert seen["basis"] == "observed" and seen["count"] >= 1 and seen["evidence_ids"]
    assert edges[(me, "ran", "process:powershell.exe")]["basis"] == "observed"

    # A process: who started it, where it ran, where it connected.
    proc = reader.get(url, params={"node": "process:PowerShell.exe"}).json()
    assert proc["node"]["key"] == "process:powershell.exe"
    pe = _edges(proc)
    assert ("process:winword.exe", "started", "process:powershell.exe") in pe
    assert ("process:powershell.exe", "connected to", "ip:203.0.113.50") in pe
    # The computer name resolves to the asset that claims it.
    assert any(k[0] == me or k[2] == me for k in pe)

    # An account: hosts from Sysmon.
    acct = reader.get(url, params={"node": "account:CORP\\alice"}).json()
    assert ("account:corp\\alice", "seen on", me) in _edges(acct)

    # An address: owner asset and Kerberos clients.
    ip = reader.get(url, params={"node": "ip:10.20.1.7"}).json()
    ie = _edges(ip)
    assert (me, "has address", "ip:10.20.1.7") in ie
    kerb = ie[("account:alice@corp.test", "kerberos from", "ip:10.20.1.7")]
    assert kerb["count"] == 2 and kerb["basis"] == "observed"
    nodes = {n["key"]: n for n in ip["nodes"]}
    assert nodes[me]["label"] == "Engineering laptop"


def test_unknown_nodes_and_isolation(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
) -> None:
    ws = workspace["id"]
    asset = _setup(admin, ws)
    url = f"/api/v1/workspaces/{ws}/graph/expand"
    for bad in ["", "nothing:x", "asset:not-a-uuid", "ip:999.1.1.1", "account:"]:
        r = admin.get(url, params={"node": bad})
        assert r.status_code in (404, 422), (bad, r.text)
    missing = admin.get(url, params={"node": "asset:00000000-0000-0000-0000-000000000000"})
    assert missing.status_code == 404

    # Another workspace cannot reach this asset, by key or by path.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    o = f"/api/v1/workspaces/{other['id']}/graph"
    assert admin.get(f"{o}/expand", params={"node": f"asset:{asset['id']}"}).status_code == 404
    r = admin.get(
        f"{o}/path", params={"source": "account:corp\\alice", "target": f"asset:{asset['id']}"}
    )
    assert r.status_code == 404

    # Someone outside the workspace gets nothing.
    stranger = member(api, admin, other["id"], "reviewer")
    assert stranger.get(url, params={"node": f"asset:{asset['id']}"}).status_code in (403, 404)


def test_shortest_path(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
) -> None:
    ws = workspace["id"]
    asset = _setup(admin, ws)
    url = f"/api/v1/workspaces/{ws}/graph/path"
    r = admin.get(url, params={"source": "account:corp\\alice", "target": "ip:203.0.113.50"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["found"] is True
    keys = [n["key"] for n in body["nodes"]]
    assert keys[0] == "account:corp\\alice" and keys[-1] == "ip:203.0.113.50"
    assert len(body["edges"]) == len(keys) - 1 <= 4

    same = admin.get(
        url, params={"source": f"asset:{asset['id']}", "target": f"asset:{asset['id']}"}
    )
    assert same.json()["found"] is True and len(same.json()["nodes"]) == 1

    none = admin.get(
        url, params={"source": "ip:10.99.99.99", "target": "ip:203.0.113.50", "max_depth": 2}
    ).json()
    assert none["found"] is False and none["nodes"] == []
    assert admin.get(url, params={"source": "foo:bar", "target": "baz:qux"}).status_code == 404
    assert (
        admin.get(
            url, params={"source": "ip:1.1.1.1", "target": "ip:1.1.1.2", "max_depth": 9}
        ).status_code
        == 422
    )
