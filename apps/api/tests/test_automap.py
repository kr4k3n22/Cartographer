"""Building a map from evidence in one step."""

from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db

CONN_LOG = (Path(__file__).parent / "fixtures" / "zeek_conn.log").read_bytes()


def _upload(client: Client, base: str, name: str = "conn.log", body: bytes = CONN_LOG) -> str:
    r = client.post(
        f"{base}/evidence",
        params={"filename": name},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["evidence"]["id"])


@requires_db
def test_zeek_conn_log_alone_builds_a_map(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    ev = _upload(admin, base)
    assert inline_worker == ["succeeded"]
    pending = admin.get(f"{base}/observations", params={"state": "pending"}).json()["total"]
    assert pending == 4  # 10.1.0.5, .6, .10 and .11; the external address is not proposed

    r = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "Lab"})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["map_created"] and res["accepted"] == 4 and res["linked"] == 0
    assert res["placed"] == 4 and res["groups"] == 1 and res["left_for_review"] == 0
    m = res["map_id"]

    detail = admin.get(f"{base}/maps/{m}").json()
    assert len(detail["nodes"]) == 4
    # No relationships are invented; connections come from the observed-traffic layer.
    assert detail["relationships"] == []
    act = admin.get(f"{base}/maps/{m}/activity", params={"buckets": 10}).json()
    assert "edges" in act, act
    pairs = {(e["source_asset_id"], e["target_asset_id"]) for e in act["edges"]}
    assert len(pairs) == 2  # .5 -> .10 (smb) and .5 -> .11 (ssh)
    assert admin.get(f"{base}/observations", params={"state": "pending"}).json()["total"] == 0

    # Running it again places nothing new.
    again = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_id": m})
    assert again.status_code == 200, again.text
    assert again.json()["placed"] == 0 and again.json()["already_on_map"] == 4

    audit = admin.get(f"{base}/audit", params={"object_id": m}).json()
    items = audit["items"] if isinstance(audit, dict) else audit
    assert any(a["action"] == "map.built_from_evidence" for a in items)


@requires_db
def test_weak_matches_stay_in_review(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    r = admin.post(
        f"{base}/assets",
        json={
            "name": "files",
            "asset_type": "file_server",
            "identifiers": [{"kind": "ipv4", "value": "10.1.0.10"}],
        },
    )
    files = r.json()["asset"]["id"]
    ev = _upload(admin, base)
    m = admin.post(f"{base}/maps", json={"name": "Existing"}).json()["id"]
    res = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_id": m}).json()
    # The address-only match is not linked, but the asset holding the address is placed.
    assert res["left_for_review"] == 1 and res["accepted"] == 3 and res["placed"] == 4
    nodes = {n["asset_id"] for n in admin.get(f"{base}/maps/{m}").json()["nodes"]}
    assert files in nodes
    pending = admin.get(f"{base}/observations", params={"state": "pending"}).json()["items"]
    assert [o["suggested_asset_id"] for o in pending] == [files]


@requires_db
def test_permissions_and_isolation(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    ev = _upload(admin, base)
    viewer = member(api, admin, workspace["id"], "reviewer")
    r = viewer.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "x"})
    assert r.status_code == 403

    other = admin.post("/api/v1/workspaces", json={"name": "Other WS"}).json()
    obase = f"/api/v1/workspaces/{other['id']}"
    r = admin.post(f"{obase}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "x"})
    assert r.status_code == 404
    r = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev]})
    assert r.status_code == 422
