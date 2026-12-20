"""Map drawings, adversary paths and map activity."""

from pathlib import Path
from typing import Any

from conftest import Client, make_user, member, requires_db

pytestmark = requires_db

CONN_LOG = (Path(__file__).parent / "fixtures" / "zeek_conn.log").read_bytes()


def _asset(admin: Client, base: str, name: str, ip: str | None = None) -> str:
    body: dict[str, Any] = {"name": name, "asset_type": "server"}
    if ip:
        body["identifiers"] = [{"kind": "ipv4", "value": ip}]
    r = admin.post(f"{base}/assets", json=body)
    assert r.status_code == 201, r.text
    return str(r.json()["asset"]["id"])


def _map(admin: Client, base: str, assets: list[str]) -> str:
    m = admin.post(f"{base}/maps", json={"name": "Main"}).json()["id"]
    up = [{"asset_id": a, "x": i * 200, "y": 0} for i, a in enumerate(assets)]
    assert admin.put(f"{base}/maps/{m}/layout", json={"upsert": up}).status_code == 200
    return str(m)


def test_drawings_are_attributed_validated_and_audited(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    m = _map(admin, base, [])
    analyst = member(api, admin, ws, "analyst")
    other = member(api, admin, ws, "analyst")
    reviewer = member(api, admin, ws, "reviewer")
    url = f"{base}/maps/{m}/annotations"

    rect = {"kind": "rect", "geometry": {"x": 10, "y": 20, "w": 300, "h": 120}, "body": "Staging"}
    r = analyst.post(url, json={**rect, "layer": "Intrusion", "color": "danger"})
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["layer"] == "Intrusion" and a["color"] == "danger" and a["created_by_name"]
    assert a["geometry"] == {"x": 10.0, "y": 20.0, "w": 300.0, "h": 120.0, "points": None}

    free = {
        "kind": "freehand",
        "geometry": {"x": 0, "y": 0, "w": 5, "h": 5, "points": [[0, 0], [5, 5]]},
    }
    assert analyst.post(url, json=free).status_code == 201
    # Shape rules, color tokens only, text length, and reviewers are read-only.
    bad_arrow = {"kind": "arrow", "geometry": {"x": 0, "y": 0, "w": 1, "h": 1, "points": [[0, 0]]}}
    assert analyst.post(url, json=bad_arrow).status_code == 422
    assert analyst.post(url, json={**rect, "color": "red; background:url(x)"}).status_code == 422
    assert analyst.post(url, json={**rect, "body": "x" * 2001}).status_code == 422
    assert (
        analyst.post(url, json={**rect, "geometry": {"x": 0, "y": 0, "w": 0, "h": 1}}).status_code
        == 422
    )
    assert reviewer.post(url, json=rect).status_code == 403
    assert len(reviewer.get(url).json()) == 2

    one = f"{base}/annotations/{a['id']}"
    assert other.patch(one, json={"version": 1, "body": "mine"}).status_code == 403
    assert other.delete(one).status_code == 403
    r = analyst.patch(one, json={"version": 1, "geometry": {"x": 50, "y": 50, "w": 10, "h": 10}})
    assert r.status_code == 200 and r.json()["version"] == 2
    assert analyst.patch(one, json={"version": 1, "body": "stale"}).status_code == 409
    assert analyst.delete(one).status_code == 204

    actions = [
        e["action"]
        for e in admin.get(f"{base}/audit", params={"object_id": a["id"]}).json()["items"]
    ]
    assert {"annotation.created", "annotation.updated", "annotation.deleted"} <= set(actions)


def test_drawings_and_paths_are_isolated_between_workspaces(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    m = _map(admin, base, [])
    a = admin.post(
        f"{base}/maps/{m}/annotations",
        json={"kind": "note", "geometry": {"x": 0, "y": 0, "w": 100, "h": 60}, "body": "x"},
    ).json()
    path = admin.post(f"{base}/paths", json={"name": "Initial access"}).json()

    outsider = Client(api, *make_user())
    assert outsider.get(f"{base}/maps/{m}/annotations").status_code == 404
    assert outsider.get(f"{base}/paths").status_code == 404
    second = admin.post("/api/v1/workspaces", json={"name": "Second"}).json()["id"]
    sbase = f"/api/v1/workspaces/{second}"
    assert admin.get(f"{sbase}/maps/{m}/annotations").status_code == 404
    assert (
        admin.patch(f"{sbase}/annotations/{a['id']}", json={"version": 1, "body": "y"}).status_code
        == 404
    )
    assert admin.get(f"{sbase}/paths").json() == []
    assert (
        admin.patch(f"{sbase}/paths/{path['id']}", json={"version": 1, "name": "z"}).status_code
        == 404
    )


def test_adversary_path_hops_follow_merges(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    web = _asset(admin, base, "web", "192.0.2.20")
    db = _asset(admin, base, "erp-db", "10.30.0.20")
    dup = _asset(admin, base, "erp-db (scan)", "10.30.0.21")
    r = admin.post(f"{base}/paths", json={"name": "Web to ERP", "confidence": "low"})
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["status"] == "hypothesis" and p["hops"] == []

    hops = f"{base}/paths/{p['id']}/hops"
    r = admin.post(
        hops, json={"source_asset_id": web, "target_asset_id": dup, "technique": "T1190"}
    )
    assert r.status_code == 201, r.text
    r = admin.post(
        hops,
        json={
            "source_asset_id": dup,
            "target_asset_id": db,
            "technique": "T1021.002",
            "occurred_at": "2025-12-12T10:00:00Z",
            "verification": "suspected",
        },
    )
    path = r.json()
    assert [h["seq"] for h in path["hops"]] == [1, 2]
    assert (
        path["hops"][1]["technique"] == "T1021.002" and path["hops"][1]["target_name"] == "erp-db"
    )
    assert (
        admin.post(hops, json={"source_asset_id": web, "target_asset_id": web}).status_code == 422
    )
    assert (
        admin.post(
            hops, json={"source_asset_id": web, "target_asset_id": db, "technique": "1190"}
        ).status_code
        == 422
    )
    missing = "00000000-0000-0000-0000-000000000000"
    assert (
        admin.post(hops, json={"source_asset_id": web, "target_asset_id": missing}).status_code
        == 422
    )
    assert (
        admin.post(
            hops, json={"source_asset_id": web, "target_asset_id": db, "evidence_ids": [missing]}
        ).status_code
        == 422
    )

    # Merging the duplicate into erp-db moves both hops; undo puts them back.
    action = admin.post(
        f"{base}/resolution/merge",
        json={"source_asset_id": dup, "target_asset_id": db, "reason": "same host"},
    )
    assert action.status_code in (200, 201), action.text
    merged = admin.get(f"{base}/paths").json()[0]["hops"]
    assert merged[0]["target_asset_id"] == db and merged[1]["source_asset_id"] == db
    undo = admin.post(f"{base}/resolution/actions/{action.json()['id']}/undo")
    assert undo.status_code == 200, undo.text
    restored = admin.get(f"{base}/paths").json()[0]["hops"]
    assert restored[0]["target_asset_id"] == dup and restored[1]["source_asset_id"] == dup

    hop = restored[0]
    r = admin.patch(
        f"{base}/hops/{hop['id']}", json={"version": hop["version"], "note": "Web shell"}
    )
    assert r.status_code == 200 and r.json()["hops"][0]["note"] == "Web shell"
    r = admin.delete(f"{base}/hops/{hop['id']}")
    assert [h["seq"] for h in r.json()["hops"]] == [1]
    r = admin.patch(
        f"{base}/paths/{p['id']}", json={"version": r.json()["version"], "status": "supported"}
    )
    assert r.status_code == 200 and r.json()["status"] == "supported"
    assert admin.delete(f"{base}/paths/{p['id']}").status_code == 204
    assert admin.get(f"{base}/paths").json() == []


def test_map_activity_counts_only_assets_on_the_map(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    client = _asset(admin, base, "ws-05", "10.1.0.5")
    files = _asset(admin, base, "files", "10.1.0.10")
    ssh = _asset(admin, base, "jump", "10.1.0.11")
    m = _map(admin, base, [client, files])

    r = admin.post(
        f"{base}/evidence",
        params={"filename": "conn.log"},
        content=CONN_LOG,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    assert inline_worker[-1] == "succeeded"

    act = admin.get(f"{base}/maps/{m}/activity", params={"buckets": 10}).json()
    assert act["range_start"] is not None and len(act["buckets"]) == 10
    assert sum(b["connections"] for b in act["buckets"]) == 2  # the two records touching 10.1.0.5
    assert len(act["edges"]) == 1
    edge = act["edges"][0]
    assert edge["source_asset_id"] == client and edge["target_asset_id"] == files
    assert edge["services"][0].endswith("445/tcp")
    nodes = {n["asset_id"]: n for n in act["nodes"]}
    # The SSH peer is a known asset but not on this map, so it counts as off-map.
    assert nodes[client]["peers_off_map"] == 1 and ssh not in nodes

    # A window before the data has no edges but keeps the histogram.
    early = admin.get(
        f"{base}/maps/{m}/activity",
        params={"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"},
    ).json()
    assert early["edges"] == [] and early["buckets"]
    bad = admin.get(
        f"{base}/maps/{m}/activity",
        params={"start": "2020-01-02T00:00:00Z", "end": "2020-01-01T00:00:00Z"},
    )
    assert bad.status_code == 422

    # Live: the newest stretch of records. The last minute holds only the SSH session (to an
    # asset off this map); the last two minutes reach the SMB session as well.
    one = admin.get(f"{base}/maps/{m}/activity", params={"last_minutes": 1}).json()
    assert one["edges"] == [] and one["window_end"] > one["window_start"]
    two = admin.get(f"{base}/maps/{m}/activity", params={"last_minutes": 2}).json()
    assert len(two["edges"]) == 1


def test_segments_take_a_purdue_level(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    # A CIDR on the segment also checks that its audit snapshot can be stored.
    body = {"kind": "vlan", "name": "Cell 2", "cidr": "10.40.2.0/24", "purdue_level": "1"}
    r = admin.post(f"{base}/segments", json=body)
    assert r.status_code == 201 and r.json()["purdue_level"] == "1"
    seg = r.json()
    bad = {"kind": "vlan", "name": "x", "purdue_level": "6"}
    assert admin.post(f"{base}/segments", json=bad).status_code == 422
    r = admin.patch(
        f"{base}/segments/{seg['id']}", json={"version": seg["version"], "purdue_level": "3.5"}
    )
    assert r.status_code == 200 and r.json()["purdue_level"] == "3.5"
    r = admin.patch(f"{base}/segments/{seg['id']}", json={"version": 2, "purdue_level": None})
    assert r.status_code == 200 and r.json()["purdue_level"] is None
    assert admin.get(f"{base}/segments").json()[0]["purdue_level"] is None
