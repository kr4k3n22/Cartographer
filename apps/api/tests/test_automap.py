"""Building the network map from evidence: automatically after an import, and with Map it."""

import json
from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db

FIXTURES = Path(__file__).parent / "fixtures"
CONN_LOG = (FIXTURES / "zeek_conn.log").read_bytes()
NMAP = (FIXTURES / "nmap_small.xml").read_bytes()

GW_MAC = "00:00:5e:00:01:01"
_HEADER = (
    "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
    "conn_state\tlocal_orig\tlocal_resp\torig_l2_addr\tresp_l2_addr\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tbool\tbool\t"
    "string\tstring\n"
)
_ROWS = [
    # Outbound traffic from two hosts, all to one next-hop MAC.
    ("C1", "10.9.0.5", "8.8.8.8", 53, "udp", "dns", "F", "02:00:00:00:00:05", GW_MAC),
    ("C2", "10.9.0.5", "203.0.113.9", 443, "tcp", "ssl", "F", "02:00:00:00:00:05", GW_MAC),
    ("C3", "10.9.0.6", "198.51.100.7", 443, "tcp", "ssl", "F", "02:00:00:00:00:06", GW_MAC),
    ("C4", "10.9.0.6", "192.0.2.44", 443, "tcp", "ssl", "F", "02:00:00:00:00:06", GW_MAC),
    # The gateway's own address answers with the same MAC.
    ("C5", "10.9.0.5", "10.9.0.1", 53, "udp", "dns", "T", "02:00:00:00:00:05", GW_MAC),
    # Local traffic between the hosts.
    ("C6", "10.9.0.5", "10.9.0.6", 445, "tcp", "smb", "T", "02:00:00:00:00:05",
     "02:00:00:00:00:06"),
]  # fmt: skip
MAC_LOG = (
    _HEADER
    + "".join(
        "\t".join((f"{1765540800 + i}.0", uid, o, f"5000{i}", r, str(p), proto, svc, "SF", "T"))
        + f"\t{lr}\t{ol2}\t{rl2}\n"
        for i, (uid, o, r, p, proto, svc, lr, ol2, rl2) in enumerate(_ROWS)
    )
).encode()


def _upload(client: Client, base: str, name: str = "conn.log", body: bytes = CONN_LOG) -> str:
    r = client.post(
        f"{base}/evidence",
        params={"filename": name},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["evidence"]["id"])


def _auto_map(admin: Client, base: str) -> dict[str, Any]:
    maps = [m for m in admin.get(f"{base}/maps").json() if m["auto_built"]]
    assert len(maps) == 1, maps
    return dict(admin.get(f"{base}/maps/{maps[0]['id']}").json())


def _inside(node: dict[str, Any], box: dict[str, Any]) -> bool:
    return (
        box["x"] <= node["x"] <= box["x"] + box["width"]
        and box["y"] <= node["y"] <= box["y"] + box["height"]
    )


@requires_db
def test_import_builds_the_map_with_inferred_segments(
    admin: Client, auto_workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    ev = _upload(admin, base)
    assert inline_worker == ["succeeded"]
    # Nothing waits in Review: every proposal was new.
    assert admin.get(f"{base}/observations", params={"state": "pending"}).json()["total"] == 0
    job = admin.get(f"{base}/evidence/{ev}").json()["latest_job"]
    assert job["stats"]["auto_map"]["accepted"] == 4
    assert job["stats"]["auto_map"]["segments_created"] == 1

    detail = _auto_map(admin, base)
    assert detail["map"]["name"] == "Network map"
    boxes = [n for n in detail["nodes"] if n["segment_id"]]
    hosts = [n for n in detail["nodes"] if n["asset_id"]]
    assert len(boxes) == 1 and len(hosts) == 4
    assert all(_inside(h, boxes[0]) for h in hosts)

    seg = next(s for s in detail["segments"] if s["id"] == boxes[0]["segment_id"])
    assert seg["cidr"] == "10.1.0.0/24" and seg["source_kind"] == "inference"
    assert "Inferred" in seg["description"]
    # Without MAC addresses there is no gateway evidence, so none is invented.
    assert detail["relationships"] == []
    act = admin.get(f"{base}/maps/{detail['map']['id']}/activity", params={"buckets": 10}).json()
    assert len({(e["source_asset_id"], e["target_asset_id"]) for e in act["edges"]}) == 2

    # A second import lands in the same map and the same segment box.
    _upload(admin, base, "conn2.log", CONN_LOG.replace(b"10.1.0.11", b"10.1.0.12"))
    detail = _auto_map(admin, base)
    boxes = [n for n in detail["nodes"] if n["segment_id"]]
    hosts = [n for n in detail["nodes"] if n["asset_id"]]
    assert len(boxes) == 1 and len(hosts) == 5
    assert all(_inside(h, boxes[0]) for h in hosts)

    items = admin.get(f"{base}/audit", params={"object_id": detail["map"]["id"]}).json()
    items = items["items"] if isinstance(items, dict) else items
    assert sum(a["action"] == "map.built_from_evidence" for a in items) == 2


@requires_db
def test_gateway_is_inferred_from_next_hop_macs(
    admin: Client, auto_workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    ev = _upload(admin, base, "mac.log", MAC_LOG)
    assert inline_worker == ["succeeded"]
    stats = admin.get(f"{base}/evidence/{ev}").json()["latest_job"]["stats"]["auto_map"]
    assert stats["gateways"] == 1 and stats["relationships_created"] == 2

    detail = _auto_map(admin, base)
    assets = {a["id"]: a for a in detail["assets"]}
    rels = detail["relationships"]
    assert len(rels) == 2
    for rel in rels:
        assert rel["rel_type"] == "routes_through"
        assert rel["verification"] == "inferred" and rel["source_kind"] == "inference"
        assert GW_MAC in rel["description"]
    targets = {rel["target_asset_id"] for rel in rels}
    assert len(targets) == 1
    gw = assets[targets.pop()]
    assert "10.9.0.1" in json.dumps(gw)
    # The gateway is placed first in its segment box.
    hosts = sorted((n for n in detail["nodes"] if n["asset_id"]), key=lambda n: (n["y"], n["x"]))
    assert hosts[0]["asset_id"] == gw["id"]


@requires_db
def test_nmap_scan_builds_the_map(
    admin: Client, auto_workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    _upload(admin, base, "scan.xml", NMAP)
    detail = _auto_map(admin, base)
    boxes = [n for n in detail["nodes"] if n["segment_id"]]
    hosts = [n for n in detail["nodes"] if n["asset_id"]]
    assert len(boxes) == 1 and len(hosts) >= 2
    assert all(_inside(h, boxes[0]) for h in hosts)


@requires_db
def test_recorded_segment_is_used_instead_of_inferring(
    admin: Client, auto_workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    r = admin.post(
        f"{base}/segments", json={"kind": "vlan", "name": "Office VLAN", "cidr": "10.1.0.0/16"}
    )
    assert r.status_code == 201, r.text
    body = r.json()
    seg_id = body.get("segment", body)["id"]
    _upload(admin, base)
    detail = _auto_map(admin, base)
    boxes = [n for n in detail["nodes"] if n["segment_id"]]
    assert [b["segment_id"] for b in boxes] == [seg_id]
    segs = admin.get(f"{base}/segments").json()
    segs = segs.get("items", segs) if isinstance(segs, dict) else segs
    assert len(segs) == 1


@requires_db
def test_live_source_batches_are_placed(
    admin: Client, auto_workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    r = admin.post(f"{base}/ingest-sources", json={"name": "Sensor", "kind": "zeek"})
    assert r.status_code == 201, r.text
    token = r.json()["token"]
    batch = "\n".join(
        json.dumps(
            {"_path": "conn", "ts": 1765530000.0 + i, "uid": f"C{i}", "id.orig_h": "10.20.1.7",
             "id.orig_p": 50000 + i, "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp",
             "conn_state": "SF"}
        )
        for i, dst in enumerate(["10.20.1.8", "10.20.1.9"])
    ).encode()  # fmt: skip
    r = admin.http.post(
        "/api/v1/ingest",
        content=batch,
        headers={"Content-Type": "application/x-ndjson", "Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 202, r.text
    detail = _auto_map(admin, base)
    assert len([n for n in detail["nodes"] if n["asset_id"]]) == 3
    items = admin.get(f"{base}/audit", params={"object_id": detail["map"]["id"]}).json()
    items = items["items"] if isinstance(items, dict) else items
    built = [a for a in items if a["action"] == "map.built_from_evidence"]
    assert built and built[0]["username"].startswith("ingest-")


@requires_db
def test_setting_off_leaves_imports_in_review(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    assert workspace["auto_map"] is False
    _upload(admin, base)
    assert admin.get(f"{base}/observations", params={"state": "pending"}).json()["total"] == 4
    assert [m for m in admin.get(f"{base}/maps").json() if m["auto_built"]] == []


@requires_db
def test_map_it_builds_segments_into_a_chosen_map(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    ev = _upload(admin, base)
    r = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "Lab"})
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["map_created"] and res["accepted"] == 4 and res["linked"] == 0
    assert res["placed"] == 4 and res["groups"] == 1 and res["segments_created"] == 1
    m = res["map_id"]
    detail = admin.get(f"{base}/maps/{m}").json()
    assert len(detail["nodes"]) == 5  # one segment box and four hosts
    assert admin.get(f"{base}/observations", params={"state": "pending"}).json()["total"] == 0

    again = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_id": m})
    assert again.status_code == 200, again.text
    assert again.json()["placed"] == 0 and again.json()["already_on_map"] == 4
    assert again.json()["segments_created"] == 0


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
    r = viewer.patch(f"/api/v1/workspaces/{workspace['id']}", json={"auto_map": True, "version": 1})
    assert r.status_code in (403, 404)

    other = admin.post("/api/v1/workspaces", json={"name": "Other WS"}).json()
    obase = f"/api/v1/workspaces/{other['id']}"
    r = admin.post(f"{obase}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "x"})
    assert r.status_code == 404
    r = admin.post(
        f"{base}/maps/from-evidence", json={"evidence_ids": [ev], "map_name": "x", "map_id": ev}
    )
    assert r.status_code == 422
    # No map named: the workspace's automatic map is used.
    r = admin.post(f"{base}/maps/from-evidence", json={"evidence_ids": [ev]})
    assert r.status_code == 200, r.text
    assert admin.get(f"{base}/maps/{r.json()['map_id']}").json()["map"]["auto_built"] is True
