from typing import Any

from conftest import Client, requires_db

pytestmark = requires_db


def test_map_layout_is_separate_from_assets(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    a = admin.post(f"{base}/assets", json={"name": "fw", "asset_type": "firewall"}).json()["asset"]
    b = admin.post(f"{base}/assets", json={"name": "sw", "asset_type": "switch"}).json()["asset"]
    seg = admin.post(f"{base}/segments", json={"kind": "dmz", "name": "DMZ"}).json()
    admin.post(
        f"{base}/relationships",
        json={"source_asset_id": a["id"], "target_asset_id": b["id"], "rel_type": "connected_to"},
    )
    m1 = admin.post(f"{base}/maps", json={"name": "Physical"}).json()
    m2 = admin.post(f"{base}/maps", json={"name": "Logical"}).json()
    r = admin.put(
        f"{base}/maps/{m1['id']}/layout",
        json={
            "upsert": [
                {"asset_id": a["id"], "x": 10, "y": 20},
                {"asset_id": b["id"], "x": 200, "y": 20},
                {"segment_id": seg["id"], "x": 0, "y": 0, "width": 400, "height": 300},
            ]
        },
    )
    assert r.status_code == 200, r.text
    admin.put(
        f"{base}/maps/{m2['id']}/layout", json={"upsert": [{"asset_id": a["id"], "x": -50, "y": 5}]}
    )
    d1 = admin.get(f"{base}/maps/{m1['id']}").json()
    assert len(d1["nodes"]) == 3 and len(d1["relationships"]) == 1
    d2 = admin.get(f"{base}/maps/{m2['id']}").json()
    assert d2["nodes"][0]["x"] == -50 and d2["relationships"] == []
    # Moving a node changes only that map.
    admin.put(
        f"{base}/maps/{m1['id']}/layout", json={"upsert": [{"asset_id": a["id"], "x": 99, "y": 99}]}
    )
    d1 = admin.get(f"{base}/maps/{m1['id']}").json()
    assert {n["x"] for n in d1["nodes"] if n["asset_id"] == a["id"]} == {99}
    assert admin.get(f"{base}/maps/{m2['id']}").json()["nodes"][0]["x"] == -50
    # Removing from a map leaves the asset alone.
    admin.put(f"{base}/maps/{m1['id']}/layout", json={"remove_asset_ids": [a["id"]]})
    assert admin.get(f"{base}/assets/{a['id']}").status_code == 200
    bad = admin.put(
        f"{base}/maps/{m1['id']}/layout",
        json={"upsert": [{"asset_id": a["id"], "segment_id": seg["id"], "x": 0, "y": 0}]},
    )
    assert bad.status_code == 422


CSV = """Name,Type,IP,MAC,Hostname,Segment,Criticality,Tags,Description,Owner
dc01,domain_controller,10.10.20.10,,DC01,Servers,high,ad;core,Primary DC,ignored
dc02,domain_controller,10.10.20.11; fe80::1,,DC02,Servers,high,ad,,
,server,10.10.20.99,,,,,,,
broken,server,10.10.20.300,,,,,,,
nosuchseg,server,,,,Nowhere,,,,
dupe,server,10.10.20.10,,,,,,,
"=cmd|' /C calc'!A0",server,,,,,,,,
"""


def test_csv_import_dry_run_then_commit_and_export(
    admin: Client, workspace: dict[str, Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    admin.post(
        f"{base}/segments", json={"kind": "subnet", "name": "Servers", "cidr": "10.10.20.0/24"}
    )
    dry = admin.post(f"{base}/assets/import", json={"csv_text": CSV, "dry_run": True}).json()
    assert dry["created"] == 0 and dry["errors"] == 3
    assert admin.get(f"{base}/assets").json()["total"] == 0
    by_row = {r["row"]: r for r in dry["rows"]}
    assert "Ignored unknown columns: owner" in by_row[2]["messages"]
    assert by_row[4]["status"] == "error" and by_row[5]["status"] == "error"

    real = admin.post(f"{base}/assets/import", json={"csv_text": CSV, "dry_run": False}).json()
    assert real["created"] == 4
    by_row = {r["row"]: r for r in real["rows"]}
    assert by_row[7]["status"] == "warning"  # dupe shares dc01's IP: warned, not merged
    dc01 = admin.get(f"{base}/assets/{by_row[2]['asset_id']}").json()
    assert dc01["source_kind"] == "inventory_import" and dc01["tags"] == ["ad", "core"]
    assert dc01["identifiers"][0]["source_ref"] == "csv row 2"

    export = admin.get(f"{base}/assets.csv")
    assert export.status_code == 200
    lines = export.text.splitlines()
    assert lines[0] == "name,type,ip,mac,hostname,fqdn,segment,criticality,tags,description"
    assert any(line.startswith("'=cmd") for line in lines)  # formula neutralized
    assert any("10.10.20.11;fe80::1" in line for line in lines)
