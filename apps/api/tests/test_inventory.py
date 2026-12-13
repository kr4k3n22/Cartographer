from typing import Any

from conftest import Client, requires_db

pytestmark = requires_db


def test_asset_lifecycle_with_identifiers_segments_and_history(
    admin: Client, workspace: dict[str, Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    seg = admin.post(
        f"{base}/segments", json={"kind": "subnet", "name": "Servers", "cidr": "10.10.20.0/24"}
    )
    assert seg.status_code == 201, seg.text
    assert seg.json()["cidr"] == "10.10.20.0/24"
    assert (
        admin.post(
            f"{base}/segments", json={"kind": "subnet", "name": "bad", "cidr": "10.10.20.1/24"}
        ).status_code
        == 422
    )
    r = admin.post(
        f"{base}/assets",
        json={
            "name": "dc01",
            "asset_type": "domain_controller",
            "criticality": "high",
            "identifiers": [
                {"kind": "ipv4", "value": "10.10.20.10"},
                {"kind": "mac", "value": "AA-BB-CC-00-11-22"},
                {"kind": "fqdn", "value": "DC01.corp.example."},
            ],
            "segment_ids": [seg.json()["id"]],
        },
    )
    assert r.status_code == 201, r.text
    asset = r.json()["asset"]
    assert asset["primary_ip"] == "10.10.20.10"
    values = {(i["kind"], i["value"]) for i in asset["identifiers"]}
    assert ("mac", "aa:bb:cc:00:11:22") in values and ("fqdn", "dc01.corp.example") in values
    assert all(i["source_kind"] == "analyst_assertion" for i in asset["identifiers"])
    assert asset["segment_ids"] == [seg.json()["id"]]

    bad = admin.post(
        f"{base}/assets",
        json={
            "name": "x",
            "asset_type": "server",
            "identifiers": [{"kind": "ipv4", "value": "999.1.1.1"}],
        },
    )
    assert bad.status_code == 422

    # Optimistic concurrency.
    ok = admin.patch(f"{base}/assets/{asset['id']}", json={"version": 1, "name": "dc01-renamed"})
    assert ok.status_code == 200 and ok.json()["version"] == 2
    stale = admin.patch(f"{base}/assets/{asset['id']}", json={"version": 1, "name": "other"})
    assert stale.status_code == 409

    history = admin.get(f"{base}/audit", params={"object_id": asset["id"]}).json()
    actions = [e["action"] for e in history["items"]]
    assert actions[:2] == ["asset.updated", "asset.created"]
    update = history["items"][0]
    assert update["prior"]["name"] == "dc01" and update["new"]["name"] == "dc01-renamed"
    assert update["username"]


def test_duplicate_warnings_never_merge(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    first = admin.post(
        f"{base}/assets",
        json={
            "name": "web01",
            "asset_type": "server",
            "identifiers": [{"kind": "ipv4", "value": "10.10.10.5"}],
        },
    ).json()["asset"]
    second = admin.post(
        f"{base}/assets",
        json={
            "name": "web02",
            "asset_type": "server",
            "identifiers": [{"kind": "ipv4", "value": "10.10.10.5"}],
        },
    )
    assert second.status_code == 201
    warnings = second.json()["duplicate_warnings"]
    assert warnings[0]["asset_id"] == first["id"]
    assert "can be reassigned" in warnings[0]["reason"]
    assert second.json()["asset"]["id"] != first["id"]
    assert admin.get(f"{base}/assets").json()["total"] == 2


def test_relationships_and_search(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    a = admin.post(f"{base}/assets", json={"name": "ws-07", "asset_type": "workstation"}).json()
    b = admin.post(
        f"{base}/assets",
        json={
            "name": "files",
            "asset_type": "file_server",
            "identifiers": [{"kind": "hostname", "value": "FS01"}],
        },
    ).json()
    src, dst = a["asset"]["id"], b["asset"]["id"]
    r = admin.post(
        f"{base}/relationships",
        json={
            "source_asset_id": src,
            "target_asset_id": dst,
            "rel_type": "accesses_share",
            "protocol": "smb",
            "port": 445,
            "confidence": "moderate",
        },
    )
    assert r.status_code == 201, r.text
    rel = r.json()
    assert rel["verification"] == "asserted" and rel["source_kind"] == "analyst_assertion"
    # Multiple relationships per pair are allowed.
    assert (
        admin.post(
            f"{base}/relationships",
            json={"source_asset_id": src, "target_asset_id": dst, "rel_type": "administers"},
        ).status_code
        == 201
    )
    assert admin.get(f"{base}/relationships", params={"asset_id": dst}).json()["total"] == 2
    hits = admin.get(f"{base}/search", params={"q": "fs01"}).json()
    assert any(h["id"] == dst and "hostname" in h["detail"] for h in hits)
    assert admin.get(f"{base}/search", params={"q": "%"}).json() == []
    assert admin.delete(f"{base}/assets/{dst}").status_code == 204
    assert admin.get(f"{base}/relationships/{rel['id']}").status_code == 404


def test_investigation_crud(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    r = admin.post(f"{base}/investigations", json={"title": "Suspicious RDP", "scope": "DMZ"})
    assert r.status_code == 201
    inv = r.json()
    r = admin.patch(f"{base}/investigations/{inv['id']}", json={"version": 1, "status": "active"})
    assert r.json()["status"] == "active"
