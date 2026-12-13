from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db

pytestmark = requires_db

NMAP = (Path(__file__).parent / "fixtures" / "nmap_small.xml").read_bytes()


def upload(client: Client, ws: str, data: bytes, name: str = "scan.xml", **params: Any) -> Any:
    return client.post(
        f"/api/v1/workspaces/{ws}/evidence",
        params={"filename": name, **params},
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )


def test_nmap_upload_creates_pending_observations(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    # An existing asset with the gateway's MAC should be suggested, never merged.
    known = admin.post(
        f"{base}/assets",
        json={
            "name": "core-gw",
            "asset_type": "router",
            "identifiers": [{"kind": "mac", "value": "00:00:5e:00:53:01"}],
        },
    ).json()["asset"]

    r = upload(admin, ws, NMAP, source_description="Scan by J. Analyst from jump host")
    assert r.status_code == 201, r.text
    body = r.json()
    ev = body["evidence"]
    assert body["duplicate"] is False and body["queued"] is True
    assert ev["detected_format"] == "nmap_xml" and len(ev["sha256"]) == 64
    assert inline_worker == ["succeeded"]

    ev = admin.get(f"{base}/evidence/{ev['id']}").json()
    assert ev["latest_job"]["status"] == "succeeded"
    assert ev["latest_job"]["stats"]["observations"] == 2
    assert ev["pending_observations"] == 2

    obs = admin.get(f"{base}/observations").json()
    assert obs["total"] == 2
    gw = next(o for o in obs["items"] if o["label"] == "gw.example.test")
    assert gw["suggested_asset_id"] == known["id"] and "MAC" in gw["suggestion_reason"]
    assert gw["source_kind"] == "observation" and gw["evidence_filename"] == "scan.xml"
    assert [s["port"] for s in gw["services"]] == [22, 443]

    # The existing asset is unchanged until an analyst accepts the observation.
    assert len(admin.get(f"{base}/assets/{known['id']}").json()["identifiers"]) == 1


def test_accept_link_and_reject(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    known = admin.post(
        f"{base}/assets",
        json={
            "name": "core-gw",
            "asset_type": "router",
            "identifiers": [{"kind": "mac", "value": "00:00:5e:00:53:01"}],
        },
    ).json()["asset"]
    upload(admin, ws, NMAP)
    items = admin.get(f"{base}/observations").json()["items"]
    gw = next(o for o in items if o["label"] == "gw.example.test")
    plc = next(o for o in items if o["label"] == "192.0.2.5")

    r = admin.post(
        f"{base}/observations/{gw['id']}/review", json={"action": "link", "asset_id": known["id"]}
    )
    assert r.status_code == 200, r.text
    asset = admin.get(f"{base}/assets/{known['id']}").json()
    assert asset["name"] == "core-gw" and asset["asset_type"] == "router"  # not overwritten
    observed = [i for i in asset["identifiers"] if i["source_kind"] == "observation"]
    assert {i["kind"] for i in observed} == {"ipv4", "fqdn"}  # MAC already present
    assert all(i["source_ref"] == f"evidence:{gw['evidence_id']}" for i in observed)
    assert all(i["valid_from"] for i in observed)
    history = admin.get(f"{base}/assets/{known['id']}/observations").json()
    assert history[0]["id"] == gw["id"] and len(history[0]["services"]) == 2
    assert all(s["asset_id"] == known["id"] for s in history[0]["services"])

    again = admin.post(f"{base}/observations/{gw['id']}/review", json={"action": "reject"})
    assert again.status_code == 409

    r = admin.post(
        f"{base}/observations/{plc['id']}/review",
        json={"action": "accept_new", "name": "plc-1", "asset_type": "plc"},
    )
    assert r.status_code == 200, r.text
    new_id = r.json()["asset_id"]
    created = admin.get(f"{base}/assets/{new_id}").json()
    assert created["source_kind"] == "observation" and created["asset_type"] == "plc"

    assert admin.get(f"{base}/observations").json()["total"] == 0
    actions = {e["action"] for e in admin.get(f"{base}/audit").json()["items"]}
    assert {"evidence.uploaded", "import.succeeded", "observation.linked",
            "observation.accepted"} <= actions  # fmt: skip


def test_same_file_twice_changes_nothing(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    first = upload(admin, ws, NMAP).json()
    second = upload(admin, ws, NMAP, name="renamed.xml").json()
    assert second["duplicate"] is True
    assert second["evidence"]["id"] == first["evidence"]["id"]
    assert len(admin.get(f"{base}/evidence").json()) == 1
    r = admin.post(f"{base}/evidence/{first['evidence']['id']}/parse")
    assert r.status_code == 409
    assert admin.get(f"{base}/observations").json()["total"] == 2
    assert inline_worker == ["succeeded"]


def test_malformed_file_fails_whole_and_can_retry(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    broken = NMAP[: len(NMAP) // 2]
    ev = upload(admin, ws, broken).json()["evidence"]
    ev = admin.get(f"{base}/evidence/{ev['id']}").json()
    assert ev["latest_job"]["status"] == "failed"
    assert "Malformed" in ev["latest_job"]["error"]
    assert admin.get(f"{base}/observations").json()["total"] == 0
    r = admin.post(f"{base}/evidence/{ev['id']}/parse")
    assert r.status_code == 200 and r.json()["status"] == "queued"
    assert inline_worker == ["failed", "failed"]
    jobs = admin.get(f"{base}/evidence/{ev['id']}/jobs").json()
    assert len(jobs) == 2


def test_unknown_format_is_stored_but_not_parsed(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    r = upload(admin, ws, b"\x89PNG\r\n\x1a\nnot a scan", name="photo.png")
    assert r.status_code == 201
    assert r.json()["evidence"]["detected_format"] == "unknown"
    assert r.json()["queued"] is False and inline_worker == []
    r = admin.post(f"/api/v1/workspaces/{ws}/evidence/{r.json()['evidence']['id']}/parse")
    assert r.status_code == 422


def test_download_is_attachment_with_hash(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    ev = upload(admin, ws, b"<script>alert(1)</script>", name='x".html').json()["evidence"]
    r = admin.get(f"/api/v1/workspaces/{ws}/evidence/{ev['id']}/content")
    assert r.status_code == 200
    assert r.content == b"<script>alert(1)</script>"
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-evidence-sha256"] == ev["sha256"]


def test_upload_limits_and_roles(
    api: Callable[[], Any],
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = workspace["id"]
    reviewer = member(api, admin, ws, "reviewer")
    assert upload(reviewer, ws, NMAP).status_code == 403
    outsider = Client(api, *__import__("conftest").make_user())
    assert upload(outsider, ws, NMAP).status_code == 404
    assert upload(admin, ws, b"").status_code == 422

    from cartographer.core.settings import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_bytes", 100)
    assert upload(admin, ws, b"x" * 101).status_code == 413


def test_evidence_isolated_between_workspaces(
    api: Callable[[], Any], admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    ev = upload(admin, ws, NMAP).json()["evidence"]
    other_admin = Client(api, *__import__("conftest").make_user(admin=True))
    other = other_admin.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    # Same bytes uploaded elsewhere become separate evidence records.
    ev2 = upload(other_admin, other, NMAP).json()
    assert ev2["duplicate"] is False and ev2["evidence"]["id"] != ev["id"]
    assert other_admin.get(f"/api/v1/workspaces/{ws}/evidence/{ev['id']}").status_code == 404
    assert other_admin.get(f"/api/v1/workspaces/{other}/evidence/{ev['id']}").status_code == 404
    obs = admin.get(f"/api/v1/workspaces/{ws}/observations").json()["items"][0]
    r = other_admin.post(
        f"/api/v1/workspaces/{other}/observations/{obs['id']}/review", json={"action": "reject"}
    )
    assert r.status_code == 404


def test_evidence_content_fields_are_immutable(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from cartographer.core.db import get_owner_engine

    ev = upload(admin, workspace["id"], NMAP).json()["evidence"]
    with pytest.raises(DBAPIError, match="cannot be changed"), get_owner_engine().begin() as c:
        c.execute(
            text("UPDATE evidence_items SET sha256 = repeat('0', 64) WHERE id = :id"),
            {"id": ev["id"]},
        )
    r = admin.patch(
        f"/api/v1/workspaces/{workspace['id']}/evidence/{ev['id']}",
        json={"description": "Perimeter scan, Dec 12"},
    )
    assert r.status_code == 200 and r.json()["description"] == "Perimeter scan, Dec 12"


def test_inventory_csv_evidence_and_bulk_review(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    admin.post(
        f"{base}/segments", json={"kind": "subnet", "name": "Servers", "cidr": "192.0.2.0/24"}
    )
    csv_bytes = (
        b"name,type,ip,segment,criticality,tags\n"
        b"dc01,domain controller,192.0.2.10,Servers,high,ad;tier0\n"
        b"app01,server,192.0.2.20,Servers,medium,\n"
    )
    ev = upload(admin, ws, csv_bytes, name="cmdb.csv").json()["evidence"]
    assert ev["detected_format"] == "inventory_csv"
    items = admin.get(f"{base}/observations").json()["items"]
    assert {o["source_kind"] for o in items} == {"inventory_import"}
    r = admin.post(
        f"{base}/observations/review",
        json={"ids": [o["id"] for o in items], "action": "accept_new"},
    )
    assert r.json() == {"accepted": 2, "linked": 0, "rejected": 0, "skipped": 0}
    assets = admin.get(f"{base}/assets", params={"q": "dc01"}).json()["items"]
    dc = admin.get(f"{base}/assets/{assets[0]['id']}").json()
    assert dc["asset_type"] == "domain_controller" and dc["criticality"] == "high"
    assert dc["tags"] == ["ad", "tier0"] and len(dc["segment_ids"]) == 1
    assert dc["source_kind"] == "inventory_import"


def chunked(client: Client, ws: str, data: bytes, name: str, chunk: int | None = None) -> Any:
    base = f"/api/v1/workspaces/{ws}/uploads"
    r = client.post(base, json={"filename": name, "size": len(data), "description": "big"})
    assert r.status_code == 201, r.text
    sess = r.json()
    step = chunk or sess["chunk_size"]
    for off in range(0, len(data), step):
        part = data[off : off + step]
        r = client.put(
            f"{base}/{sess['id']}",
            params={"offset": off},
            content=part,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert r.status_code == 200, r.text
    return client.post(f"{base}/{sess['id']}/complete")


def test_chunked_upload_matches_single(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    import hashlib
    import os

    ws = workspace["id"]
    data = os.urandom(9 * 1024 * 1024 + 123)
    # Too large for a single request.
    assert upload(admin, ws, data, name="big.bin").status_code == 413
    r = chunked(admin, ws, data, "big.bin")
    assert r.status_code == 201, r.text
    ev = r.json()["evidence"]
    assert ev["sha256"] == hashlib.sha256(data).hexdigest()
    assert ev["size_bytes"] == len(data) and ev["description"] == "big"
    got = admin.get(f"/api/v1/workspaces/{ws}/evidence/{ev['id']}/content")
    assert got.content == data
    # Nmap XML sent in small chunks is detected and parsed like a single upload.
    r = chunked(admin, ws, NMAP, "scan.xml", chunk=500)
    assert r.json()["evidence"]["detected_format"] == "nmap_xml"
    assert inline_worker == ["succeeded"]


def test_chunked_upload_rules(
    api: Callable[[], Any], admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}/uploads"
    sess = admin.post(base, json={"filename": "x.bin", "size": 10}).json()
    put = lambda off, body: admin.put(  # noqa: E731
        f"{base}/{sess['id']}",
        params={"offset": off},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert put(5, b"abcde").status_code == 409  # out of order
    assert put(0, b"abcdef").status_code == 200
    assert put(6, b"ghijk").status_code == 413  # past the declared size
    assert admin.post(f"{base}/{sess['id']}/complete").status_code == 409  # incomplete
    other = member(api, admin, ws, "analyst")
    assert (
        other.put(f"{base}/{sess['id']}", params={"offset": 6}, content=b"ghij").status_code == 404
    )  # only the uploader can add to it
    assert admin.delete(f"{base}/{sess['id']}").status_code == 204
    assert put(6, b"ghij").status_code == 404

    from cartographer.core.settings import get_settings

    limit = get_settings().max_upload_bytes
    assert admin.post(base, json={"filename": "x", "size": limit + 1}).status_code == 413


def test_single_upload_must_match_content_length(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    # A body shorter than its declared length (cut off by a proxy, say) is not stored.
    from cartographer.core import evidence

    ws = workspace["id"]

    async def short() -> Any:
        yield b"name,ip\n"

    import asyncio

    with pytest.raises(evidence.IncompleteUploadError):
        asyncio.run(evidence.store_stream(short(), 100))
    assert admin.get(f"/api/v1/workspaces/{ws}/evidence").json() == []
