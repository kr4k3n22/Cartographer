"""Folder sources: Zeek logs read in place from a folder on the host (ADR 0030)."""

import gzip
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db

CONN_LOG = (Path(__file__).parent / "fixtures" / "zeek_conn.log").read_bytes()
OLD = 1_700_000_000  # a modification time well in the past, so files count as finished


@pytest.fixture
def log_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from cartographer.core import evidence, jobs

    root = tmp_path / "logs"
    day = root / "zeek" / "2025-12-12"
    day.mkdir(parents=True)
    (root / "zeek" / "current").mkdir()
    rotated = day / "conn.12:00:00-13:00:00.log.gz"
    rotated.write_bytes(gzip.compress(CONN_LOG))
    os.utime(rotated, (OLD, OLD))
    # Zeek's open logs: never read.
    live = root / "zeek" / "current" / "conn.log"
    live.write_bytes(CONN_LOG)
    os.utime(live, (OLD, OLD))
    # Still being written (just modified): not read yet.
    (day / "dns.13:00:00-14:00:00.log").write_bytes(b"#path\tdns\n")
    # A link out of the folder: not followed.
    outside = tmp_path / "secret.log"
    outside.write_bytes(CONN_LOG)
    (day / "ssl.log").symlink_to(outside)
    # Not a Zeek log name.
    notes = day / "notes.txt"
    notes.write_bytes(b"hello")
    os.utime(notes, (OLD, OLD))

    monkeypatch.setattr(evidence, "log_root", lambda: root)
    monkeypatch.setattr(jobs, "enqueue_folder_scan", lambda *a: True)
    return root


def _scan(source: dict[str, Any]) -> Any:
    from cartographer.core import folder_sources
    from cartographer.core.db import new_session

    with new_session(uuid.UUID(source["service_user_id"])) as db:
        return folder_sources.scan(db, uuid.UUID(source["id"]))


@requires_db
def test_folder_source_reads_rotated_logs_in_place(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str], log_folder: Path
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    folders = admin.get("/api/v1/log-folders").json()
    assert folders["mounted"] and "zeek" in folders["folders"]

    r = admin.post(
        f"{base}/folder-sources", json={"name": "Sensor 1", "kind": "zeek", "folder_path": "zeek"}
    )
    assert r.status_code == 201, r.text
    source = r.json()
    assert source["folder_path"] == "zeek" and source["token_prefix"] is None

    result = _scan(source)
    assert (result.read, result.failed, result.error) == (1, 0, "")
    assert inline_worker == ["succeeded"]

    files = admin.get(f"{base}/ingest-sources/{source['id']}/files").json()
    assert [f["rel_path"] for f in files] == ["zeek/2025-12-12/conn.12:00:00-13:00:00.log.gz"]
    ev_id = files[0]["evidence_id"]
    batches = admin.get(f"{base}/evidence", params={"source": source["id"]}).json()
    ev = admin.get(f"{base}/evidence/{ev_id}").json()
    assert ev["detected_format"] == "zeek_log", batches
    # Nothing was copied into the evidence store: the record points at the folder.
    from cartographer.core import evidence

    assert not evidence.path_for(ev["sha256"]).exists()
    content = admin.get(f"{base}/evidence/{ev_id}/content")
    assert content.status_code == 200 and gzip.decompress(content.content) == CONN_LOG

    # The hosts it saw are proposed like any other import, and Map it works on the source.
    built = admin.post(
        f"{base}/maps/from-evidence", json={"source_id": source["id"], "map_name": "Sensor 1"}
    ).json()
    assert built["accepted"] == 4 and built["placed"] == 4

    # A second scan finds nothing new.
    again = _scan(source)
    assert (again.read, again.duplicate, again.skipped) == (0, 0, 0)

    # If the file in the folder changes, the evidence no longer verifies and is not served.
    rotated = log_folder / "zeek" / "2025-12-12" / "conn.12:00:00-13:00:00.log.gz"
    rotated.write_bytes(gzip.compress(CONN_LOG + b"\n"))
    assert admin.get(f"{base}/evidence/{ev_id}/content").status_code == 409

    # The changed file has a new size and time, so it is read as new evidence.
    os.utime(rotated, (OLD + 10, OLD + 10))
    assert _scan(source).read == 1

    assert admin.post(f"{base}/ingest-sources/{source['id']}/token").status_code == 409
    assert admin.post(f"{base}/ingest-sources/{source['id']}/scan").status_code == 202


@requires_db
def test_folder_source_permissions_and_paths(
    api: Any, admin: Client, workspace: dict[str, Any], log_folder: Path
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    body = {"name": "x", "kind": "zeek", "folder_path": "zeek"}
    ws_admin = member(api, admin, workspace["id"], "workspace_admin")
    r = ws_admin.post(f"{base}/folder-sources", json=body)
    assert r.status_code == 403 and "system administrator" in r.json()["detail"]
    assert ws_admin.get("/api/v1/log-folders").status_code == 403

    for bad in ("../", "zeek/../../etc", "missing"):
        r = admin.post(f"{base}/folder-sources", json={**body, "folder_path": bad})
        assert r.status_code == 422, bad


@requires_db
def test_active_sources_lookup_needs_no_user(
    admin: Client, workspace: dict[str, Any], log_folder: Path
) -> None:
    from cartographer.core import folder_sources
    from cartographer.core.db import new_session

    base = f"/api/v1/workspaces/{workspace['id']}"
    src = admin.post(
        f"{base}/folder-sources", json={"name": "y", "kind": "zeek", "folder_path": ""}
    ).json()
    with new_session() as db:
        active = folder_sources.active_sources(db)
    assert (uuid.UUID(src["id"]), uuid.UUID(src["service_user_id"])) in active
    admin.post(f"{base}/ingest-sources/{src['id']}/revoke")
    with new_session() as db:
        assert uuid.UUID(src["id"]) not in {s for s, _ in folder_sources.active_sources(db)}


def test_zeek_names() -> None:
    from cartographer.core.folder_sources import wanted
    from cartographer.core.models import IngestKind

    for name in ("conn.log", "conn.00:00:00-01:00:00.log.gz", "dns.log.gz", "kerberos.log"):
        assert wanted(IngestKind.ZEEK, name), name
    for name in ("notes.txt", "conn.log.1", "stats.log", "loaded_scripts.log"):
        assert not wanted(IngestKind.ZEEK, name), name
    assert wanted(IngestKind.SYSMON, "sysmon-2025-12-12.ndjson.gz")
