"""Backup and restore (ADR 0028): stream format, verification, evidence restore, and a full
round trip through pg_dump and pg_restore."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    TEST_SERVER_URL,
    Client,
    _admin_exec,
    _with_db,
    make_user,
    requires_db,
    use_database,
)
from sqlalchemy import create_engine

from cartographer import cli
from cartographer.core import backup

DUMP = b"PGDMP fake dump bytes " * 100


def _store(root: Path, data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    path = root / sha[:2] / sha[2:4] / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha


def _backup(root: Path, hashes: list[str], rev: str = "0022_reports") -> tuple[bytes, Any]:
    out = io.BytesIO()
    report = backup.write(out, io.BytesIO(DUMP), len(DUMP), root, hashes, rev)
    return out.getvalue(), report


def test_backup_verifies_and_restores_evidence(tmp_path: Path) -> None:
    src = tmp_path / "src"
    a = _store(src, b"conn log bytes")
    b = _store(src, b"x" * 3_000_000)
    gone = "0" * 64
    damaged = _store(src, b"original")
    (src / damaged[:2] / damaged[2:4] / damaged).write_bytes(b"tampered")

    data, report = _backup(src, [a, b, gone, damaged])
    assert report.manifest["evidence"] == {"files": 2, "bytes": 14 + 3_000_000}
    assert report.manifest["evidence_missing"] == [gone]
    assert report.manifest["evidence_damaged"] == [damaged]
    assert len(report.problems) == 2
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        names = tar.getnames()
    assert names[0] == "database.dump" and names[-1] == "manifest.json"

    checked = backup.verify(io.BytesIO(data), {"0021_identity", "0022_reports"})
    assert checked.ok, checked.problems
    assert checked.manifest["schema_revision"] == "0022_reports"

    newer = backup.verify(io.BytesIO(data), {"0021_identity"})
    assert any("newer version" in p for p in newer.problems)

    dest = tmp_path / "dest"
    _store(dest, b"conn log bytes")  # already present: kept, not rewritten
    r = backup.restore_evidence(io.BytesIO(data), dest)
    assert (r.evidence_written, r.evidence_present, r.problems) == (1, 1, [])
    restored = dest / b[:2] / b[2:4] / b
    assert restored.read_bytes() == b"x" * 3_000_000
    assert oct(restored.stat().st_mode & 0o777) == "0o440"
    assert not list((dest / ".incoming").iterdir())


def _tamper(data: bytes, member: str) -> bytes:
    """Rewrite a backup with one member's content changed (same size)."""
    src = tarfile.open(fileobj=io.BytesIO(data))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as dst:
        for m in src.getmembers():
            body = src.extractfile(m)
            assert body is not None
            content = body.read()
            if m.name == member:
                content = bytes([content[0] ^ 1]) + content[1:]
            dst.addfile(m, io.BytesIO(content))
    return out.getvalue()


def test_damaged_backups_are_caught(tmp_path: Path) -> None:
    sha = _store(tmp_path, b"evidence")
    data, _ = _backup(tmp_path, [sha])

    bad_ev = _tamper(data, f"evidence/{sha}")
    v = backup.verify(io.BytesIO(bad_ev))
    assert any("does not match its hash" in p for p in v.problems)
    dest = tmp_path / "dest"
    r = backup.restore_evidence(io.BytesIO(bad_ev), dest)
    assert r.evidence_written == 0 and r.problems
    assert not (dest / sha[:2] / sha[2:4] / sha).exists()

    bad_db = _tamper(data, "database.dump")
    assert any(
        "database.dump does not match" in p for p in backup.verify(io.BytesIO(bad_db)).problems
    )

    with pytest.raises(backup.BackupError, match=r"no manifest|cut short"):
        backup.verify(io.BytesIO(data[: len(data) // 2]))


def _tar(entries: list[tarfile.TarInfo], bodies: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for info in entries:
            body = bodies.get(info.name)
            tar.addfile(info, io.BytesIO(body) if body is not None else None)
    return out.getvalue()


@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("file", "../../etc/passwd"),
        ("file", "evidence/../../x"),
        ("file", "/abs/evidence"),
        ("file", "evidence/ABC"),
        ("symlink", f"evidence/{'a' * 64}"),
        ("dir", "evidence"),
    ],
)
def test_unexpected_entries_are_refused(tmp_path: Path, kind: str, name: str) -> None:
    info = tarfile.TarInfo(name)
    if kind == "symlink":
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
    elif kind == "dir":
        info.type = tarfile.DIRTYPE
    else:
        info.size = 3
    data = _tar([info], {name: b"abc"})
    with pytest.raises(backup.BackupError, match="Unexpected"):
        backup.verify(io.BytesIO(data))
    with pytest.raises(backup.BackupError):
        backup.restore_evidence(io.BytesIO(data), tmp_path / "store")
    assert not (tmp_path / "store").exists() or not any((tmp_path / "store").rglob("*a*"))


def test_manifest_must_come_last_and_match(tmp_path: Path) -> None:
    manifest = json.dumps({"format": backup.FORMAT, "format_version": 1, "files": []}).encode()
    m = tarfile.TarInfo("manifest.json")
    m.size = len(manifest)
    d = tarfile.TarInfo("database.dump")
    d.size = 3
    data = _tar([m, d], {"manifest.json": manifest, "database.dump": b"abc"})
    with pytest.raises(backup.BackupError, match="last file"):
        backup.verify(io.BytesIO(data))

    data = _tar([d, m], {"manifest.json": manifest, "database.dump": b"abc"})
    problems = backup.verify(io.BytesIO(data)).problems
    assert any("not in the manifest" in p for p in problems)
    assert any("no database dump" in p for p in problems)

    other = json.dumps({"format": "something-else"}).encode()
    m.size = len(other)
    data = _tar([d, m], {"manifest.json": other, "database.dump": b"abc"})
    assert backup.verify(io.BytesIO(data)).problems == ["This is not a Cartographer backup."]


def test_known_revisions_include_the_newest_migration() -> None:
    revs = cli.known_revisions()
    assert "0001_initial" in revs or any(r.startswith("0001") for r in revs)
    assert any(r.startswith("0022") for r in revs)


@requires_db
@pytest.mark.skipif(shutil.which("pg_dump") is None, reason="needs pg_dump and pg_restore")
def test_full_round_trip_through_pg_dump(api: Any, database_url: str, tmp_path: Path) -> None:
    from cartographer.core.settings import get_settings

    use_database(database_url)
    username, password = make_user(admin=True)
    owner = Client(api, username, password)
    ws = owner.post("/api/v1/workspaces", json={"name": "Backup test"}).json()["id"]
    base = f"/api/v1/workspaces/{ws}"
    asset = owner.post(f"{base}/assets", json={"name": "restore-me", "asset_type": "server"})
    assert asset.status_code == 201
    body = b"#fields\tts\n" + os.urandom(2048)
    ev = owner.post(
        f"{base}/evidence",
        params={"filename": "notes.txt"},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert ev.status_code == 201, ev.text
    ev_id = ev.json()["evidence"]["id"]

    # pg_dump refuses a server newer than itself; the backup script runs it in the server's own
    # container, so here only a matching or newer client is a fair test.
    version = subprocess.run(["pg_dump", "--version"], check=True, capture_output=True, text=True)
    client_major = int(version.stdout.split()[-1].split(".")[0])
    engine = create_engine(database_url)
    with engine.connect() as conn:
        server_major = int(str(conn.exec_driver_sql("SHOW server_version_num").scalar())) // 10000
    engine.dispose()
    if client_major < server_major:
        pytest.skip(f"pg_dump {client_major} is older than the server ({server_major})")

    dump = subprocess.run(
        ["pg_dump", "--format=custom", f"--dbname={database_url}"], check=True, capture_output=True
    ).stdout
    evidence_dir = Path(get_settings().evidence_dir)
    engine = create_engine(database_url)
    with engine.connect() as conn:
        rev, hashes = backup.revision(conn), backup.evidence_hashes(conn)
    engine.dispose()
    out = io.BytesIO()
    backup.write(out, io.BytesIO(dump), len(dump), evidence_dir, hashes, rev)
    data = out.getvalue()
    assert backup.verify(io.BytesIO(data), cli.known_revisions()).ok

    # Restore into an empty database and an empty evidence store.
    assert TEST_SERVER_URL
    name = "cartographer_restore_" + os.urandom(3).hex()
    _admin_exec(f'CREATE DATABASE "{name}"')
    target = _with_db(TEST_SERVER_URL, name)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        member = tar.extractfile("database.dump")
        assert member is not None
        restored_dump = member.read()
    subprocess.run(
        ["pg_restore", "--exit-on-error", "--single-transaction", f"--dbname={target}"],
        input=restored_dump,
        check=True,
        capture_output=True,
    )
    new_store = tmp_path / "evidence"
    r = backup.restore_evidence(io.BytesIO(data), new_store)
    assert r.ok and r.evidence_written == len(hashes)

    old_dir = os.environ["CARTOGRAPHER_EVIDENCE_DIR"]
    try:
        os.environ["CARTOGRAPHER_EVIDENCE_DIR"] = str(new_store)
        use_database(target)
        again = Client(api, username, password)
        names = [a["name"] for a in again.get(f"{base}/assets").json()["items"]]
        assert "restore-me" in names
        got = again.get(f"{base}/evidence/{ev_id}/content")
        assert got.status_code == 200 and got.content == body
        actions = {e["action"] for e in again.get(f"{base}/audit").json()["items"]}
        assert {"asset.created", "evidence.uploaded"} <= actions
    finally:
        os.environ["CARTOGRAPHER_EVIDENCE_DIR"] = old_dir
        use_database(database_url)
