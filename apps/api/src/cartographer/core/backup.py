"""Backup and restore (ADR 0028).

A backup is one tar stream: the PostgreSQL dump (custom format, made by pg_dump in the database
container), every evidence file under its SHA-256, and `manifest.json` last, which records the
size and SHA-256 of every member, the schema revision and the version that made it.

Everything here works on streams so the backend container needs no scratch space: the backup
script pipes the dump in and the tar out, and restore reads the tar from stdin. Reading never
calls `extractall`; only regular files with known names are accepted, and every evidence file is
checked against its own name before it is written.
"""

import hashlib
import io
import json
import os
import re
import tarfile
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from cartographer import __version__

FORMAT = "cartographer-backup"
FORMAT_VERSION = 1
MANIFEST = "manifest.json"
DATABASE = "database.dump"
_EVIDENCE = re.compile(r"evidence/([0-9a-f]{64})")
_CHUNK = 1024 * 1024
MAX_MANIFEST = 64 * 1024 * 1024


class BackupError(Exception):
    pass


class _Hashing(io.RawIOBase):
    """Reads at most `size` bytes from a stream and hashes them on the way through."""

    def __init__(self, inner: IO[bytes], size: int) -> None:
        self.inner = inner
        self.left = size
        self.digest = hashlib.sha256()
        self.count = 0

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        want = self.left if n is None or n < 0 else min(n, self.left)
        data = self.inner.read(want)
        self.left -= len(data)
        self.count += len(data)
        self.digest.update(data)
        return data

    def readinto(self, b: Any) -> int:
        data = self.read(len(b))
        b[: len(data)] = data
        return len(data)


@dataclass
class Report:
    """What a backup holds or what a restore did, for the operator."""

    manifest: dict[str, Any] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    evidence_written: int = 0
    evidence_present: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems


def revision(conn: Connection) -> str:
    value = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    return str(value)


def evidence_hashes(conn: Connection) -> list[str]:
    # Files read in place from the operator's log folder (ADR 0030) are not in the store and are
    # not backed up; the operator's folder is theirs to keep. Their records and hashes are in
    # the database dump.
    rows = conn.execute(
        text(
            "SELECT DISTINCT sha256 FROM evidence_items WHERE external_path IS NULL ORDER BY sha256"
        )
    )
    return [str(r[0]) for r in rows]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _evidence_path(root: Path, sha: str) -> Path:
    return root / sha[:2] / sha[2:4] / sha


def _info(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o600
    info.mtime = int(datetime.now(UTC).timestamp())
    return info


def write(
    out: IO[bytes],
    db_dump: IO[bytes],
    db_size: int,
    evidence_root: Path,
    hashes: Iterable[str],
    schema_revision: str,
) -> Report:
    """Write a backup tar to `out`. Evidence files that are missing or no longer match their
    hash are left out and listed in the manifest, so a damaged store is visible, not hidden."""
    report = Report()
    files: list[dict[str, Any]] = []
    missing: list[str] = []
    damaged: list[str] = []
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        reader = _Hashing(db_dump, db_size)
        tar.addfile(_info(DATABASE, db_size), reader)
        if reader.count != db_size:
            raise BackupError(f"The database dump ended after {reader.count} of {db_size} bytes.")
        files.append({"name": DATABASE, "size": db_size, "sha256": reader.digest.hexdigest()})
        total = 0
        for sha in hashes:
            path = _evidence_path(evidence_root, sha)
            if not path.is_file() or path.is_symlink():
                missing.append(sha)
                continue
            # The store is write-once, but check anyway: a backup must not carry damage forward.
            if _file_sha256(path) != sha:
                damaged.append(sha)
                continue
            size = path.stat().st_size
            with path.open("rb") as f:
                hr = _Hashing(f, size)
                tar.addfile(_info(f"evidence/{sha}", size), hr)
            if hr.digest.hexdigest() != sha:
                raise BackupError(f"Evidence file {sha} changed while it was being read.")
            files.append({"name": f"evidence/{sha}", "size": size, "sha256": sha})
            total += size
        manifest = {
            "format": FORMAT,
            "format_version": FORMAT_VERSION,
            "created_at": datetime.now(UTC).isoformat(),
            "app_version": __version__,
            "schema_revision": schema_revision,
            "evidence": {"files": len(files) - 1, "bytes": total},
            "evidence_missing": missing,
            "evidence_damaged": damaged,
            "files": files,
        }
        body = json.dumps(manifest, indent=2).encode()
        tar.addfile(_info(MANIFEST, len(body)), io.BytesIO(body))
    report.manifest = manifest
    if missing:
        report.problems.append(f"{len(missing)} evidence files are missing from the store.")
    if damaged:
        report.problems.append(f"{len(damaged)} evidence files do not match their hash.")
    return report


def _members(stream: IO[bytes]) -> Iterable[tuple[tarfile.TarInfo, IO[bytes]]]:
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                if not member.isreg():
                    raise BackupError(f"Unexpected entry {member.name!r}: only plain files.")
                if member.name not in (MANIFEST, DATABASE) and not _EVIDENCE.fullmatch(member.name):
                    raise BackupError(f"Unexpected file {member.name!r} in the backup.")
                f = tar.extractfile(member)
                if f is None:
                    raise BackupError(f"Could not read {member.name!r}.")
                yield member, f
    except tarfile.TarError as e:
        raise BackupError(f"Not a readable backup: {e}") from e


def _check_manifest(
    manifest: dict[str, Any], seen: dict[str, tuple[int, str]], known: set[str] | None
) -> list[str]:
    problems: list[str] = []
    if manifest.get("format") != FORMAT:
        return ["This is not a Cartographer backup."]
    if manifest.get("format_version") != FORMAT_VERSION:
        return [f"Backup format version {manifest.get('format_version')} is not supported."]
    listed = {f["name"]: (int(f["size"]), str(f["sha256"])) for f in manifest.get("files", [])}
    for name, (size, sha) in listed.items():
        got = seen.get(name)
        if got is None:
            problems.append(f"{name} is listed in the manifest but not in the backup.")
        elif got != (size, sha):
            problems.append(f"{name} does not match the manifest (damaged or changed).")
    for name in seen.keys() - listed.keys():
        problems.append(f"{name} is in the backup but not in the manifest.")
    if DATABASE not in listed:
        problems.append("The backup has no database dump.")
    rev = manifest.get("schema_revision")
    if known is not None and rev not in known:
        problems.append(
            f"The backup's schema revision {rev!r} is unknown to this version of Cartographer. "
            "It was probably made by a newer version; install that version or newer to restore it."
        )
    return problems


def _guarded(fn: Any) -> Any:
    """Turn tar read errors raised while reading a member into BackupError."""

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except tarfile.TarError as e:
            raise BackupError(f"The backup is cut short or damaged: {e}") from e

    wrapper.__doc__ = fn.__doc__
    return wrapper


@_guarded
def verify(stream: IO[bytes], known_revisions: set[str] | None = None) -> Report:
    """Read a whole backup, hash every member and compare with the manifest."""
    report = Report()
    seen: dict[str, tuple[int, str]] = {}
    manifest: dict[str, Any] | None = None
    for member, f in _members(stream):
        if member.name == MANIFEST:
            if member.size > MAX_MANIFEST:
                raise BackupError("The manifest is too large.")
            manifest = json.loads(f.read())
            continue
        if manifest is not None:
            raise BackupError("The manifest must be the last file in the backup.")
        hr = _Hashing(f, member.size)
        while hr.read(_CHUNK):
            pass
        seen[member.name] = (hr.count, hr.digest.hexdigest())
        m = _EVIDENCE.fullmatch(member.name)
        if m and hr.digest.hexdigest() != m.group(1):
            report.problems.append(f"{member.name} does not match its hash.")
    if manifest is None:
        raise BackupError("The backup has no manifest; it may be cut short.")
    report.manifest = manifest
    report.problems += _check_manifest(manifest, seen, known_revisions)
    return report


@_guarded
def restore_evidence(stream: IO[bytes], evidence_root: Path) -> Report:
    """Write the backup's evidence files into the store. Each file is hashed while it is written
    to a temporary name and only moved into place if it matches; files already present are
    kept. Nothing outside the store's own layout is ever written."""
    report = Report()
    incoming = evidence_root / ".incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    for member, f in _members(stream):
        m = _EVIDENCE.fullmatch(member.name)
        if member.name == MANIFEST:
            report.manifest = json.loads(f.read(MAX_MANIFEST))
            continue
        if not m:
            continue
        sha = m.group(1)
        final = _evidence_path(evidence_root, sha)
        if final.is_file() and _file_sha256(final) == sha:
            report.evidence_present += 1
            continue
        fd, tmp_name = tempfile.mkstemp(dir=incoming, prefix="restore-")
        tmp = Path(tmp_name)
        digest = hashlib.sha256()
        with os.fdopen(fd, "wb") as w:
            while chunk := f.read(_CHUNK):
                digest.update(chunk)
                w.write(chunk)
            w.flush()
            os.fsync(w.fileno())
        if digest.hexdigest() != sha:
            tmp.unlink(missing_ok=True)
            report.problems.append(f"evidence/{sha} does not match its hash; not restored.")
            continue
        final.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o440)
        os.replace(tmp, final)
        report.evidence_written += 1
    return report
