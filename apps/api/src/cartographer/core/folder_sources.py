"""Folder sources: Zeek or Sysmon logs read in place from a folder on the host (ADR 0030).

The operator mounts a folder read-only into the API and worker (CARTOGRAPHER_LOG_FOLDER, at
/var/lib/cartographer/logs). A folder source names a path under it. Every scan walks that path,
and for each finished log file it has not seen at this size and modification time:

- hashes it and records it as evidence that points at the file instead of copying it,
- queues the same import job an upload would get, run as the source's service account.

Files are only read, never moved, renamed or deleted. A file counts as finished when it has not
changed for CARTOGRAPHER_FOLDER_SETTLE_SECONDS and is not under a directory named "current"
(where Zeek writes the logs it has open). Symbolic links are not followed.
"""

import logging
import os
import re
import stat
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from cartographer.core import audit, evidence, ingest, jobs
from cartographer.core.models import (
    EvidenceFormat,
    EvidenceItem,
    FolderSourceFile,
    ImportJob,
    IngestKind,
    IngestSource,
    User,
)
from cartographer.core.parsers import zeek_log
from cartographer.core.settings import get_settings

logger = logging.getLogger(__name__)

FORMATS = {IngestKind.ZEEK: EvidenceFormat.ZEEK_LOG, IngestKind.SYSMON: EvidenceFormat.SYSMON}
MAX_DEPTH = 6
SNIFF_BYTES = 64 * 1024
# Zeek file names this source reads: conn.log, conn.00:00:00-01:00:00.log.gz, dns.log.gz, ...
_ZEEK_NAME = re.compile(
    r"^(?P<log>" + "|".join(zeek_log.LOGS) + r")(\.[0-9:_\-]+)?\.(log|json)(\.gz)?$"
)
_SYSMON_NAME = re.compile(r"^[^.][^/]*\.(json|ndjson|jsonl)(\.gz)?$", re.IGNORECASE)


class FolderPathError(ValueError):
    pass


def normalize_folder(raw: str) -> str:
    """A folder path relative to the log folder, checked to stay inside it. "" is the log
    folder itself."""
    value = raw.strip().strip("/")
    if "\x00" in value or len(value) > 900:
        raise FolderPathError("Folder path is not valid.")
    parts = [p for p in value.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise FolderPathError("Folder path must stay inside the log folder.")
    rel = "/".join(parts)
    root = evidence.log_root().resolve()
    target = (root / rel).resolve()
    if not target.is_relative_to(root):
        raise FolderPathError("Folder path must stay inside the log folder.")
    return rel


def folder_exists(rel: str) -> bool:
    root = evidence.log_root().resolve()
    target = (root / rel).resolve()
    return target.is_relative_to(root) and target.is_dir()


def list_folders(depth: int = 2) -> list[str]:
    """Folders under the log folder, to help an administrator pick one. Not followed into
    symbolic links."""
    root = evidence.log_root()
    out: list[str] = []
    if not root.is_dir():
        return out
    for dirpath, dirnames, _ in os.walk(root, followlinks=False):
        rel = os.path.relpath(dirpath, root)
        level = 0 if rel == "." else rel.count(os.sep) + 1
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        if level >= depth:
            dirnames[:] = []
        if rel != ".":
            out.append(rel.replace(os.sep, "/"))
        if len(out) >= 500:
            break
    return out


def wanted(kind: IngestKind, name: str) -> bool:
    if kind == IngestKind.ZEEK:
        return bool(_ZEEK_NAME.match(name))
    return bool(_SYSMON_NAME.match(name))


@dataclass
class Candidate:
    rel_path: str  # relative to the log folder
    size: int
    mtime_ns: int


def candidates(kind: IngestKind, folder: str, settle_seconds: int) -> Iterator[Candidate]:
    """Finished log files under the folder, oldest first within each directory."""
    root = evidence.log_root().resolve()
    base = (root / folder).resolve()
    if not base.is_relative_to(root) or not base.is_dir():
        raise FolderPathError(f"The folder {folder or '(log folder)'} is not there.")
    now_ns = datetime.now(UTC).timestamp() * 1e9
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        depth = os.path.relpath(dirpath, base).count(os.sep)
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and d != "current" and depth < MAX_DEPTH
        )
        entries = []
        for name in filenames:
            if name.startswith(".") or not wanted(kind, name):
                continue
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):  # no symbolic links, devices or pipes
                continue
            if now_ns - st.st_mtime_ns < settle_seconds * 1e9:
                continue
            entries.append((st.st_mtime_ns, full, st.st_size))
        for mtime_ns, full, size in sorted(entries):
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            yield Candidate(rel_path=rel, size=size, mtime_ns=mtime_ns)


@dataclass
class ScanResult:
    read: int = 0
    duplicate: int = 0
    skipped: int = 0
    failed: int = 0
    more: bool = False
    error: str = ""
    evidence_ids: list[uuid.UUID] = field(default_factory=list)


def _record(
    db: Session,
    source: IngestSource,
    cand: Candidate,
    outcome: str,
    note: str = "",
    evidence_id: uuid.UUID | None = None,
) -> None:
    db.execute(
        pg_insert(FolderSourceFile)
        .values(
            workspace_id=source.workspace_id,
            source_id=source.id,
            rel_path=cand.rel_path,
            size_bytes=cand.size,
            mtime_ns=cand.mtime_ns,
            outcome=outcome,
            note=note[:500],
            evidence_id=evidence_id,
        )
        .on_conflict_do_nothing(constraint="uq_folder_file_version")
    )


def _hash(path: Path, limit: int) -> tuple[str, int, bytes]:
    import hashlib

    digest = hashlib.sha256()
    size = 0
    head = b""
    with path.open("rb") as f:
        while block := f.read(1024 * 1024):
            size += len(block)
            if size > limit:
                raise OSError("grew past the size limit while being read")
            if len(head) < SNIFF_BYTES:
                head += block[: SNIFF_BYTES - len(head)]
            digest.update(block)
    return digest.hexdigest(), size, head


def scan(db: Session, source_id: uuid.UUID) -> ScanResult:
    """Scan one folder source. The session must carry the source's service account."""
    settings = get_settings()
    source = db.get(IngestSource, source_id)
    result = ScanResult()
    if source is None or source.folder_path is None or source.revoked_at is not None:
        return result
    # One scan per source at a time; a slow scan is not started again by the next tick.
    got = db.execute(
        text("SELECT pg_try_advisory_xact_lock(hashtext(:k))"), {"k": f"folder:{source.id}"}
    ).scalar()
    if not got:
        return result
    fmt = FORMATS[source.kind]
    service = db.get(User, source.service_user_id)
    queued: list[uuid.UUID] = []
    try:
        for cand in candidates(source.kind, source.folder_path, settings.folder_settle_seconds):
            seen = db.scalar(
                select(FolderSourceFile.id).where(
                    FolderSourceFile.source_id == source.id,
                    FolderSourceFile.rel_path == cand.rel_path,
                    FolderSourceFile.size_bytes == cand.size,
                    FolderSourceFile.mtime_ns == cand.mtime_ns,
                )
            )
            if seen is not None:
                continue
            if result.read + result.duplicate + result.skipped + result.failed >= (
                settings.folder_max_files_per_scan
            ):
                result.more = True
                break
            if cand.size == 0:
                continue  # an empty file may still be written to; look again next time
            if cand.size > settings.folder_max_file_bytes:
                _record(
                    db, source, cand, "skipped", "larger than CARTOGRAPHER_FOLDER_MAX_FILE_BYTES"
                )
                result.skipped += 1
                continue
            try:
                path = evidence.resolve_external(cand.rel_path)
                sha, size, head = _hash(path, settings.folder_max_file_bytes)
            except (OSError, evidence.ExternalFileError) as exc:
                _record(db, source, cand, "failed", f"could not read: {exc}")
                result.failed += 1
                continue
            if evidence.detect_format(head, path.name) != fmt:
                _record(db, source, cand, "skipped", f"not a {fmt.value} file")
                result.skipped += 1
                continue
            existing = db.scalar(
                select(EvidenceItem.id).where(
                    EvidenceItem.workspace_id == source.workspace_id,
                    EvidenceItem.sha256 == sha,
                )
            )
            if existing is not None:
                _record(db, source, cand, "duplicate", "same bytes already stored", existing)
                result.duplicate += 1
                continue
            item = EvidenceItem(
                workspace_id=source.workspace_id,
                filename=evidence.safe_filename(path.name),
                size_bytes=size,
                sha256=sha,
                detected_format=fmt,
                description=f"{source.kind.value} log read in place",
                source_description=f"Folder source {source.name}: {cand.rel_path}"[:2000],
                collected_at=datetime.fromtimestamp(cand.mtime_ns / 1e9, UTC),
                uploaded_by=source.service_user_id,
                ingest_source_id=source.id,
                external_path=cand.rel_path,
            )
            db.add(item)
            db.flush()
            job = ImportJob(
                workspace_id=source.workspace_id,
                evidence_id=item.id,
                parser=fmt,
                parser_version=ingest.parser_version(fmt),
                created_by=source.service_user_id,
                options={},
            )
            db.add(job)
            source.batches += 1
            source.bytes_received += size
            source.last_seen_at = datetime.now(UTC)
            db.flush()
            _record(db, source, cand, "read", "", item.id)
            audit.record(
                db,
                action="evidence.read_in_place",
                actor_id=source.service_user_id,
                actor_name=service.username if service else "",
                workspace_id=source.workspace_id,
                object_type="evidence",
                object_id=item.id,
                new={**audit.snapshot(item), "job_id": str(job.id)},
            )
            queued.append(job.id)
            result.read += 1
            result.evidence_ids.append(item.id)
    except FolderPathError as exc:
        result.error = str(exc)
    source.last_scan_at = datetime.now(UTC)
    source.last_scan_error = result.error
    db.commit()
    for job_id in queued:
        jobs.enqueue_ingest(job_id, source.service_user_id)
    return result


def active_sources(db: Session) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """(source id, service user id) of every active folder source, across workspaces."""
    rows = db.execute(text("SELECT source_id, service_user_id FROM active_folder_sources()")).all()
    return [(r[0], r[1]) for r in rows]
