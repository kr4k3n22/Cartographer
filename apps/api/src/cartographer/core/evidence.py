"""Immutable evidence storage.

Each file is written once under its SHA-256 (``ab/cd/<hash>``) and made read-only. The database
row records the hash, size and who uploaded it; the bytes are never rewritten, so a stored hash
always describes the stored file. Uploaded content is untrusted: it is hashed and sniffed here,
parsed only by the worker, and served back only as an attachment.
"""

import hashlib
import os
import re
import tempfile
import unicodedata
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

from cartographer.core.models import EvidenceFormat, EvidenceItem
from cartographer.core.parsers import bloodhound, flow_csv, sysmon, zeek_log
from cartographer.core.settings import get_settings

SNIFF_BYTES = 8192
# pcap (both byte orders, microsecond and nanosecond) and pcapng section header block.
PCAP_MAGIC = {
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("a1b23c4d"),
    bytes.fromhex("0a0d0d0a"),
}


class UploadTooLargeError(Exception):
    pass


@dataclass(frozen=True)
class StoredFile:
    sha256: str
    size: int
    head: bytes


def evidence_root() -> Path:
    return Path(get_settings().evidence_dir)


def check_evidence_store() -> None:
    """The evidence directory exists and this process can create files in it. Raises otherwise.

    Operators can point the store at a host directory (CARTOGRAPHER_EVIDENCE_DATA); a wrong owner
    there shows up here rather than as a failed upload later.
    """
    root = evidence_root()
    if not root.is_dir():
        raise OSError(f"evidence directory {root} does not exist")
    if not os.access(root, os.W_OK | os.X_OK):
        raise PermissionError(f"evidence directory {root} is not writable by uid {os.getuid()}")


class ExternalFileError(Exception):
    """A file read in place is missing, outside the log folder, or no longer matches its hash."""


def log_root() -> Path:
    return Path(get_settings().log_folder_dir)


def resolve_external(rel_path: str) -> Path:
    """The file at rel_path under the log folder. Refuses anything that resolves outside it,
    including through a symbolic link, and anything that is not a regular file."""
    root = log_root().resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise ExternalFileError("The path is outside the log folder.")
    if not candidate.is_file():
        raise ExternalFileError("The file is no longer in the log folder.")
    return candidate


def item_path(item: EvidenceItem) -> Path:
    """Where an evidence item's bytes are: the store, or the log folder for files read in
    place. Callers verify the hash before trusting the content (verify_item)."""
    if item.external_path:
        return resolve_external(item.external_path)
    return path_for(item.sha256)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_item(item: EvidenceItem) -> bool:
    """Recompute the hash of the item's bytes wherever they are. False when a file read in place
    is gone or changed."""
    try:
        return file_sha256(item_path(item)) == item.sha256
    except (ExternalFileError, OSError):
        return False


def path_for(sha256: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("not a sha256 hex digest")
    return evidence_root() / sha256[:2] / sha256[2:4] / sha256


def safe_filename(name: str) -> str:
    """Display name only. Never used as a path."""
    name = unicodedata.normalize("NFC", name).replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C").strip(" .")
    return name[:255] or "upload"


class IncompleteUploadError(Exception):
    pass


async def store_stream(chunks: AsyncIterator[bytes], expected_size: int) -> StoredFile:
    """Write an upload to the store, hashing as it streams. The body must be exactly
    expected_size bytes, so a body cut off in transit is never stored as evidence."""
    limit = min(get_settings().max_upload_bytes, expected_size)
    root = evidence_root()
    incoming = root / ".incoming"
    incoming.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    head = b""
    fd, tmp_name = tempfile.mkstemp(dir=incoming)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            async for chunk in chunks:
                size += len(chunk)
                if size > limit:
                    raise UploadTooLargeError(f"Upload is larger than the {limit} byte limit.")
                if len(head) < SNIFF_BYTES:
                    head += chunk[: SNIFF_BYTES - len(head)]
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        if size != expected_size:
            raise IncompleteUploadError(f"Received {size} of {expected_size} bytes.")
        sha = digest.hexdigest()
        final = path_for(sha)
        if final.exists():
            tmp.unlink()
        else:
            final.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(tmp, 0o440)
            os.replace(tmp, final)
        return StoredFile(sha256=sha, size=size, head=head)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def incoming_path(upload_id: str) -> Path:
    if not re.fullmatch(r"[0-9a-f-]{36}", upload_id):
        raise ValueError("bad upload id")
    return evidence_root() / ".incoming" / f"chunked-{upload_id}"


async def append_chunk(path: Path, offset: int, chunks: AsyncIterator[bytes], max_len: int) -> int:
    """Append one chunk at the expected offset. Returns the number of bytes written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab") as out:
        if out.tell() != offset:
            # A previous chunk was cut off; drop the partial tail so the client can resend.
            out.truncate(offset)
            out.seek(offset)
        written = 0
        try:
            async for chunk in chunks:
                written += len(chunk)
                if written > max_len:
                    raise UploadTooLargeError(f"Chunk is larger than {max_len} bytes.")
                out.write(chunk)
        except BaseException:
            out.truncate(offset)
            raise
        out.flush()
        os.fsync(out.fileno())
    return written


def finalize_incoming(path: Path) -> StoredFile:
    """Hash a completed chunked upload and move it into the store."""
    digest = hashlib.sha256()
    size = 0
    head = b""
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            if len(head) < SNIFF_BYTES:
                head += block[: SNIFF_BYTES - len(head)]
            digest.update(block)
            size += len(block)
    sha = digest.hexdigest()
    final = path_for(sha)
    if final.exists():
        path.unlink()
    else:
        final.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o440)
        os.replace(path, final)
    return StoredFile(sha256=sha, size=size, head=head)


def verify(sha256: str) -> bool:
    """Recompute the hash of a stored file."""
    digest = hashlib.sha256()
    with path_for(sha256).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest() == sha256


def detect_format(head: bytes, filename: str) -> EvidenceFormat:
    """Guess the format from content, not the file name alone."""
    if head[:4] in PCAP_MAGIC:
        return EvidenceFormat.PCAP
    if zeek_log.sniff(head):
        return EvidenceFormat.ZEEK_LOG
    if sysmon.sniff(head):
        return EvidenceFormat.SYSMON
    if bloodhound.sniff(head):
        return EvidenceFormat.BLOODHOUND
    text = head.lstrip(b"\xef\xbb\xbf").lstrip()
    if text.startswith(b"<?xml") or text.startswith(b"<"):
        if b"<nmaprun" in head:
            return EvidenceFormat.NMAP_XML
        return EvidenceFormat.UNKNOWN
    try:
        first_line = text.decode("utf-8").splitlines()[0] if text else ""
    except UnicodeDecodeError:
        return EvidenceFormat.UNKNOWN
    if flow_csv.detect(flow_csv.header_of(text)):
        return EvidenceFormat.FLOW_CSV
    columns = [c.strip().strip('"').lower() for c in first_line.split(",")]
    if "name" in columns and len(columns) >= 2:
        return EvidenceFormat.INVENTORY_CSV
    if filename.lower().endswith(".csv") and len(columns) >= 2:
        return EvidenceFormat.INVENTORY_CSV
    return EvidenceFormat.UNKNOWN
