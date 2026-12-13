"""Zeek log files as evidence: conn, dns, http, ssl, dhcp and smb logs written by a sensor.

Both of Zeek's formats are read: the tab-separated ASCII format with its `#fields` and `#types`
header, and JSON lines. Files may be gzip-compressed, as Zeek's log rotation leaves them. The log
type comes from the `#path` header, a `_path` field, or the file name (conn.log,
conn.2025-12-12-00-00-00.log.gz), in that order.

Records are turned into the same shape the packet analyzer returns and stored by
zeek_capture.ingest. Every value is untrusted text; nothing is evaluated.
"""

import gzip
import io
import itertools
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, cast

from cartographer.core.parsers import ParseError

VERSION = "zeek_log/1"
LOGS = ("conn", "dns", "http", "ssl", "dhcp", "smb_mapping", "smb_files", "weird")
MAX_LINE = 1024 * 1024
MAX_DECOMPRESSED = 8 * 1024 * 1024 * 1024
GZIP_MAGIC = b"\x1f\x8b"
_NAME = re.compile(r"^(?P<path>[a-z_]+)(\.[0-9:_\-]+)?\.log(\.gz)?$")


def _open(path: Path) -> IO[bytes]:
    with path.open("rb") as raw:
        magic = raw.read(2)
    if magic == GZIP_MAGIC:
        return cast(IO[bytes], gzip.open(path, "rb"))
    return path.open("rb")


def head_text(head: bytes) -> bytes:
    """The start of a file, decompressed if it is gzip. Used for format detection."""
    if head[:2] != GZIP_MAGIC:
        return head
    try:
        out = gzip.GzipFile(fileobj=io.BytesIO(head)).read1(64 * 1024)
    except (OSError, EOFError):
        return b""
    return bytes(out)


def sniff(head: bytes) -> bool:
    text = head_text(head).lstrip()
    if text.startswith(b"#separator"):
        return True
    first = text.split(b"\n", 1)[0]
    if not first.startswith(b"{"):
        return False
    try:
        rec = json.loads(first)
    except ValueError:
        return False
    return isinstance(rec, dict) and "ts" in rec and "id.orig_h" in rec


def _path_from_name(filename: str) -> str:
    m = _NAME.match(filename.lower())
    return m.group("path") if m else ""


def _guess_path(rec: dict[str, Any]) -> str:
    if "conn_state" in rec or "orig_bytes" in rec:
        return "conn"
    if "query" in rec and ("qtype_name" in rec or "rcode_name" in rec):
        return "dns"
    if "method" in rec and "uri" in rec:
        return "http"
    if "server_name" in rec or "ssl_history" in rec:
        return "ssl"
    if "assigned_addr" in rec or "msg_types" in rec:
        return "dhcp"
    return ""


def _convert(value: str, ztype: str, unset: str, empty: str, set_sep: str) -> Any:
    if value == unset:
        return None
    if ztype.startswith(("set[", "vector[")):
        return [] if value == empty else value.split(set_sep)
    if value == empty:
        return ""
    if ztype in ("time", "interval", "double"):
        try:
            return float(value)
        except ValueError:
            return None
    if ztype in ("count", "int", "port"):
        try:
            return int(value)
        except ValueError:
            return None
    if ztype == "bool":
        return value == "T"
    return value


def _lines(stream: IO[bytes]) -> Iterator[str]:
    total = 0
    for raw in stream:
        total += len(raw)
        if total > MAX_DECOMPRESSED:
            raise ParseError("Log is larger than 8 GiB once decompressed.")
        if len(raw) > MAX_LINE:
            raise ParseError("Log has a line longer than 1 MiB.")
        try:
            yield raw.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            yield raw.decode("utf-8", errors="replace").rstrip("\r\n")


def records(path: Path, filename: str) -> Iterator[dict[str, Any]]:
    """Zeek-shaped records from one log file, ending with a `_summary` record."""
    counts: dict[str, int] = {}
    skipped = 0
    warnings: list[str] = []
    name_path = _path_from_name(filename)
    try:
        stream = _open(path)
    except OSError as exc:
        raise ParseError("Could not open the log file.") from exc
    with stream:
        lines = _lines(stream)
        try:
            first = next(lines)
        except StopIteration:
            raise ParseError("The log file is empty.") from None
        except (OSError, EOFError) as exc:
            raise ParseError("The compressed log is damaged or truncated.") from exc
        try:
            if first.startswith("#separator"):
                yield from _tsv(first, lines, name_path, counts)
            else:
                yield from _json(first, lines, name_path, counts)
        except (OSError, EOFError) as exc:
            raise ParseError("The compressed log is damaged or truncated.") from exc
    skipped = counts.pop("_skipped", 0)
    if skipped:
        warnings.append(f"Skipped {skipped} lines that were not valid records.")
    other = counts.pop("_other", 0)
    if other:
        warnings.append(f"Skipped {other} records from log types Cartographer does not read.")
    if not counts:
        raise ParseError("No conn, dns, http, ssl, dhcp or smb records were found.")
    yield {"_summary": {"log_records": counts, "warnings": warnings}}


def _accept(rec: dict[str, Any], log: str, counts: dict[str, int]) -> dict[str, Any] | None:
    if log not in LOGS:
        counts["_other"] = counts.get("_other", 0) + 1
        return None
    counts[log] = counts.get(log, 0) + 1
    rec["_log"] = log
    # Zeek's local_orig/local_resp depend on the sensor's Site::local_nets; keep them if set.
    for key in ("local_orig", "local_resp"):
        if rec.get(key) is None:
            rec.pop(key, None)
    return rec


def _tsv(
    first: str, lines: Iterator[str], name_path: str, counts: dict[str, int]
) -> Iterator[dict[str, Any]]:
    try:
        sep = first.split(" ", 1)[1].encode().decode("unicode_escape")
    except (IndexError, UnicodeDecodeError) as exc:
        raise ParseError("Malformed #separator header.") from exc
    if len(sep) != 1:
        raise ParseError("Malformed #separator header.")
    meta: dict[str, str] = {"set_separator": ",", "empty_field": "(empty)", "unset_field": "-"}
    fields: list[str] = []
    types: list[str] = []
    log = name_path
    for line in lines:
        if not line:
            continue
        if line.startswith("#"):
            key, _, value = line[1:].partition(sep)
            if key == "fields":
                fields = value.split(sep)
            elif key == "types":
                types = value.split(sep)
            elif key == "path":
                log = value.strip()
            elif key in meta:
                meta[key] = value
            continue
        if not fields:
            raise ParseError("Data before the #fields header.")
        values = line.split(sep)
        if len(values) != len(fields):
            counts["_skipped"] = counts.get("_skipped", 0) + 1
            continue
        rec = {
            f: _convert(
                v,
                types[i] if i < len(types) else "string",
                meta["unset_field"],
                meta["empty_field"],
                meta["set_separator"],
            )
            for i, (f, v) in enumerate(zip(fields, values, strict=True))
        }
        accepted = _accept(rec, log, counts)
        if accepted is not None:
            yield accepted


def _json(
    first: str, lines: Iterator[str], name_path: str, counts: dict[str, int]
) -> Iterator[dict[str, Any]]:
    def parse(line: str) -> dict[str, Any] | None:
        if not line.strip():
            return None
        try:
            rec = json.loads(line)
        except ValueError:
            counts["_skipped"] = counts.get("_skipped", 0) + 1
            return None
        if not isinstance(rec, dict):
            counts["_skipped"] = counts.get("_skipped", 0) + 1
            return None
        log = str(rec.pop("_path", "") or name_path or _guess_path(rec))
        ts = rec.get("ts")
        if isinstance(ts, str):
            # Zeek's JSON writer can be set to ISO 8601 timestamps. Zeek writes UTC.
            try:
                when = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                rec["ts"] = (when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp()
            except ValueError:
                counts["_skipped"] = counts.get("_skipped", 0) + 1
                return None
        return _accept(rec, log, counts)

    for line in itertools.chain([first], lines):
        rec = parse(line)
        if rec is not None:
            yield rec
