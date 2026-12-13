"""Sysmon events in JSON, as forwarders and export tools write them.

Events read (others are counted and skipped):

- 1 process creation: image, command line, parent, user and hashes.
- 3 network connection: a connection record, plus the process that made it.
- 10 process access: which process opened which, with the access mask (LSASS reads).
- 11 file creation: only copies of ntds.dit and registry hives (SAM, SYSTEM, SECURITY).
- 13 registry value set: only port proxy rules and Run keys.
- 22 DNS query: a DNS record with the answers, plus the process that asked.

Endpoint records keep the ProcessGuid, so a connection can be tied to the process creation
that started it and that process's parent. The same event reaches us in several shapes, so the
fields are looked up in each known place:

- Winlogbeat / Elastic Common Schema: ``winlog.event_id``, ``winlog.computer_name``,
  ``winlog.event_data.*``.
- Windows event XML rendered as JSON (PowerShell, evtx tools): ``Event.System.*`` and
  ``Event.EventData.*`` (a mapping, or a list of ``{"@Name", "#text"}`` entries).
- Flat records (NXLog, Splunk exports): ``EventID`` or ``EventCode``, ``Computer`` or
  ``Hostname``, and the event data at the top level.
- Fluent Bit's ``winevtlog`` input: ``EventID``, ``Computer`` and the rendered ``Message``,
  whose ``Name: value`` lines carry the event data.

A file or batch is either one JSON value per line or a single JSON array. Records are
converted to the Zeek-shaped records that ``zeek_capture.ingest`` stores, so Sysmon lands in
the same sessions and events as captures and Zeek logs.

The machine that logged the event reports its own name. That name is attached to the local
side of each connection (the source when the process initiated it, the destination when it
accepted it) as a host hint, so the Review queue can propose the address with that name.
"""

import gzip
import io
import ipaddress
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, cast

from cartographer.core.parsers import ParseError

VERSION = "sysmon/1"
MAX_LINE = 1024 * 1024
MAX_ARRAY_BYTES = 256 * 1024 * 1024
MAX_DECOMPRESSED = 8 * 1024 * 1024 * 1024
_MESSAGE_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*):\s?(.*?)\s*$")
_SYSMON = re.compile(rb"Sysmon|SourceIp|QueryName|DestinationIp")
_EVENT_ID = re.compile(rb'"(EventID|EventCode|event_id|EventId)"')


def _text_head(head: bytes) -> bytes:
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        # PowerShell 5 writes UTF-16 by default.
        return head.decode("utf-16", errors="ignore").encode("utf-8")
    return head.removeprefix(b"\xef\xbb\xbf")


def sniff(head: bytes) -> bool:
    """JSON that looks like Windows events with Sysmon fields."""
    text = _text_head(head).lstrip()
    if text[:2] == b"\x1f\x8b":
        try:
            text = gzip.decompress(head)[:8192].lstrip()
        except (OSError, EOFError):
            # A truncated gzip head; decompress what is there.
            text = _gunzip_head(head)
    if not text.startswith((b"{", b"[")):
        return False
    return bool(_SYSMON.search(text)) and bool(_EVENT_ID.search(text))


def _gunzip_head(head: bytes) -> bytes:
    import zlib

    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(head)[:8192].lstrip()
    except zlib.error:
        return b""


def _open(path: Path) -> IO[bytes]:
    with path.open("rb") as f:
        magic = f.read(3)
    if magic[:2] == b"\x1f\x8b":
        return cast(IO[bytes], gzip.open(path, "rb"))
    if magic[:2] in (b"\xff\xfe", b"\xfe\xff"):
        if path.stat().st_size > MAX_ARRAY_BYTES:
            raise ParseError("UTF-16 files over 256 MiB are not read; save the export as UTF-8.")
        return io.BytesIO(path.read_bytes().decode("utf-16").encode("utf-8"))
    stream = path.open("rb")
    if magic == b"\xef\xbb\xbf":
        stream.read(3)
    return stream


def _values(stream: IO[bytes], counts: dict[str, int]) -> Iterator[Any]:
    first = b""
    while first == b"":
        chunk = stream.read(1)
        if not chunk:
            return
        if not chunk.isspace():
            first = chunk
    if first == b"[":
        data = first + stream.read(MAX_ARRAY_BYTES)
        if stream.read(1):
            raise ParseError(
                f"A JSON array over {MAX_ARRAY_BYTES} bytes is too large; send one event per line."
            )
        try:
            values = json.loads(data)
        except ValueError as exc:
            raise ParseError(f"Not valid JSON: {exc}.") from exc
        yield from values
        return
    line = first + stream.readline(MAX_LINE)
    total = len(line)
    while line:
        if len(line) >= MAX_LINE and not line.endswith(b"\n"):
            raise ParseError(f"A line is longer than {MAX_LINE} bytes.")
        text = line.strip()
        if text:
            try:
                yield json.loads(text)
            except ValueError:
                counts["malformed"] += 1
        line = stream.readline(MAX_LINE)
        total += len(line)
        if total > MAX_DECOMPRESSED:
            raise ParseError("The file is larger than 8 GiB once decompressed.")


def _get(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _event_data(rec: dict[str, Any]) -> dict[str, Any]:
    for found in (
        _get(rec, "winlog", "event_data"),
        _get(rec, "Event", "EventData"),
        rec.get("EventData"),
        rec.get("event_data"),
    ):
        if isinstance(found, dict):
            data = found.get("Data", found)
            if isinstance(data, list):
                return {
                    str(d.get("@Name") or d.get("Name")): d.get("#text", d.get("value"))
                    for d in data
                    if isinstance(d, dict) and (d.get("@Name") or d.get("Name"))
                }
            if isinstance(data, dict):
                return data
    data = {k: v for k, v in rec.items() if not isinstance(v, dict | list)}
    message = rec.get("Message") or rec.get("message")
    if isinstance(message, str) and "SourceIp" not in data and "QueryName" not in data:
        for line in message.splitlines():
            m = _MESSAGE_LINE.match(line)
            if m and m.group(1) not in data:
                data[m.group(1)] = m.group(2)
    return data


def _event_id(rec: dict[str, Any]) -> int | None:
    for found in (
        _get(rec, "winlog", "event_id"),
        _get(rec, "Event", "System", "EventID"),
        rec.get("EventID"),
        rec.get("EventCode"),
        rec.get("EventId"),
        _get(rec, "event", "code"),
    ):
        if isinstance(found, dict):
            found = found.get("#text")
        if isinstance(found, int):
            return found
        if isinstance(found, str) and found.strip().isdigit():
            return int(found.strip())
    return None


def _channel(rec: dict[str, Any]) -> str:
    for found in (
        _get(rec, "winlog", "channel"),
        _get(rec, "Event", "System", "Channel"),
        rec.get("Channel"),
        rec.get("SourceName"),
        rec.get("ProviderName"),
        _get(rec, "winlog", "provider_name"),
        _get(rec, "Event", "System", "Provider", "@Name"),
    ):
        if isinstance(found, str) and found:
            return found
    return ""


def _computer(rec: dict[str, Any]) -> str:
    for found in (
        _get(rec, "winlog", "computer_name"),
        _get(rec, "Event", "System", "Computer"),
        rec.get("Computer"),
        rec.get("Hostname"),
        rec.get("ComputerName"),
        _get(rec, "host", "name"),
    ):
        if isinstance(found, str) and found.strip():
            return found.strip().rstrip(".").lower()
    return ""


def _time(value: Any) -> datetime | None:
    """Sysmon's UtcTime is 'YYYY-MM-DD HH:MM:SS.fff' in UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def _ip(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text.startswith("::ffff:"):
        text = text[7:]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _port(value: Any) -> int | None:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.strip().lower() == "true":
            return True
        if value.strip().lower() == "false":
            return False
    return None


def _name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().rstrip(".").lower()
    return "" if text in ("", "-") else text[:253]


def _dns_answers(value: Any) -> list[str]:
    """QueryResults looks like 'type:  5 host.example;::ffff:10.0.0.5;192.0.2.7;'."""
    if not isinstance(value, str):
        return []
    out: list[str] = []
    for part in value.split(";"):
        part = part.strip()
        if not part or part.startswith("type:"):
            if part.startswith("type:"):
                tail = part.split()[-1] if len(part.split()) >= 3 else ""
                if tail and not _ip(tail):
                    out.append(tail.rstrip(".").lower())
            continue
        ip = _ip(part)
        out.append(ip or part.rstrip(".").lower())
    return list(dict.fromkeys(out))[:20]


# Event IDs read, and what each becomes. Others are counted and skipped.
EVENTS = {1, 3, 10, 11, 13, 22}
# File creations kept: copies of the AD database and registry hives (credential theft).
_CRED_FILES = re.compile(r"(?i)(?:^|[\\/])(ntds\.dit|sam|system|security)(?:\.[^\\/]*)?$")
# Registry changes kept: port proxy rules (netsh interface portproxy) and Run keys.
_REG_KEYS = re.compile(r"(?i)\\Services\\PortProxy\\|\\CurrentVersion\\Run(?:Once)?\\")


def _s(data: dict[str, Any], key: str, limit: int) -> str:
    value = data.get(key)
    return "" if value is None else str(value)[:limit]


def _network(
    ts: float, data: dict[str, Any], computer: str, counts: dict[str, int]
) -> Iterator[dict[str, Any]]:
    src, dst = _ip(data.get("SourceIp")), _ip(data.get("DestinationIp"))
    if not src or not dst:
        counts["missing_fields"] += 1
        return
    counts["network_connections"] += 1
    proto = str(data.get("Protocol") or "").strip().lower()[:8]
    sport, dport = _port(data.get("SourcePort")), _port(data.get("DestinationPort"))
    initiated = _bool(data.get("Initiated"))
    yield {
        "_log": "conn",
        "ts": ts,
        "id.orig_h": src,
        "id.orig_p": sport,
        "id.resp_h": dst,
        "id.resp_p": dport,
        "proto": proto,
    }
    yield {
        "_log": "endpoint",
        "ts": ts,
        "computer": computer,
        "event_id": 3,
        "kind": "network_connect",
        "process_guid": _s(data, "ProcessGuid", 64),
        "image": _s(data, "Image", 500),
        "user": _s(data, "User", 200),
        "orig_h": src,
        "orig_p": sport,
        "resp_h": dst,
        "resp_p": dport,
        "proto": proto,
        "extra": {
            "initiated": initiated,
            "destination_hostname": _name(data.get("DestinationHostname")),
            "source_hostname": _name(data.get("SourceHostname")),
        },
    }
    # The machine that logged the event is the local end of the connection.
    local, remote = (src, dst) if initiated is not False else (dst, src)
    if computer:
        yield {"_log": "host_hint", "ts": ts, "ip": local, "host_name": computer}
    remote_name = _name(
        data.get("DestinationHostname" if initiated is not False else "SourceHostname")
    )
    if remote_name:
        yield {"_log": "host_hint", "ts": ts, "ip": remote, "dns_name": remote_name}


def _dns(
    ts: float, data: dict[str, Any], computer: str, counts: dict[str, int]
) -> Iterator[dict[str, Any]]:
    query = _name(data.get("QueryName"))
    if not query:
        counts["missing_fields"] += 1
        return
    counts["dns_queries"] += 1
    status = str(data.get("QueryStatus") or "").strip()
    answers = _dns_answers(data.get("QueryResults"))
    yield {
        "_log": "dns",
        "ts": ts,
        "query": query,
        "answers": answers,
        "rcode_name": "NOERROR" if status == "0" else (f"status {status}" if status else ""),
    }
    yield {
        "_log": "endpoint",
        "ts": ts,
        "computer": computer,
        "event_id": 22,
        "kind": "dns_query",
        "process_guid": _s(data, "ProcessGuid", 64),
        "image": _s(data, "Image", 500),
        "user": _s(data, "User", 200),
        "target": query[:1000],
        "extra": {"answers": answers, "status": status},
    }


def _endpoint(
    event_id: int, ts: float, data: dict[str, Any], computer: str, counts: dict[str, int]
) -> dict[str, Any] | None:
    base = {"_log": "endpoint", "ts": ts, "computer": computer, "event_id": event_id}
    if event_id == 1:
        if not data.get("Image"):
            counts["missing_fields"] += 1
            return None
        counts["process_creations"] += 1
        return {
            **base,
            "kind": "process_create",
            "process_guid": _s(data, "ProcessGuid", 64),
            "parent_process_guid": _s(data, "ParentProcessGuid", 64),
            "image": _s(data, "Image", 500),
            "command_line": _s(data, "CommandLine", 8000),
            "parent_image": _s(data, "ParentImage", 500),
            "parent_command_line": _s(data, "ParentCommandLine", 8000),
            "user": _s(data, "User", 200),
            "hashes": _s(data, "Hashes", 500),
            "extra": {
                k: _s(data, v, 300)
                for k, v in (
                    ("process_id", "ProcessId"),
                    ("original_file_name", "OriginalFileName"),
                    ("integrity_level", "IntegrityLevel"),
                    ("current_directory", "CurrentDirectory"),
                    ("logon_id", "LogonId"),
                )
                if data.get(v) is not None
            },
        }
    if event_id == 10:
        if not data.get("TargetImage"):
            counts["missing_fields"] += 1
            return None
        counts["process_access"] += 1
        return {
            **base,
            "kind": "process_access",
            "process_guid": _s(data, "SourceProcessGUID", 64) or _s(data, "SourceProcessGuid", 64),
            "image": _s(data, "SourceImage", 500),
            "user": _s(data, "SourceUser", 200),
            "target": _s(data, "TargetImage", 1000),
            "granted_access": _s(data, "GrantedAccess", 32),
            "extra": {
                "call_trace": _s(data, "CallTrace", 2000),
                "target_user": _s(data, "TargetUser", 200),
                "target_process_guid": _s(data, "TargetProcessGUID", 64),
            },
        }
    if event_id == 11:
        target = _s(data, "TargetFilename", 1000)
        if not _CRED_FILES.search(target):
            counts["skipped_events"] += 1
            return None
        counts["file_creations"] += 1
        return {
            **base,
            "kind": "file_create",
            "process_guid": _s(data, "ProcessGuid", 64),
            "image": _s(data, "Image", 500),
            "user": _s(data, "User", 200),
            "target": target,
        }
    # event 13
    target = _s(data, "TargetObject", 1000)
    if not _REG_KEYS.search(target):
        counts["skipped_events"] += 1
        return None
    counts["registry_changes"] += 1
    return {
        **base,
        "kind": "registry_set",
        "process_guid": _s(data, "ProcessGuid", 64),
        "image": _s(data, "Image", 500),
        "user": _s(data, "User", 200),
        "target": target,
        "extra": {"details": _s(data, "Details", 1000), "event_type": _s(data, "EventType", 32)},
    }


def records(path: Path) -> Iterator[dict[str, Any]]:
    counts = {
        "events": 0,
        "network_connections": 0,
        "dns_queries": 0,
        "process_creations": 0,
        "process_access": 0,
        "file_creations": 0,
        "registry_changes": 0,
        "skipped_events": 0,
        "not_sysmon": 0,
        "malformed": 0,
        "missing_fields": 0,
    }
    computers: set[str] = set()
    with _open(path) as stream:
        for rec in _values(stream, counts):
            if not isinstance(rec, dict):
                counts["malformed"] += 1
                continue
            counts["events"] += 1
            channel = _channel(rec)
            if channel and "sysmon" not in channel.lower():
                counts["not_sysmon"] += 1
                continue
            event_id = _event_id(rec)
            if event_id not in EVENTS:
                counts["skipped_events"] += 1
                continue
            data = _event_data(rec)
            computer = _computer(rec)
            when = _time(data.get("UtcTime")) or _time(rec.get("@timestamp"))
            if when is None:
                counts["missing_fields"] += 1
                continue
            if computer:
                computers.add(computer)
            ts = when.timestamp()
            if event_id == 3:
                yield from _network(ts, data, computer, counts)
            elif event_id == 22:
                yield from _dns(ts, data, computer, counts)
            else:
                ev = _endpoint(event_id, ts, data, computer, counts)
                if ev is not None:
                    yield ev
    warnings = []
    kept = sum(
        counts[k]
        for k in (
            "network_connections",
            "dns_queries",
            "process_creations",
            "process_access",
            "file_creations",
            "registry_changes",
        )
    )
    if counts["events"] and not kept:
        warnings.append(
            "None of the Sysmon events this parser reads (1, 3, 10, 11, 13, 22) were found."
        )
    if counts["not_sysmon"]:
        warnings.append(f"{counts['not_sysmon']} events from other Windows logs were skipped.")
    if counts["missing_fields"]:
        warnings.append(f"{counts['missing_fields']} events lacked a time, address or name.")
    if counts["malformed"]:
        warnings.append(f"{counts['malformed']} lines were not valid JSON objects.")
    yield {"_summary": {**counts, "computers": sorted(computers)[:50], "warnings": warnings}}
