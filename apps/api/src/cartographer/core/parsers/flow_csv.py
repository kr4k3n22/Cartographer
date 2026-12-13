"""Flow exports as CSV: one row per connection, or per aggregated pair, from Splunk, a firewall
or another log platform.

A mapping profile says which column holds which field. Built-in profiles cover Splunk's CIM
Network_Traffic fields, Zeek conn fields as Splunk extracts them, and common generic names; an
analyst can save a custom mapping per workspace. Rows become Zeek-shaped conn records and are
stored by zeek_capture.ingest, so CSV flows, Zeek logs and captures land in the same tables.

A row with a `count` column stands for that many source events (a `stats count by ...` export).
It is stored once with that count, never expanded, and its time range is kept when the export
has first and last times. Times without a zone are read as UTC and reported in a warning.
"""

import csv
import io
import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cartographer.core.parsers import ParseError, cap

VERSION = "flow_csv/1"
MAX_ROWS = 5_000_000
MAX_WARNED_ROWS = 20

FIELDS: dict[str, str] = {
    "ts": "Start time (epoch seconds or ISO 8601)",
    "last_ts": "Last time, for aggregated rows",
    "src_ip": "Source (originator) IP address",
    "src_port": "Source port",
    "dst_ip": "Destination (responder) IP address",
    "dst_port": "Destination port",
    "proto": "Transport protocol (tcp, udp, icmp or a protocol number)",
    "service": "Application or service name",
    "bytes_out": "Bytes sent by the source",
    "bytes_in": "Bytes sent back by the destination",
    "packets_out": "Packets sent by the source",
    "packets_in": "Packets sent back by the destination",
    "count": "Number of events the row stands for",
    "duration": "Duration in seconds",
    "conn_state": "Zeek connection state, when the export has it",
    "uid": "Session or connection ID",
    "src_mac": "Source MAC address",
    "dst_mac": "Destination MAC address",
}
REQUIRED = ("ts", "src_ip", "dst_ip")


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    description: str
    # field -> column names to look for, first match wins (case-insensitive)
    columns: dict[str, tuple[str, ...]]


BUILTIN: dict[str, Profile] = {
    p.id: p
    for p in (
        Profile(
            "splunk_cim_traffic",
            "Splunk CIM Network_Traffic",
            "Fields of the CIM Network_Traffic data model, from raw events or a tstats export.",
            {
                "ts": ("firsttime", "earliest", "_time"),
                "last_ts": ("lasttime", "latest"),
                "src_ip": ("src_ip", "src", "all_traffic.src_ip"),
                "src_port": ("src_port", "all_traffic.src_port"),
                "dst_ip": ("dest_ip", "dest", "all_traffic.dest_ip"),
                "dst_port": ("dest_port", "all_traffic.dest_port"),
                "proto": ("transport", "protocol", "all_traffic.transport"),
                "service": ("app", "all_traffic.app"),
                "bytes_out": ("bytes_out", "all_traffic.bytes_out"),
                "bytes_in": ("bytes_in", "all_traffic.bytes_in"),
                "packets_out": ("packets_out",),
                "packets_in": ("packets_in",),
                "count": ("count",),
                "duration": ("duration",),
                "uid": ("session_id",),
                "src_mac": ("src_mac",),
                "dst_mac": ("dest_mac",),
            },
        ),
        Profile(
            "splunk_zeek_conn",
            "Zeek conn fields (Splunk or other export)",
            "Zeek conn.log field names as Splunk's Zeek add-ons and JSON extraction keep them.",
            {
                "ts": ("ts", "_time"),
                "src_ip": ("id.orig_h", "id_orig_h"),
                "src_port": ("id.orig_p", "id_orig_p"),
                "dst_ip": ("id.resp_h", "id_resp_h"),
                "dst_port": ("id.resp_p", "id_resp_p"),
                "proto": ("proto",),
                "service": ("service",),
                "bytes_out": ("orig_bytes",),
                "bytes_in": ("resp_bytes",),
                "packets_out": ("orig_pkts",),
                "packets_in": ("resp_pkts",),
                "duration": ("duration",),
                "conn_state": ("conn_state",),
                "uid": ("uid",),
                "count": ("count",),
                "src_mac": ("orig_l2_addr",),
                "dst_mac": ("resp_l2_addr",),
            },
        ),
        Profile(
            "generic_flow",
            "Generic flow export",
            "Common column names used by firewalls and NetFlow tools.",
            {
                "ts": ("timestamp", "start", "start_time", "time", "date"),
                "last_ts": ("end", "end_time", "last_seen"),
                "src_ip": ("source", "source_ip", "src_addr", "srcaddr", "sip"),
                "src_port": ("source_port", "src_port", "srcport", "sport"),
                "dst_ip": ("destination", "destination_ip", "dst_addr", "dstaddr", "dst_ip", "dip"),
                "dst_port": ("destination_port", "dst_port", "dstport", "dport"),
                "proto": ("protocol", "proto", "transport"),
                "service": ("application", "service", "app"),
                "bytes_out": ("bytes_out", "sent_bytes", "bytes_sent", "bytes"),
                "bytes_in": ("bytes_in", "received_bytes", "bytes_received"),
                "packets_out": ("packets_out", "packets_sent", "packets"),
                "packets_in": ("packets_in", "packets_received"),
                "count": ("count", "flows", "sessions"),
                "duration": ("duration",),
            },
        ),
    )
}

_PROTO_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp"}


def _norm(header: list[str]) -> list[str]:
    return [(h or "").strip().lstrip("﻿").lower() for h in header]


def resolve(header: list[str], mapping: dict[str, Any]) -> dict[str, int]:
    """Map Cartographer fields to column positions. A mapping value is one column name or a
    list of candidates. Raises ParseError naming the required fields that are missing."""
    cols = _norm(header)
    out: dict[str, int] = {}
    for fld, wanted in mapping.items():
        if fld not in FIELDS:
            continue
        names = [wanted] if isinstance(wanted, str) else list(wanted or [])
        for name in names:
            key = str(name).strip().lower()
            if key and key in cols:
                out[fld] = cols.index(key)
                break
    missing = [f for f in REQUIRED if f not in out]
    if missing:
        raise ParseError(
            "The file has no column for: " + ", ".join(FIELDS[f] for f in missing) + "."
        )
    return out


def detect(header: list[str]) -> str | None:
    """The first built-in profile whose required fields are all present, if any."""
    for profile in BUILTIN.values():
        try:
            resolve(header, dict(profile.columns))
        except ParseError:
            continue
        return profile.id
    return None


def header_of(head: bytes) -> list[str]:
    try:
        text = head.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = head.decode("utf-8-sig", errors="ignore")
    line = text.splitlines()[0] if text.strip() else ""
    try:
        return next(csv.reader([line]))
    except (StopIteration, csv.Error):
        return []


def _time(value: str, naive: list[bool]) -> float | None:
    v = value.strip()
    if not v:
        return None
    try:
        return float(v)
    except ValueError:
        pass
    try:
        when = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        naive[0] = True
        when = when.replace(tzinfo=UTC)
    return when.timestamp()


def _num(value: str) -> int | None:
    v = value.strip().replace(",", "")
    if not v:
        return None
    try:
        n = int(float(v))
    except (ValueError, OverflowError):
        return None
    return n if n >= 0 else None


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def records(path: Path, mapping: dict[str, Any], profile_name: str) -> Iterator[dict[str, Any]]:
    """Zeek-shaped conn records from a flow CSV, ending with a `_summary` record."""
    try:
        text = io.TextIOWrapper(path.open("rb"), encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise ParseError("Could not open the CSV file.") from exc
    warnings: list[str] = []
    naive = [False]
    rows = skipped = 0
    bad_lines: list[int] = []
    with text:
        reader = csv.reader(text)
        try:
            header = next(reader)
        except StopIteration:
            raise ParseError("The CSV file is empty.") from None
        except UnicodeDecodeError as exc:
            raise ParseError("The CSV file must be UTF-8 text.") from exc
        cols = resolve(header, mapping)

        def get(row: list[str], fld: str) -> str:
            i = cols.get(fld)
            return row[i] if i is not None and i < len(row) else ""

        try:
            for line, row in enumerate(reader, start=2):
                if not row or all(not c.strip() for c in row):
                    continue
                rows += 1
                if rows > MAX_ROWS:
                    raise ParseError(f"More than {MAX_ROWS} rows; split the export.")
                ts = _time(get(row, "ts"), naive)
                src, dst = _ip(get(row, "src_ip")), _ip(get(row, "dst_ip"))
                if ts is None or not src or not dst:
                    skipped += 1
                    if len(bad_lines) < MAX_WARNED_ROWS:
                        bad_lines.append(line)
                    continue
                proto = get(row, "proto").strip().lower()
                proto = _PROTO_NUMBERS.get(proto, proto)
                rec: dict[str, Any] = {
                    "_log": "conn",
                    "ts": ts,
                    "uid": cap(get(row, "uid"), 32),
                    "id.orig_h": src,
                    "id.orig_p": _num(get(row, "src_port")) or 0,
                    "id.resp_h": dst,
                    "id.resp_p": _num(get(row, "dst_port")) or 0,
                    "proto": cap(proto, 8) or "unknown",
                    "service": cap(get(row, "service").lower(), 64),
                    "orig_bytes": _num(get(row, "bytes_out")),
                    "resp_bytes": _num(get(row, "bytes_in")),
                    "orig_pkts": _num(get(row, "packets_out")),
                    "resp_pkts": _num(get(row, "packets_in")),
                    "conn_state": cap(get(row, "conn_state"), 8),
                    "orig_l2_addr": get(row, "src_mac"),
                    "resp_l2_addr": get(row, "dst_mac"),
                    "_count": max(_num(get(row, "count")) or 1, 1),
                }
                duration = get(row, "duration").strip()
                if duration:
                    try:
                        rec["duration"] = float(duration)
                    except ValueError:
                        pass
                last = _time(get(row, "last_ts"), naive)
                if last is not None and last >= ts:
                    rec["_last_ts"] = last
                yield rec
        except csv.Error as exc:
            raise ParseError(f"The CSV file is malformed: {exc}.") from exc
        except UnicodeDecodeError as exc:
            raise ParseError("The CSV file must be UTF-8 text.") from exc
    if skipped:
        listed = ", ".join(str(n) for n in bad_lines)
        warnings.append(
            f"Skipped {skipped} rows without a readable time, source and destination address "
            f"(lines {listed}{', …' if skipped > len(bad_lines) else ''})."
        )
    if naive[0]:
        warnings.append("Some times had no time zone and were read as UTC.")
    yield {
        "_summary": {
            "profile": profile_name,
            "rows": rows,
            "skipped_rows": skipped,
            "warnings": warnings,
        }
    }
