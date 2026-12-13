"""Inventory CSV as evidence: one row per asset, as a source system or spreadsheet listed it.

Columns (header row required, any order, case-insensitive): name, type, ip, mac, hostname, fqdn,
segment, criticality, tags, description. Several values in one cell are separated by ';'.
Each row becomes a host observation from an inventory source. Rows with an invalid identifier
are reported as warnings and skipped.
"""

import csv
import io
from pathlib import Path
from typing import Any

from cartographer.core.identifiers import IdentifierError, detect_ip_kind, normalize
from cartographer.core.models import IdentifierKind
from cartographer.core.parsers import ParsedHost, ParseError, ParseResult, cap

VERSION = "inventory_csv/1"
MAX_ROWS = 100_000
MAX_BYTES = 200 * 1024 * 1024
COLUMNS = {
    "name", "type", "ip", "mac", "hostname", "fqdn", "segment", "criticality", "tags",
    "description",
}  # fmt: skip


def _split(cell: str) -> list[str]:
    return [p.strip() for p in cell.split(";") if p.strip()]


def parse(path: Path) -> ParseResult:
    if path.stat().st_size > MAX_BYTES:
        raise ParseError(f"Inventory CSV larger than {MAX_BYTES} bytes.")
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError("Inventory CSV must be UTF-8 text.") from exc
    reader = csv.DictReader(io.StringIO(text))
    header = [(h or "").strip().lower() for h in (reader.fieldnames or [])]
    if "name" not in header:
        raise ParseError("Header row must include a 'name' column.")
    warnings: list[str] = []
    unknown = sorted(set(header) - COLUMNS - {""})
    if unknown:
        warnings.append(f"Ignored unknown columns: {', '.join(unknown)}.")
    hosts: list[ParsedHost] = []
    skipped = 0
    try:
        for line, raw in enumerate(reader, start=2):
            if line - 1 > MAX_ROWS:
                raise ParseError(f"More than {MAX_ROWS} rows.")
            row = {
                (k or "").strip().lower(): (v or "").strip()
                for k, v in raw.items()
                if isinstance(v, str)
            }
            name = cap(row.get("name"), 300)
            if not name:
                warnings.append(f"Row {line}: no name; skipped.")
                skipped += 1
                continue
            identifiers: list[tuple[str, str]] = []
            try:
                for ip in _split(row.get("ip", "")):
                    kind = detect_ip_kind(ip)
                    identifiers.append((kind.value, normalize(kind, ip)))
                for column, ident_kind in (
                    ("mac", IdentifierKind.MAC),
                    ("hostname", IdentifierKind.HOSTNAME),
                    ("fqdn", IdentifierKind.FQDN),
                ):
                    identifiers.extend(
                        (ident_kind.value, normalize(ident_kind, v))
                        for v in _split(row.get(column, ""))
                    )
            except IdentifierError as exc:
                warnings.append(f"Row {line}: {exc}; skipped.")
                skipped += 1
                continue
            data: dict[str, Any] = {
                "row": line,
                "reported_type": cap(row.get("type"), 64).lower().replace(" ", "_"),
                "reported_criticality": cap(row.get("criticality"), 16).lower(),
                "reported_segments": [cap(s, 200) for s in _split(row.get("segment", ""))][:50],
                "reported_tags": [cap(t, 64) for t in _split(row.get("tags", ""))][:50],
                "description": cap(row.get("description"), 20000),
                "addresses": [{"kind": k, "value": v} for k, v in identifiers
                              if k in ("ipv4", "ipv6", "mac")],
                "hostnames": [{"name": v, "type": k} for k, v in identifiers
                              if k in ("hostname", "fqdn")],
            }  # fmt: skip
            hosts.append(
                ParsedHost(label=name, observed_at=None, identifiers=identifiers, data=data)
            )
    except csv.Error as exc:
        raise ParseError(f"Malformed CSV: {exc}.") from exc
    stats = {"rows": len(hosts) + skipped, "hosts": len(hosts), "rows_skipped": skipped}
    return ParseResult(hosts=hosts, stats=stats, warnings=warnings[:200])
