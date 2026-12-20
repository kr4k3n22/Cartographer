"""JA4 TLS client fingerprints against an operator-supplied list (ADR 0035).

JA4 (the TLS client fingerprint) is BSD-3-Clause. The other JA4+ methods (JA4S, JA4H, JA4X,
JA4T and the rest) are under the FoxIO License 1.1 and are not read here or anywhere else in
Cartographer. No fingerprint list ships with Cartographer: the public ja4db does not state a
licence for its data. An operator who has the right to use a list puts it in the reference
folder as one of:

- ja4db.json: a JSON array of objects as the ja4db export gives it. Only `ja4_fingerprint`
  (or `ja4`), `application`, `library`, `os`, `device` and `verified` are read.
- ja4.csv: a CSV with a header row containing `ja4` and any of `application`, `os`, `device`.

The file is read again when it changes. Every value in it is untrusted text, used only as a
label. A JA4 says which TLS library and settings a client used. Many browsers build the same
JA4 on every operating system, so a match is a weak hint, and an unverified entry weaker still.
"""

import csv
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cartographer.core.settings import get_settings

FILES = ("ja4db.json", "ja4.csv")
MAX_BYTES = 256 * 1024 * 1024
JA4 = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")


@dataclass(frozen=True)
class Entry:
    application: str
    os: str
    device: str
    verified: bool
    source: str


_cache: dict[str, Any] = {"key": None, "table": {}}


def _text(value: Any, limit: int = 120) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def _add(table: dict[str, list[Entry]], ja4: Any, entry: Entry) -> None:
    key = _text(ja4, 40).lower()
    if not JA4.match(key) or not (entry.application or entry.os or entry.device):
        return
    rows = table.setdefault(key, [])
    if entry not in rows and len(rows) < 20:
        rows.append(entry)


def _load(path: Path) -> dict[str, list[Entry]]:
    table: dict[str, list[Entry]] = {}
    if path.suffix == ".json":
        try:
            data = json.loads(path.read_bytes())
        except ValueError:
            return table
        for row in data if isinstance(data, list) else []:
            if not isinstance(row, dict):
                continue
            parts = (_text(row.get("application")), _text(row.get("library")))
            app = " ".join(x for x in parts if x)
            _add(
                table,
                row.get("ja4_fingerprint") or row.get("ja4"),
                Entry(app[:200], _text(row.get("os")), _text(row.get("device")),
                      row.get("verified") is True, path.name),
            )  # fmt: skip
        return table
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        for raw in csv.DictReader(fh):
            row = {str(k or "").strip().lower(): v for k, v in raw.items()}
            verified = _text(row.get("verified")).lower() in ("1", "true", "yes")
            _add(
                table,
                row.get("ja4"),
                Entry(_text(row.get("application"), 200), _text(row.get("os")),
                      _text(row.get("device")), verified, path.name),
            )  # fmt: skip
    return table


def table() -> dict[str, list[Entry]]:
    """The merged list, reloaded when a file's size or modification time changes."""
    folder = Path(get_settings().reference_dir)
    present: list[tuple[Path, int, float]] = []
    for name in FILES:
        path = folder / name
        try:
            if path.is_file():
                st = path.stat()
                if st.st_size <= MAX_BYTES:
                    present.append((path, st.st_size, st.st_mtime))
        except OSError:
            continue
    key = tuple((str(p), size, mtime) for p, size, mtime in present)
    if _cache["key"] != key:
        merged: dict[str, list[Entry]] = {}
        for path, _, _ in present:
            try:
                for fp, rows in _load(path).items():
                    known = merged.setdefault(fp, [])
                    known.extend(r for r in rows if r not in known)
            except OSError:
                continue
        _cache["key"], _cache["table"] = key, merged
    result: dict[str, list[Entry]] = _cache["table"]
    return result


def status() -> dict[str, Any]:
    """Which fingerprint files are present and how many JA4 values they hold."""
    tbl = table()
    return {
        "files": [{"name": Path(k[0]).name, "bytes": k[1]} for k in (_cache["key"] or ())],
        "fingerprints": len(tbl),
    }


_OS = (
    (re.compile(r"\bandroid\b", re.I), "Android"),
    (re.compile(r"\b(ios|iphone|ipad)\b", re.I), "iOS"),
    (re.compile(r"\b(mac ?os|os ?x|macintosh)\b", re.I), "macOS"),
    (re.compile(r"\bchrome ?os\b", re.I), "ChromeOS"),
    (re.compile(r"\bwindows\b", re.I), "Windows"),
    (re.compile(r"\blinux\b|\bubuntu\b|\bdebian\b", re.I), "Linux"),
    (re.compile(r"\bplaystation\b|\bps[45]\b", re.I), "PlayStation system software"),
    (re.compile(r"\bxbox\b", re.I), "Xbox system software"),
    (re.compile(r"\btizen\b", re.I), "Tizen"),
    (re.compile(r"\bwebos\b", re.I), "webOS"),
)


def os_claim(entry: Entry) -> str:
    """The list's OS text mapped onto Cartographer's OS names, or "" if it does not map."""
    text = f"{entry.os} {entry.device}"
    for pattern, name in _OS:
        if pattern.search(text):
            return name
    return ""
