"""MAC address vendor lookup, offline.

The vendor names come from the IEEE Registration Authority's public MA-L (OUI) and IAB
listings as bundled in the netaddr package (BSD-3-Clause). An operator can add newer IEEE CSV
exports (oui.csv, mam.csv, oui36.csv from standards-oui.ieee.org) to the reference folder; they
are read once and take precedence. Nothing is downloaded.

A vendor is who the address block is registered to, not proof of what the device is: network
chips are often made by a third party, and phones, tablets and many computers now use a
random, locally administered address on Wi-Fi, which has no vendor at all.
"""

import csv
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from netaddr import EUI, NotRegisteredError
from netaddr.core import AddrFormatError

from cartographer.core.settings import get_settings

IEEE_FILES = ("oui.csv", "mam.csv", "oui36.csv")
MAX_CSV_BYTES = 64 * 1024 * 1024
_HEX = re.compile(r"^[0-9A-F]{6,9}$")


@dataclass(frozen=True)
class Vendor:
    organisation: str
    prefix: str
    source: str


def normalise(mac: str) -> str:
    digits = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(digits) != 12:
        return ""
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def locally_administered(mac: str) -> bool:
    """True for addresses the device made up itself (random Wi-Fi addresses, VMs, containers)."""
    m = normalise(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x02)


def multicast(mac: str) -> bool:
    m = normalise(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x01)


@lru_cache(maxsize=1)
def _operator_table() -> dict[str, tuple[str, str]]:
    """Assignments from IEEE CSV exports in the reference folder: hex prefix -> (org, file)."""
    table: dict[str, tuple[str, str]] = {}
    folder = Path(get_settings().reference_dir)
    for name in IEEE_FILES:
        path = folder / name
        try:
            if not path.is_file() or path.stat().st_size > MAX_CSV_BYTES:
                continue
            with path.open(newline="", encoding="utf-8", errors="replace") as fh:
                for row in csv.reader(fh):
                    if len(row) < 3:
                        continue
                    prefix, org = row[1].strip().upper(), row[2].strip()
                    if _HEX.match(prefix) and org:
                        table[prefix] = (org[:200], name)
        except OSError:
            continue
    return table


def reload() -> None:
    _operator_table.cache_clear()


def lookup(mac: str) -> Vendor | None:
    m = normalise(mac)
    if not m or multicast(m) or locally_administered(m):
        return None
    digits = m.replace(":", "").upper()
    table = _operator_table()
    # Longest assignment first: MA-S (36 bits), MA-M (28 bits), MA-L (24 bits).
    for length in (9, 7, 6):
        hit = table.get(digits[:length])
        if hit:
            return Vendor(hit[0], digits[:length], f"IEEE registry ({hit[1]}, reference folder)")
    try:
        eui = EUI(m)
    except AddrFormatError:
        return None
    try:
        if eui.is_iab():
            org = eui.iab.registration().org
            return Vendor(str(org), digits[:9], "IEEE IAB registry (bundled)")
        org = eui.oui.registration().org
        return Vendor(str(org), digits[:6], "IEEE MA-L registry (bundled)")
    except (NotRegisteredError, IndexError):
        return None
