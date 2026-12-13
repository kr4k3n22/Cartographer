"""Operator-loaded ASN and country data.

The operator places a database file in the reference folder (MaxMind DB format such as GeoLite2
or DB-IP Lite, the IPtoASN TSV, or a DB-IP Lite CSV) and a system administrator loads it. The
networks are copied into Postgres so lookups run inside queries, as the requesting user.
Cartographer never downloads reference data, and lookups describe who the address space is
registered to, not who used it.
"""

import csv
import gzip
import hashlib
import io
import ipaddress
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

import maxminddb
from sqlalchemy import ColumnElement, and_, func, insert, literal, literal_column, not_, select
from sqlalchemy.orm import Session

from cartographer.core.models import IpReferenceNetwork, IpReferenceSet
from cartographer.core.settings import get_settings

FORMATS = {
    "mmdb": "MaxMind DB (GeoLite2, DB-IP Lite MMDB)",
    "ip2asn_tsv": "IPtoASN TSV (range start, range end, AS number, country, AS description)",
    "dbip_country_csv": "DB-IP Lite country CSV (range start, range end, country)",
    "dbip_asn_csv": "DB-IP Lite ASN CSV (range start, range end, AS number, organisation)",
}
MAX_FILE_BYTES = 2 * 1024**3
MAX_NETWORKS = 20_000_000
BATCH = 5_000

# Lookups apply only outside internal address space (the same list as detections).
INTERNAL_NETS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
)  # fmt: skip
_V4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_V4_COMPAT = ipaddress.ip_network("::/96")
_ALIASES = (ipaddress.ip_network("2002::/16"), ipaddress.ip_network("2001::/32"))


class ReferenceError(ValueError):
    pass


@dataclass
class ReferenceFile:
    name: str
    size: int
    file_format: str | None


@dataclass
class Row:
    network: str
    asn: int | None
    as_org: str
    country: str


def reference_dir() -> Path:
    return Path(get_settings().reference_dir)


def _format_of(path: Path) -> str | None:
    name = path.name.lower()
    if name.endswith(".mmdb"):
        return "mmdb"
    if name.endswith((".tsv", ".tsv.gz")):
        return "ip2asn_tsv"
    if name.endswith((".csv", ".csv.gz")):
        try:
            with _open_text(path) as f:
                first = next(csv.reader(f), [])
        except (OSError, UnicodeDecodeError, StopIteration):
            return None
        if len(first) == 3:
            return "dbip_country_csv"
        if len(first) == 4:
            return "dbip_asn_csv"
    return None


def list_files() -> list[ReferenceFile]:
    """Regular files directly in the reference folder. Links and folders are ignored so a file
    outside the folder cannot be loaded through it."""
    root = reference_dir()
    if not root.is_dir():
        return []
    files = []
    for entry in sorted(os.scandir(root), key=lambda e: e.name):
        if entry.is_file(follow_symlinks=False) and not entry.name.startswith("."):
            path = root / entry.name
            files.append(ReferenceFile(entry.name, entry.stat().st_size, _format_of(path)))
    return files


def resolve(filename: str) -> Path:
    """The path of a file in the reference folder, refusing anything that is not a plain name
    of a regular file there."""
    if not filename or filename != Path(filename).name or filename.startswith("."):
        raise ReferenceError("Give the name of a file in the reference folder.")
    path = reference_dir() / filename
    if path.is_symlink() or not path.is_file():
        raise ReferenceError(f"{filename} is not a file in the reference folder.")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ReferenceError("The file is larger than 2 GiB.")
    return path


def file_format(path: Path) -> str:
    fmt = _format_of(path)
    if fmt is None:
        raise ReferenceError(
            "Unrecognised file. Use a .mmdb file, an IPtoASN .tsv(.gz), or a DB-IP Lite "
            ".csv(.gz) with 3 (country) or 4 (ASN) columns."
        )
    return fmt


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _open_text(path: Path) -> IO[str]:
    if path.name.lower().endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", newline="")
    return path.open("r", encoding="utf-8", newline="")


def _org(value: Any) -> str:
    return str(value or "").replace("\x00", "").strip()[:300]


def _cc(value: Any) -> str:
    cc = str(value or "").strip().upper()
    return cc if len(cc) == 2 and cc.isalpha() and cc not in ("ZZ", "XX") else ""


def _asn(value: Any) -> int | None:
    try:
        n = int(str(value).strip().upper().removeprefix("AS"))
    except ValueError:
        return None
    return n if 0 < n < 2**32 else None


def _ranges(start: str, end: str) -> Iterator[str]:
    try:
        first, last = ipaddress.ip_address(start.strip()), ipaddress.ip_address(end.strip())
        for net in ipaddress.summarize_address_range(first, last):
            yield str(net)
    except (ValueError, TypeError):
        return


def _mmdb_rows(path: Path) -> Iterator[Row]:
    with maxminddb.open_database(str(path)) as reader:
        for net, record in reader:
            if not isinstance(record, dict):
                continue
            network: ipaddress.IPv4Network | ipaddress.IPv6Network = net
            if isinstance(network, ipaddress.IPv6Network):
                if any(network.subnet_of(a) for a in _ALIASES):  # type: ignore[arg-type]
                    continue
                for v4 in (_V4_MAPPED, _V4_COMPAT):
                    if network.prefixlen >= 96 and network.subnet_of(v4):  # type: ignore[arg-type]
                        base = int(network.network_address) - int(v4.network_address)
                        network = ipaddress.IPv4Network((base, network.prefixlen - 96))
                        break
            country = record.get("country") or record.get("registered_country") or {}
            row = Row(
                str(network),
                _asn(record.get("autonomous_system_number", "")),
                _org(record.get("autonomous_system_organization")),
                _cc(country.get("iso_code") if isinstance(country, dict) else ""),
            )
            if row.asn or row.country:
                yield row


def _tsv_rows(path: Path) -> Iterator[Row]:
    with _open_text(path) as f:
        for cols in csv.reader(f, delimiter="\t"):
            if len(cols) < 5:
                continue
            asn = _asn(cols[2])
            cc = _cc(cols[3])
            if not asn and not cc:
                continue  # AS 0 is address space that is not routed
            org = _org(cols[4]) if asn else ""
            for net in _ranges(cols[0], cols[1]):
                yield Row(net, asn, org, cc)


def _csv_rows(path: Path, asn_file: bool) -> Iterator[Row]:
    with _open_text(path) as f:
        for cols in csv.reader(f):
            if asn_file:
                if len(cols) < 4 or not (asn := _asn(cols[2])):
                    continue
                rows: list[tuple[int | None, str, str]] = [(asn, _org(cols[3]), "")]
            else:
                if len(cols) < 3 or not (cc := _cc(cols[2])):
                    continue
                rows = [(None, "", cc)]
            for net in _ranges(cols[0], cols[1]):
                for a, o, c in rows:
                    yield Row(net, a, o, c)


def rows(path: Path, fmt: str) -> Iterator[Row]:
    if fmt == "mmdb":
        return _mmdb_rows(path)
    if fmt == "ip2asn_tsv":
        return _tsv_rows(path)
    if fmt in ("dbip_country_csv", "dbip_asn_csv"):
        return _csv_rows(path, fmt == "dbip_asn_csv")
    raise ReferenceError(f"Unknown format {fmt}.")


def load(db: Session, set_id: Any) -> IpReferenceSet:
    """Copy a reference file's networks into the database. Runs in the worker as the
    administrator who asked for it."""
    ref = db.get(IpReferenceSet, set_id)
    if ref is None:
        raise ReferenceError("Reference set not found.")
    ref.status = "loading"
    db.commit()
    try:
        path = resolve(ref.filename)
        if sha256(path) != ref.sha256:
            raise ReferenceError("The file changed after it was chosen. Load it again.")
        count, has_asn, has_country = 0, False, False
        batch: list[dict[str, Any]] = []
        for row in rows(path, ref.file_format):
            count += 1
            if count > MAX_NETWORKS:
                raise ReferenceError(f"More than {MAX_NETWORKS:,} networks.")
            has_asn = has_asn or row.asn is not None
            has_country = has_country or bool(row.country)
            batch.append(
                {"set_id": ref.id, "network": row.network, "asn": row.asn,
                 "as_org": row.as_org, "country": row.country}
            )  # fmt: skip
            if len(batch) >= BATCH:
                db.execute(insert(IpReferenceNetwork), batch)
                batch = []
        if batch:
            db.execute(insert(IpReferenceNetwork), batch)
        if count == 0:
            raise ReferenceError("The file has no usable networks.")
        ref.networks, ref.provides_asn, ref.provides_country = count, has_asn, has_country
        ref.status, ref.error = "ready", ""
        _activate(db, ref)
        db.commit()
    except Exception as exc:
        db.rollback()
        failed = db.get(IpReferenceSet, set_id)
        assert failed is not None
        ref = failed
        ref.status = "failed"
        ref.error = (
            str(exc)[:2000]
            if isinstance(exc, ReferenceError | OSError)
            else (f"Could not read the file ({type(exc).__name__}).")
        )
        ref.active = False
        db.commit()
    return ref


def _activate(db: Session, ref: IpReferenceSet) -> None:
    """Make a set active, retiring active sets whose data it fully replaces."""
    others = db.scalars(
        select(IpReferenceSet).where(IpReferenceSet.active, IpReferenceSet.id != ref.id)
    )
    for other in others:
        if (ref.provides_asn or not other.provides_asn) and (
            ref.provides_country or not other.provides_country
        ):
            other.active = False
    ref.active = True


def active_sets(db: Session) -> list[IpReferenceSet]:
    return list(
        db.scalars(
            select(IpReferenceSet)
            .where(IpReferenceSet.active, IpReferenceSet.status == "ready")
            .order_by(IpReferenceSet.loaded_at)
        )
    )


_INTERNAL_ARRAY: ColumnElement[Any] = literal_column(
    "ARRAY[" + ", ".join(f"'{n}'::cidr" for n in INTERNAL_NETS) + "]"
)


def is_external_sql(address: Any) -> ColumnElement[bool]:
    """True for an IP address outside internal address space. try_inet() (migration 0010)
    returns NULL for anything that is not an address, so this never raises."""
    inet = func.try_inet(address)
    return and_(inet.is_not(None), not_(inet.op("<<=")(func.any(_INTERNAL_ARRAY))))


def lookup_sql(address: Any, field: str) -> Any:
    """A correlated subquery: the most specific active network containing the address, giving
    'AS<number>' or the country code. Only valid where is_external_sql(address) holds."""
    n = IpReferenceNetwork
    value = func.concat(literal("AS"), n.asn) if field == "asn" else n.country
    present = n.asn.is_not(None) if field == "asn" else n.country != ""
    return (
        select(value)
        .join(IpReferenceSet, IpReferenceSet.id == n.set_id)
        .where(
            IpReferenceSet.active,
            present,
            n.network.op(">>=")(func.try_inet(address)),
        )
        .order_by(func.masklen(n.network).desc())
        .limit(1)
        .scalar_subquery()
    )


def as_names(db: Session, asns: Iterable[str]) -> dict[str, str]:
    """Organisation names for 'AS<number>' values, from the active sets."""
    numbers = {int(a[2:]) for a in asns if a.startswith("AS") and a[2:].isdigit()}
    if not numbers:
        return {}
    rows_ = db.execute(
        select(IpReferenceNetwork.asn, func.max(IpReferenceNetwork.as_org))
        .join(IpReferenceSet, IpReferenceSet.id == IpReferenceNetwork.set_id)
        .where(IpReferenceSet.active, IpReferenceNetwork.asn.in_(numbers))
        .group_by(IpReferenceNetwork.asn)
    )
    return {f"AS{asn}": org for asn, org in rows_ if org}
