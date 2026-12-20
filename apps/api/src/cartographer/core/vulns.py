"""Known vulnerabilities by version, from operator-loaded NVD and CISA KEV files (ADR 0035).

The operator places files in the reference folder and a system administrator loads them:

- NVD CVE JSON 2.0 feeds (nvdcve-2.0-<year>.json.gz, -modified, -recent) or saved NVD API 2.0
  responses. Only the CVE id, dates, English description, CVSS base score and the vulnerable
  CPE match criteria are kept. NVD data is a US government public service; Cartographer shows
  the notice NVD asks for ("This product uses the NVD API but is not endorsed or certified by
  the NVD").
- The CISA Known Exploited Vulnerabilities catalog JSON (CC0-1.0).

Cartographer never downloads either. Matching compares the software versions recorded for an
asset (scan banners and CPEs, Zeek SSH banners, an inferred iOS or iPadOS version) with the
CPE ranges. A match means "this version is listed as affected", not "this host is
vulnerable": Linux distributions backport fixes without changing the upstream version, a
banner can be edited, and some CVEs only apply with a configuration or platform Cartographer
cannot see. Results say so, and nothing here links to or describes exploit code.
"""

import gzip
import hashlib
import json
import re
import uuid
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any
from typing import cast as type_cast

from sqlalchemy import String, cast, func, insert, select, tuple_
from sqlalchemy.orm import Session

from cartographer.core import device_id
from cartographer.core.ip_reference import ReferenceError, resolve
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    HostObservation,
    IdentifierKind,
    ProtocolEvent,
    ServiceObservation,
    VulnCpeRange,
    VulnCve,
    VulnKev,
    VulnSet,
)

NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
KINDS = {
    "nvd": "NVD CVE JSON 2.0 feed",
    "kev": "CISA Known Exploited Vulnerabilities catalog (JSON)",
}
BATCH = 2_000
MAX_CVES = 2_000_000
MAX_MATCHES_PER_ASSET = 300
CHUNK = 1024 * 1024
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


# --- files -------------------------------------------------------------------------------


def _open(path: Path) -> IO[bytes]:
    with path.open("rb") as raw:
        magic = raw.read(2)
    if magic == b"\x1f\x8b":
        return type_cast(IO[bytes], gzip.open(path, "rb"))
    return path.open("rb")


def kind_of(path: Path) -> str | None:
    """'nvd' or 'kev' from the start of a .json or .json.gz file, else None."""
    if not path.name.lower().endswith((".json", ".json.gz")):
        return None
    try:
        with _open(path) as fh:
            head = fh.read(64 * 1024).decode("utf-8", errors="replace")
    except (OSError, EOFError):
        return None
    if '"catalogVersion"' in head or '"cveID"' in head:
        return "kev"
    if '"vulnerabilities"' in head and ('"NVD_CVE"' in head or '"cve"' in head):
        return "nvd"
    return None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _stream_array(fh: IO[bytes], key: str) -> Iterator[Any]:
    """The items of the top-level array `key`, decoded one at a time so a large feed is
    never held in memory whole. Uses only the standard library's JSON decoder."""
    decoder = json.JSONDecoder()
    buf = ""
    reader = (
        chunk.decode("utf-8", errors="replace") for chunk in iter(lambda: fh.read(CHUNK), b"")
    )
    marker = re.compile(r'"' + re.escape(key) + r'"\s*:\s*\[')
    pos = -1
    for chunk in reader:
        buf += chunk
        m = marker.search(buf)
        if m:
            buf, pos = buf[m.end() :], 0
            break
        buf = buf[-len(key) - 16 :]
    if pos < 0:
        raise ReferenceError(f"No {key} list in the file.")
    exhausted = False
    while True:
        stripped = buf.lstrip(" \t\r\n,")
        if stripped.startswith("]"):
            return
        if stripped:
            try:
                item, end = decoder.raw_decode(stripped)
            except ValueError:
                item, end = None, -1
            if end >= 0 and (end < len(stripped) or exhausted):
                yield item
                buf = stripped[end:]
                continue
        if exhausted:
            raise ReferenceError("The file ended in the middle of a record.")
        try:
            buf = stripped + next(reader)
        except StopIteration:
            exhausted = True
            buf = stripped


def _split_cpe(cpe: str) -> list[str]:
    # CPE 2.3 formatted string: colons inside a value are escaped with a backslash.
    return [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", cpe)]


def _text(value: Any, limit: int) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def parse_nvd(item: Any) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    """One NVD 2.0 `vulnerabilities[]` entry as a CVE row and its vulnerable CPE ranges."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = _text(cve.get("id"), 32)
    if not _CVE.match(cve_id):
        return None
    if str(cve.get("vulnStatus") or "").lower() == "rejected":
        return None
    summary = next(
        (_text(d.get("value"), 1000) for d in cve.get("descriptions") or []
         if isinstance(d, dict) and d.get("lang") == "en"),
        "",
    )  # fmt: skip
    score: float | None = None
    severity = version = ""
    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):  # fmt: skip
        entries = [m for m in metrics.get(key) or [] if isinstance(m, dict)]
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        raw = data.get("baseScore")
        if isinstance(raw, int | float):
            score = float(raw)
            severity = _text(data.get("baseSeverity") or primary.get("baseSeverity"), 16).lower()
            version = ver
            break
    row = {
        "cve_id": cve_id,
        "published": _text(cve.get("published"), 32),
        "last_modified": _text(cve.get("lastModified"), 32),
        "summary": summary,
        "cvss_version": version,
        "cvss_score": score,
        "severity": severity,
    }
    ranges: list[dict[str, Any]] = []
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        nodes = [n for n in config.get("nodes") or [] if isinstance(n, dict)]
        conditional = str(config.get("operator") or "").upper() == "AND"
        for node in nodes:
            if node.get("negate"):
                continue
            matches = [m for m in node.get("cpeMatch") or [] if isinstance(m, dict)]
            node_and = str(node.get("operator") or "").upper() == "AND" and len(matches) > 1
            for m in matches:
                if not m.get("vulnerable"):
                    continue
                parts = _split_cpe(str(m.get("criteria") or ""))
                if len(parts) < 7 or parts[0] != "cpe" or parts[2] not in ("a", "o", "h"):
                    continue
                if parts[2] == "h":
                    continue  # hardware entries need a model match Cartographer does not make
                ranges.append({
                    "cve_id": cve_id, "part": parts[2], "vendor": parts[3][:100],
                    "product": parts[4][:100], "version": parts[5][:64],
                    "version_update": parts[6][:64],
                    "start_including": _text(m.get("versionStartIncluding"), 64),
                    "start_excluding": _text(m.get("versionStartExcluding"), 64),
                    "end_including": _text(m.get("versionEndIncluding"), 64),
                    "end_excluding": _text(m.get("versionEndExcluding"), 64),
                    "conditional": conditional or node_and,
                })  # fmt: skip
                if len(ranges) >= 2_000:
                    break
    return row, ranges


def parse_kev(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    cve_id = _text(item.get("cveID"), 32)
    if not _CVE.match(cve_id):
        return None
    return {
        "cve_id": cve_id,
        "vendor_project": _text(item.get("vendorProject"), 200),
        "product": _text(item.get("product"), 200),
        "name": _text(item.get("vulnerabilityName"), 300),
        "date_added": _text(item.get("dateAdded"), 10),
        "due_date": _text(item.get("dueDate"), 10),
        "required_action": _text(item.get("requiredAction"), 1000),
        "ransomware": _text(item.get("knownRansomwareCampaignUse"), 16),
    }


def _version_field(path: Path, kind: str) -> str:
    try:
        with _open(path) as fh:
            head = fh.read(4096).decode("utf-8", errors="replace")
    except (OSError, EOFError):
        return ""
    key = "catalogVersion" if kind == "kev" else "timestamp"
    m = re.search(r'"' + key + r'"\s*:\s*"([^"]{1,60})"', head)
    return m.group(1) if m else ""


def load(db: Session, set_id: uuid.UUID) -> VulnSet:
    """Copy a vulnerability file into the database. Runs in the worker as the administrator
    who asked for it."""
    ref = db.get(VulnSet, set_id)
    if ref is None:
        raise ReferenceError("Vulnerability data set not found.")
    ref.status = "loading"
    db.commit()
    try:
        path = resolve(ref.filename)
        if sha256(path) != ref.sha256:
            raise ReferenceError("The file changed after it was chosen. Load it again.")
        count = 0
        cves: list[dict[str, Any]] = []
        ranges: list[dict[str, Any]] = []
        kev: list[dict[str, Any]] = []

        def flush() -> None:
            for model, rows in ((VulnCve, cves), (VulnCpeRange, ranges), (VulnKev, kev)):
                if rows:
                    db.execute(insert(model), rows)
                    rows.clear()

        with _open(path) as fh:
            for item in _stream_array(fh, "vulnerabilities"):
                if ref.kind == "nvd":
                    parsed = parse_nvd(item)
                    if parsed is None:
                        continue
                    cves.append({"set_id": ref.id, **parsed[0]})
                    ranges.extend({"set_id": ref.id, **r} for r in parsed[1])
                else:
                    k = parse_kev(item)
                    if k is None:
                        continue
                    kev.append({"set_id": ref.id, **k})
                count += 1
                if count > MAX_CVES:
                    raise ReferenceError(f"More than {MAX_CVES:,} entries.")
                if len(cves) >= BATCH or len(ranges) >= BATCH * 5 or len(kev) >= BATCH:
                    flush()
        flush()
        if count == 0:
            raise ReferenceError("The file has no usable entries.")
        ref.records = count
        ref.data_version = _version_field(path, ref.kind)
        ref.status, ref.error = "ready", ""
        db.commit()
    except Exception as exc:
        db.rollback()
        failed = db.get(VulnSet, set_id)
        assert failed is not None
        ref = failed
        ref.status = "failed"
        ref.error = (
            str(exc)[:2000]
            if isinstance(exc, ReferenceError | OSError)
            else f"Could not read the file ({type(exc).__name__})."
        )
        db.commit()
    return ref


# --- versions ------------------------------------------------------------------------------

_PRE = {"a", "alpha", "b", "beta", "rc", "pre", "preview", "dev", "snapshot"}
_END = (1, -1, "")


def vkey(version: str) -> tuple[tuple[int, int, str], ...]:
    """A sort key for version strings: numbers compare as numbers, trailing zeros do not count
    (10.0 == 10.0.0), pre-releases sort before the release (1.0rc1 < 1.0) and other letters
    after it (9.3 < 9.3p2, as OpenSSH numbers its portable releases)."""
    text = version.lower().strip()
    lead = re.match(r"\d+(?:[._-]\d+)*", text)
    release = [int(n) for n in re.findall(r"\d+", lead.group(0))] if lead else []
    while release and release[-1] == 0:
        release.pop()
    tokens: list[tuple[int, int, str]] = [(2, n, "") for n in release]
    for t in re.findall(r"\d+|[a-z]+", text[lead.end() :] if lead else text):
        if t.isdigit():
            tokens.append((2, int(t), ""))
        elif t in _PRE:
            tokens.append((0, 0, t))
        else:
            tokens.append((1, 0, t))
    return (*tokens, _END)


def _bare(value: str) -> bool:
    return value in ("", "*", "-")


def in_range(version: str, r: VulnCpeRange) -> tuple[bool, str]:
    """Whether a version falls in one CPE criterion, and how it matched, in words."""
    if r.version == "-":
        return False, ""
    v = vkey(version)
    if not _bare(r.version):
        update = r.version_update
        if update in ("", "*"):
            # Any update of this version: 8.9 covers 8.9p1.
            base = re.match(r"\d+(?:\.\d+)*", version)
            ok = v == vkey(r.version) or (
                base is not None and vkey(base.group(0)) == vkey(r.version)
            )
            listed = r.version
        else:
            listed = r.version + ("" if update == "-" else update)
            ok = v == vkey(listed)
        return (True, f"version {listed} is listed as affected") if ok else (False, "")
    bounds = (r.start_including, r.start_excluding, r.end_including, r.end_excluding)
    if not any(bounds):
        return True, "all versions are listed as affected"
    if r.start_including and v < vkey(r.start_including):
        return False, ""
    if r.start_excluding and v <= vkey(r.start_excluding):
        return False, ""
    if r.end_including and v > vkey(r.end_including):
        return False, ""
    if r.end_excluding and v >= vkey(r.end_excluding):
        return False, ""
    words = []
    if r.start_including:
        words.append(f"from {r.start_including}")
    if r.start_excluding:
        words.append(f"after {r.start_excluding}")
    if r.end_including:
        words.append(f"up to {r.end_including}")
    if r.end_excluding:
        words.append(f"before {r.end_excluding}")
    return True, "affected range " + " ".join(words)


# --- software inventory --------------------------------------------------------------------

# Nmap product names (and Zeek SSH banners) to NVD CPE vendor:product. Where NVD has used two
# names over time both are listed.
PRODUCTS: tuple[tuple[re.Pattern[str], tuple[tuple[str, str], ...]], ...] = tuple(
    (re.compile(p, re.IGNORECASE), cpes) for p, cpes in (
        (r"^OpenSSH\b", (("openbsd", "openssh"),)),
        (r"^Dropbear sshd\b", (("dropbear_ssh_project", "dropbear_ssh"),)),
        (r"^Apache httpd\b", (("apache", "http_server"),)),
        (r"^Apache Tomcat\b", (("apache", "tomcat"),)),
        (r"^nginx\b", (("f5", "nginx"), ("nginx", "nginx"))),
        (r"^Microsoft IIS httpd\b", (("microsoft", "internet_information_services"),)),
        (r"^lighttpd\b", (("lighttpd", "lighttpd"),)),
        (r"^Samba smbd\b", (("samba", "samba"),)),
        (r"^vsftpd\b", (("vsftpd_project", "vsftpd"), ("beasts", "vsftpd"))),
        (r"^ProFTPD\b", (("proftpd", "proftpd"),)),
        (r"^Exim smtpd\b", (("exim", "exim"),)),
        (r"^Postfix smtpd\b", (("postfix", "postfix"),)),
        (r"^dnsmasq\b", (("thekelleys", "dnsmasq"),)),
        (r"^ISC BIND\b", (("isc", "bind"),)),
        (r"^MySQL\b", (("oracle", "mysql"),)),
        (r"^MariaDB\b", (("mariadb", "mariadb"),)),
        (r"^PostgreSQL\b", (("postgresql", "postgresql"),)),
        (r"^Redis\b", (("redis", "redis"),)),
        (r"^Jetty\b", (("eclipse", "jetty"),)),
        (r"^MiniUPnP\b", (("miniupnp_project", "miniupnpd"),)),
        (r"^Werkzeug\b", (("palletsprojects", "werkzeug"),)),
        (r"^OpenSSL\b", (("openssl", "openssl"),)),
        (r"^CUPS\b", (("openprinting", "cups"),)),
        (r"^Grafana\b", (("grafana", "grafana"),)),
    )
)  # fmt: skip
_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*[a-z0-9]*)", re.IGNORECASE)
_BACKPORT = re.compile(
    r"ubuntu|debian|deb\d|\+deb|el\d|rhel|centos|red ?hat|amzn|fedora|suse|alpine|raspbian",
    re.IGNORECASE,
)
_SSH = (
    (re.compile(r"OpenSSH_([0-9][\w.]*)", re.IGNORECASE), ("openbsd", "openssh")),
    (
        re.compile(r"dropbear_([0-9][\w.]*)", re.IGNORECASE),
        ("dropbear_ssh_project", "dropbear_ssh"),
    ),
)
_OS = {"iOS": (("apple", "iphone_os"),), "iPadOS": (("apple", "ipados"), ("apple", "iphone_os"))}


@dataclass
class Software:
    part: str
    vendor: str
    product: str
    version: str
    sources: list[dict[str, Any]] = field(default_factory=list)
    backport_possible: bool = False
    inferred: bool = False

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.vendor, self.product, self.version.lower())


def _clean_version(raw: str) -> str:
    m = _VERSION.match(raw.strip())
    return m.group(1)[:64] if m else ""


def _add(
    out: dict[tuple[str, str, str], Software],
    part: str,
    cpe: tuple[str, str],
    version: str,
    source: dict[str, Any],
    backport: bool = False,
    inferred: bool = False,
) -> None:
    if not version:
        return
    sw = out.get((cpe[0], cpe[1], version.lower()))
    if sw is None:
        sw = out[(cpe[0], cpe[1], version.lower())] = Software(
            part, cpe[0], cpe[1], version, inferred=inferred
        )
    if len(sw.sources) < 5 and source not in sw.sources:
        sw.sources.append(source)
    sw.backport_possible = sw.backport_possible or backport


def inventory(db: Session, ws: uuid.UUID, assets: list[Asset]) -> dict[uuid.UUID, list[Software]]:
    """Software with a version, per asset, from the records the workspace holds."""
    found: dict[uuid.UUID, dict[tuple[str, str, str], Software]] = {a.id: {} for a in assets}
    ids = list(found)
    if not ids:
        return {}
    for owner, port, proto, product, version, info, ev in db.execute(
        select(ServiceObservation.asset_id, ServiceObservation.port, ServiceObservation.protocol,
               ServiceObservation.product, ServiceObservation.version,
               ServiceObservation.extra_info, ServiceObservation.evidence_id)
        .where(ServiceObservation.asset_id.in_(ids), ServiceObservation.state == "open",
               ServiceObservation.version != "")
        .limit(50_000)
    ).all():  # fmt: skip
        if owner is None or not product:
            continue
        text = f"{product} {version}".strip()
        for pattern, cpes in PRODUCTS:
            if pattern.search(product):
                for cpe in cpes:
                    _add(found[owner], "a", cpe, _clean_version(str(version)),
                         {"source": f"Scan banner {port}/{proto}", "observed": text[:200],
                          "evidence_id": str(ev)},
                         bool(_BACKPORT.search(f"{version} {info or ''}")))  # fmt: skip
                break
    for owner, data, ev in db.execute(
        select(HostObservation.asset_id, HostObservation.data, HostObservation.evidence_id).where(
            HostObservation.asset_id.in_(ids)
        )
    ).all():
        for hint in (data or {}).get("service_hints") or []:
            for cpe in hint.get("cpe") or []:
                parts = str(cpe).lower().removeprefix("cpe:/").split(":")
                if len(parts) < 4 or parts[0] not in ("a", "o") or not parts[3]:
                    continue
                if parts[0] == "o" and "." not in parts[3]:
                    continue  # an OS with only a major version matches too broadly
                _add(found[owner], parts[0], (parts[1], parts[2]), _clean_version(parts[3]),
                     {"source": f"Scan CPE {hint.get('port')}/{hint.get('protocol')}",
                      "observed": str(cpe)[:200], "evidence_id": str(ev)})  # fmt: skip
    by_ip: dict[str, uuid.UUID] = {}
    for owner, value in db.execute(
        select(AssetIdentifier.asset_id, AssetIdentifier.value).where(
            AssetIdentifier.asset_id.in_(ids),
            AssetIdentifier.valid_to.is_(None),
            AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
        )
    ).all():
        by_ip.setdefault(value, owner)
    if by_ip:
        banner = func.coalesce(ProtocolEvent.detail["server"].astext, "")
        for ip, text, ev in db.execute(
            select(ProtocolEvent.resp_h, banner, func.min(cast(ProtocolEvent.evidence_id, String)))
            .where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == "ssh",
                   ProtocolEvent.resp_h.in_(list(by_ip)), banner != "")
            .group_by(ProtocolEvent.resp_h, banner)
            .limit(5_000)
        ).all():  # fmt: skip
            for pattern, cpe in _SSH:
                m = pattern.search(text)
                if m:
                    _add(found[by_ip[ip]], "a", cpe, _clean_version(m.group(1)),
                         {"source": "Zeek SSH server banner", "observed": str(text)[:200],
                          "evidence_id": str(ev)},
                         bool(_BACKPORT.search(text)))  # fmt: skip
    for owner, ident in device_id.latest(db, ids).items():
        if ident.state == "rejected" or not ident.os_version:
            continue
        m = re.match(r"^(iOS|iPadOS) (\d+\.\d+(?:\.\d+)?)$", ident.os_version)
        if not m:
            continue
        for cpe in _OS[m.group(1)]:
            _add(found[owner], "o", cpe, m.group(2),
                 {"source": "Device identification (inferred)", "observed": ident.os_version,
                  "evidence_id": ""}, inferred=True)  # fmt: skip
    return {k: list(v.values()) for k, v in found.items()}


# --- matching ------------------------------------------------------------------------------


def status(db: Session) -> dict[str, Any]:
    """Which data is loaded and ready, for the interface."""
    rows = db.execute(
        select(VulnSet.kind, func.count(), func.sum(VulnSet.records))
        .where(VulnSet.status == "ready")
        .group_by(VulnSet.kind)
    ).all()
    got = {k: (int(n), int(r or 0)) for k, n, r in rows}
    return {
        "nvd_sets": got.get("nvd", (0, 0))[0],
        "nvd_records": got.get("nvd", (0, 0))[1],
        "kev_sets": got.get("kev", (0, 0))[0],
        "kev_records": got.get("kev", (0, 0))[1],
        "notice": NVD_NOTICE,
    }


def match(
    db: Session, software: dict[uuid.UUID, list[Software]]
) -> dict[uuid.UUID, list[dict[str, Any]]]:
    """Per asset, the CVEs whose CPE criteria list one of its software versions."""
    keys = {(s.vendor, s.product) for items in software.values() for s in items}
    if not keys:
        return {a: [] for a in software}
    ready = select(VulnSet.id, VulnSet.loaded_at).where(VulnSet.status == "ready").subquery()
    ranges: dict[tuple[str, str], list[tuple[VulnCpeRange, Any]]] = defaultdict(list)
    for r, loaded_at in db.execute(
        select(VulnCpeRange, ready.c.loaded_at)
        .join(ready, ready.c.id == VulnCpeRange.set_id)
        .where(tuple_(VulnCpeRange.vendor, VulnCpeRange.product).in_(list(keys)))
        .limit(500_000)
    ).all():
        ranges[(r.vendor, r.product)].append((r, loaded_at))
    # A CVE can be in several feeds (a yearly feed and the modified feed): use the criteria
    # from the newest loaded set that has it.
    newest: dict[str, Any] = {}
    for crit in ranges.values():
        for r, loaded_at in crit:
            if r.cve_id not in newest or loaded_at > newest[r.cve_id][1]:
                newest[r.cve_id] = (r.set_id, loaded_at)
    hits: dict[uuid.UUID, dict[str, dict[str, Any]]] = defaultdict(dict)
    for asset_id, items in software.items():
        for idx, sw in enumerate(items):
            for r, _ in ranges.get((sw.vendor, sw.product), []):
                if r.part != sw.part or newest[r.cve_id][0] != r.set_id:
                    continue
                ok, how = in_range(sw.version, r)
                if not ok:
                    continue
                prior = hits[asset_id].get(r.cve_id)
                if prior is None or (prior["conditional"] and not r.conditional):
                    hits[asset_id][r.cve_id] = {
                        "cve_id": r.cve_id, "software": idx, "matched_by": how,
                        "conditional": r.conditional,
                        "all_versions": how.startswith("all versions"),
                    }  # fmt: skip
    cve_ids = {c for per in hits.values() for c in per}
    details: dict[str, VulnCve] = {}
    kev: dict[str, VulnKev] = {}
    if cve_ids:
        for row in db.scalars(
            select(VulnCve)
            .join(ready, ready.c.id == VulnCve.set_id)
            .where(VulnCve.cve_id.in_(list(cve_ids)))
            .order_by(ready.c.loaded_at.asc())
        ):
            details[row.cve_id] = row  # the newest set wins
        for entry in db.scalars(
            select(VulnKev)
            .join(ready, ready.c.id == VulnKev.set_id)
            .where(VulnKev.cve_id.in_(list(cve_ids)))
            .order_by(ready.c.loaded_at.asc())
        ):
            kev[entry.cve_id] = entry
    out: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for asset_id in software:
        rows = []
        for cve_id, h in hits.get(asset_id, {}).items():
            d = details.get(cve_id)
            k = kev.get(cve_id)
            rows.append({
                **h,
                "summary": d.summary if d else "",
                "published": d.published[:10] if d else "",
                "cvss_score": d.cvss_score if d else None,
                "cvss_version": d.cvss_version if d else "",
                "severity": d.severity if d else "",
                "kev": None if k is None else {
                    "name": k.name, "date_added": k.date_added, "due_date": k.due_date,
                    "required_action": k.required_action, "ransomware": k.ransomware,
                },
            })  # fmt: skip
        rows.sort(key=lambda x: (x["kev"] is None, x["conditional"], -(x["cvss_score"] or 0),
                                 x["cve_id"]))  # fmt: skip
        out[asset_id] = rows[:MAX_MATCHES_PER_ASSET]
    return out
