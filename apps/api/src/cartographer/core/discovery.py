"""Active discovery: scope checks, the scanner client and the worker's job runner (ADR 0014).

A scan runs only when every layer agrees: the operator enabled discovery and started the scanner
with the ranges it may reach, a workspace administrator authorized the ranges for this workspace
and granted the analyst scanning, and the analyst gave an authorization reference. Targets are
IP addresses or CIDR ranges only. The scanner checks its own allowed ranges again and does not
trust the API.
"""

import ipaddress
import json
import logging
import re
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from cartographer.core import tokens
from cartographer.core.models import ScanJob
from cartographer.core.settings import get_settings

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Profile:
    label: str
    description: str
    ports: str  # "none", "optional" or "required"
    raw: bool  # needs raw sockets, which the default scanner container does not have


# Mirrors the scanner's fixed table. None of them run NSE scripts the caller chooses;
# service_versions runs Nmap's own version-detection probes.
PROFILES: dict[str, Profile] = {
    "host_discovery": Profile(
        "Host discovery", "Which addresses answer (TCP connect ping, no port scan).", "none", False
    ),
    "inventory": Profile(
        "Inventory", "Host discovery plus the 100 most common TCP ports.", "none", False
    ),
    "tcp_services": Profile(
        "TCP ports", "A TCP connect scan of the ports you list.", "required", False
    ),
    "service_versions": Profile(
        "Service versions",
        "TCP connect scan with light version detection (Nmap's version probes, read-only).",
        "optional",
        False,
    ),
    "udp_services": Profile("UDP ports", "UDP scan of the ports you list.", "required", True),
    "os_fingerprint": Profile(
        "OS fingerprint", "Operating system guess from TCP/IP behaviour.", "none", True
    ),
}  # fmt: skip

PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?){0,99}$")
MAX_TARGETS = 256
MAX_EXCLUSIONS = 256


class ScopeError(ValueError):
    """A request that the scope rules refuse; the message is shown to the analyst."""


def parse_network(value: str) -> Network:
    text = value.strip()
    if not text or len(text) > 50:
        raise ScopeError("Give an IP address or a CIDR range such as 10.20.0.0/24.")
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ScopeError(
            f"{text!r} is not an IP address or CIDR range. Hostnames are not accepted."
        ) from exc


def check_ports(ports: str) -> str:
    ports = ports.replace(" ", "")
    if not PORTS_RE.fullmatch(ports):
        raise ScopeError(
            "Ports must be numbers or ranges separated by commas, such as 22,80,8000-8100."
        )
    for part in ports.split(","):
        lo, _, hi = part.partition("-")
        a, b = int(lo), int(hi or lo)
        if not 1 <= a <= b <= 65535:
            raise ScopeError(f"Port range {part} is not within 1-65535.")
    return ports


def _inside(net: Network, scopes: list[Network]) -> bool:
    return any(
        net.version == s.version and net.subnet_of(s)  # type: ignore[arg-type]
        for s in scopes
    )


@dataclass(frozen=True)
class Plan:
    targets: list[str]
    exclusions: list[str]
    ports: str
    address_count: int


def plan(
    targets: list[str],
    exclusions: list[str],
    profile: str,
    ports: str,
    allow: list[str],
    exclude: list[str],
    max_addresses: int,
) -> Plan:
    """Check a scan request against the workspace's scopes. Raises ScopeError."""
    prof = PROFILES.get(profile)
    if prof is None:
        raise ScopeError("Unknown scan profile.")
    if not allow:
        raise ScopeError(
            "No ranges are authorized for discovery in this workspace. "
            "A workspace administrator adds them under Discovery."
        )
    if not 1 <= len(targets) <= MAX_TARGETS:
        raise ScopeError(f"Give between 1 and {MAX_TARGETS} targets.")
    if len(exclusions) + len(exclude) > MAX_EXCLUSIONS:
        raise ScopeError(f"At most {MAX_EXCLUSIONS} exclusions in all.")
    allowed = [parse_network(a) for a in allow]
    nets: list[Network] = []
    for t in targets:
        net = parse_network(t)
        if not _inside(net, allowed):
            raise ScopeError(f"{net} is outside the ranges authorized for this workspace.")
        if net not in nets:
            nets.append(net)
    total = sum(n.num_addresses for n in nets)
    if total > max_addresses:
        raise ScopeError(f"{total} addresses is more than the limit of {max_addresses} per scan.")
    excl: list[str] = []
    for e in [*exclude, *exclusions]:
        s = str(parse_network(e))
        if s not in excl:
            excl.append(s)
    ports = ports.strip()
    if prof.ports == "none" and ports:
        raise ScopeError(f"{prof.label} chooses its own ports; leave the port list empty.")
    if prof.ports == "required" and not ports:
        raise ScopeError(f"{prof.label} needs a port list.")
    if ports:
        ports = check_ports(ports)
    return Plan([str(n) for n in nets], excl, ports, total)


# --- scanner client ---------------------------------------------------------------------------


class ScannerError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _url(path: str) -> str:
    return f"{get_settings().scanner_url.rstrip('/')}{path}"


def scanner_health(timeout: float = 3.0) -> dict[str, Any]:
    """The scanner's /health answer. Raises ScannerError when it cannot be reached."""
    try:
        with urllib.request.urlopen(_url("/health"), timeout=timeout) as r:  # noqa: S310 - internal URL from settings
            body = json.loads(r.read(64 * 1024))
    except urllib.error.HTTPError as exc:
        raise ScannerError(f"The scanner answered {exc.code}.", exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise ScannerError("The scanner is not running or cannot be reached.") from exc
    if not isinstance(body, dict):
        raise ScannerError("The scanner sent an unexpected answer.")
    return body


def _post(path: str, body: dict[str, Any], timeout: float) -> tuple[bytes, dict[str, str]]:
    request = urllib.request.Request(  # noqa: S310 - internal URL from settings
        _url(path),
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as r:  # noqa: S310
            return r.read(), dict(r.headers.items())
    except urllib.error.HTTPError as exc:
        try:
            message = str(json.loads(exc.read(64 * 1024)).get("error", ""))
        except (ValueError, AttributeError):
            message = ""
        raise ScannerError(message or f"The scanner answered {exc.code}.", exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScannerError("The scanner is not running or cannot be reached.") from exc


def scanner_cancel(job_id: uuid.UUID) -> None:
    try:
        _post("/cancel", {"job_id": str(job_id)}, timeout=5)
    except ScannerError:
        log.info("Scanner did not take the cancel for %s", job_id, exc_info=True)


def submit_result(job_id: uuid.UUID, token: str, xml: bytes, nmap_version: str) -> None:
    """Hand the scan's XML to the API, which stores it as evidence. Only the API writes
    evidence; the worker's evidence mount is read-only."""
    url = f"{get_settings().api_internal_url.rstrip('/')}/api/v1/scan-results/{job_id}"
    request = urllib.request.Request(  # noqa: S310 - internal URL from settings
        url,
        data=xml,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/xml",
            "X-Nmap-Version": nmap_version[:64],
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as r:  # noqa: S310
            r.read()
    except urllib.error.HTTPError as exc:
        raise ScannerError(f"The API refused the scan result ({exc.code}).", exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScannerError("Could not reach the API to store the scan result.") from exc


# --- worker side ------------------------------------------------------------------------------

RETRY = object()


def finish(db: Session, job: ScanJob, status: str, error: str = "") -> ScanJob:
    job.status = status
    job.error = error[:2000]
    job.finished_at = datetime.now(UTC)
    job.result_token_hash = None
    db.commit()
    return job


def run(db: Session, job_id: uuid.UUID) -> ScanJob | object:
    """Run one queued job as the analyst who asked for it. Returns RETRY when the scanner is
    busy with another job."""
    job = db.get(ScanJob, job_id)
    if job is None:
        raise LookupError(f"scan job {job_id} not found")
    if job.status not in ("queued", "running"):
        return job
    if job.cancel_requested:
        return finish(db, job, "cancelled")
    if not get_settings().discovery_enabled:
        return finish(db, job, "failed", "Active discovery was turned off before this job ran.")
    token = tokens.new_token()
    job.status = "running"
    job.started_at = job.started_at or datetime.now(UTC)
    job.result_token_hash = tokens.token_hash(token)
    db.commit()
    spec = {
        "job_id": str(job.id),
        "profile": job.profile,
        "targets": job.targets,
        "exclude": job.exclusions,
        "ports": job.ports,
        "max_rate": job.max_rate,
        "host_timeout": job.host_timeout,
    }
    try:
        xml, headers = _post("/scan", spec, timeout=get_settings().scanner_timeout)
    except ScannerError as exc:
        db.refresh(job)
        if exc.status == 429:
            job.status = "queued"
            job.result_token_hash = None
            db.commit()
            return RETRY
        if exc.status == 409 or job.cancel_requested:
            return finish(db, job, "cancelled")
        return finish(db, job, "failed", str(exc))
    version = headers.get("X-Nmap-Version", "")
    try:
        submit_result(job.id, token, xml, version)
    except ScannerError as exc:
        db.refresh(job)
        return finish(db, job, "failed", str(exc))
    db.refresh(job)
    return job
