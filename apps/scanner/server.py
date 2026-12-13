"""Cartographer scanner: runs Nmap for authorized discovery jobs and returns its XML.

Runs in its own container, built locally by the operator (see the Dockerfile), with no database
credentials. Only the worker and the API call it, over the internal network:

    GET  /health                   -> {"status": "ok", "nmap": "<version>", "allowed": [...],
                                       "raw": bool, "profiles": {"<name>": bool, ...}}
    POST /scan    {job spec}       -> 200 with Nmap's XML, 409 if cancelled, 4xx if refused
    POST /cancel  {"job_id": "..."} -> {"cancelled": bool}

The scanner does not trust its caller. Every target must fall inside the ranges the operator set
in CARTOGRAPHER_SCANNER_ALLOWED when starting this container (nothing is allowed when it is
empty), whatever the database says. Nmap is started with an argument list built from a fixed
table of profiles, never through a shell, and never with NSE scripts chosen by the caller.
Standard library only.
"""

import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

NMAP = os.environ.get("CARTOGRAPHER_NMAP_BIN", "nmap")
MAX_JOBS = int(os.environ.get("CARTOGRAPHER_SCANNER_JOBS", "1"))
MAX_ADDRESSES = int(os.environ.get("CARTOGRAPHER_SCANNER_MAX_ADDRESSES", "4096"))
MAX_RATE = int(os.environ.get("CARTOGRAPHER_SCANNER_MAX_RATE", "300"))
MAX_SECONDS = int(os.environ.get("CARTOGRAPHER_SCANNER_MAX_SECONDS", "7200"))
MAX_OUTPUT = 64 * 1024 * 1024
RAW_WANTED = os.environ.get("CARTOGRAPHER_SCANNER_RAW", "false").lower() == "true"

# Each profile is a fixed argument list. "ports": whether the caller gives a port list.
# "raw": needs raw sockets (NET_RAW), which the container only has if the operator adds it.
PROFILES: dict[str, dict[str, Any]] = {
    "host_discovery": {"args": ["-sn"], "ports": "none", "raw": False},
    "inventory": {"args": ["-sT", "--top-ports", "100"], "ports": "none", "raw": False},
    "tcp_services": {"args": ["-sT"], "ports": "required", "raw": False},
    "service_versions": {"args": ["-sT", "-sV", "--version-light"], "ports": "optional", "raw": False},
    "udp_services": {"args": ["-sU"], "ports": "required", "raw": True},
    "os_fingerprint": {"args": ["-sT", "-O", "--osscan-limit", "--top-ports", "100"], "ports": "none", "raw": True},
}  # fmt: skip
PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?){0,99}$")
JOB_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

slots = threading.BoundedSemaphore(MAX_JOBS)
running: dict[str, subprocess.Popen[bytes]] = {}
cancelled: set[str] = set()
lock = threading.Lock()


class Refused(Exception):
    pass


def allowed_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.environ.get("CARTOGRAPHER_SCANNER_ALLOWED", "")
    nets = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def raw_available() -> bool:
    if not RAW_WANTED:
        return False
    try:
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
    except OSError:
        return False
    return True


def nmap_version() -> str:
    out = subprocess.run([NMAP, "--version"], capture_output=True, text=True, timeout=30)
    first = out.stdout.strip().splitlines()[0] if out.stdout.strip() else ""
    return first.removeprefix("Nmap version ").split(" ", 1)[0]


def check_ports(ports: str) -> str:
    if not PORTS_RE.fullmatch(ports):
        raise Refused("Ports must be numbers or ranges separated by commas, such as 22,80,8000-8100.")
    for part in ports.split(","):
        lo, _, hi = part.partition("-")
        a, b = int(lo), int(hi or lo)
        if not 1 <= a <= b <= 65535:
            raise Refused(f"Port range {part} is not within 1-65535.")
    return ports


def build(spec: dict[str, Any], allowed: list[Any], raw: bool) -> list[str]:
    """Validate a job spec and return Nmap's argument list. Raises Refused."""
    job_id = str(spec.get("job_id", ""))
    if not JOB_RE.fullmatch(job_id):
        raise Refused("job_id must be a UUID.")
    profile = PROFILES.get(str(spec.get("profile", "")))
    if profile is None:
        raise Refused("Unknown scan profile.")
    if profile["raw"] and not raw:
        raise Refused("This profile needs raw sockets, which this scanner does not have.")
    if not allowed:
        raise Refused("No ranges are allowed for this scanner (CARTOGRAPHER_SCANNER_ALLOWED).")
    targets_in = spec.get("targets")
    if not isinstance(targets_in, list) or not 1 <= len(targets_in) <= 256:
        raise Refused("Give between 1 and 256 targets.")
    targets, total = [], 0
    for t in targets_in:
        try:
            net = ipaddress.ip_network(str(t), strict=False)
        except ValueError as exc:
            raise Refused(f"{str(t)[:60]!r} is not an IP address or CIDR range.") from exc
        if not any(net.version == a.version and net.subnet_of(a) for a in allowed):  # type: ignore[arg-type]
            raise Refused(f"{net} is outside the ranges this scanner may reach.")
        total += net.num_addresses
        targets.append(str(net))
    if total > MAX_ADDRESSES:
        raise Refused(f"{total} addresses is more than this scanner's limit of {MAX_ADDRESSES}.")
    exclude_in = spec.get("exclude") or []
    if not isinstance(exclude_in, list) or len(exclude_in) > 256:
        raise Refused("Give at most 256 exclusions.")
    exclude = []
    for e in exclude_in:
        try:
            exclude.append(str(ipaddress.ip_network(str(e), strict=False)))
        except ValueError as exc:
            raise Refused(f"{str(e)[:60]!r} is not an IP address or CIDR range.") from exc
    rate = spec.get("max_rate")
    if not isinstance(rate, int) or not 1 <= rate <= MAX_RATE:
        raise Refused(f"max_rate must be between 1 and {MAX_RATE} packets per second.")
    host_timeout = spec.get("host_timeout")
    if not isinstance(host_timeout, int) or not 10 <= host_timeout <= 3600:
        raise Refused("host_timeout must be between 10 and 3600 seconds.")
    ports = spec.get("ports") or ""
    if not isinstance(ports, str):
        raise Refused("ports must be a string.")
    if profile["ports"] == "none" and ports:
        raise Refused("This profile chooses its own ports.")
    if profile["ports"] == "required" and not ports:
        raise Refused("This profile needs a port list.")

    args = [NMAP, "--privileged" if profile["raw"] else "--unprivileged", *profile["args"]]
    if ports:
        args += ["-p", check_ports(ports)]
    elif profile["ports"] == "optional":
        args += ["--top-ports", "100"]
    args += [
        "--max-rate", str(rate), "--max-retries", "2", "--host-timeout", f"{host_timeout}s",
        "-oX", "-",
    ]  # fmt: skip
    if exclude:
        args += ["--exclude", ",".join(exclude)]
    return [*args, *targets]


class Handler(BaseHTTPRequestHandler):
    server_version = "cartographer-scanner"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _json(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= 64 * 1024:
            raise Refused("Bad request.")
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError as exc:
            raise Refused("Bad request.") from exc
        if not isinstance(body, dict):
            raise Refused("Bad request.")
        return body

    def do_GET(self) -> None:
        if self.path != "/health":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        try:
            raw = raw_available()
            return self._json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "nmap": nmap_version(),
                    "allowed": [str(n) for n in allowed_networks()],
                    "raw": raw,
                    "max_addresses": MAX_ADDRESSES,
                    "max_rate": MAX_RATE,
                    "profiles": {k: raw or not p["raw"] for k, p in PROFILES.items()},
                },
            )
        except Exception as exc:  # noqa: BLE001
            return self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": type(exc).__name__})

    def do_POST(self) -> None:
        try:
            body = self._body()
            if self.path == "/cancel":
                return self._cancel(str(body.get("job_id", "")))
            if self.path != "/scan":
                return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            args = build(body, allowed_networks(), raw_available())
        except Refused as exc:
            return self._json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
        except ValueError as exc:  # a malformed CARTOGRAPHER_SCANNER_ALLOWED
            return self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": f"Scanner misconfigured: {exc}"})
        job_id = str(body["job_id"])
        if not slots.acquire(blocking=False):
            return self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "scanner busy"})
        try:
            self._run(job_id, args)
        finally:
            slots.release()

    def _cancel(self, job_id: str) -> None:
        if not JOB_RE.fullmatch(job_id):
            return self._json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "job_id must be a UUID."})
        with lock:
            proc = running.get(job_id)
            cancelled.add(job_id)
            if proc is not None:
                proc.terminate()
        return self._json(HTTPStatus.OK, {"cancelled": proc is not None})

    def _run(self, job_id: str, args: list[str]) -> None:
        with lock:
            if job_id in cancelled:
                return self._json(HTTPStatus.CONFLICT, {"error": "cancelled"})
            proc = subprocess.Popen(  # noqa: S603 - fixed argument list, no shell
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL
            )
            running[job_id] = proc
        print(f"job {job_id}: {' '.join(args[1:])}", flush=True)
        try:
            out, err = proc.communicate(timeout=MAX_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return self._json(
                HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"Nmap ran longer than {MAX_SECONDS} s."}
            )
        finally:
            with lock:
                running.pop(job_id, None)
        with lock:
            was_cancelled = job_id in cancelled
        if was_cancelled:
            return self._json(HTTPStatus.CONFLICT, {"error": "cancelled"})
        if proc.returncode != 0 or not out.lstrip().startswith(b"<?xml"):
            tail = err.decode(errors="replace").strip().splitlines()[-3:]
            return self._json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": "Nmap failed: " + " / ".join(tail)[:500]},
            )
        if len(out) > MAX_OUTPUT:
            return self._json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Nmap output too large."})
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(out)))
        self.send_header("X-Nmap-Version", nmap_version())
        self.end_headers()
        self.wfile.write(out)


def main() -> None:
    port = int(os.environ.get("CARTOGRAPHER_SCANNER_PORT", "8200"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104 - internal network only
    allowed = ", ".join(str(n) for n in allowed_networks()) or "nothing"
    print(f"cartographer-scanner on {port}, Nmap {nmap_version()}, allowed: {allowed}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
