"""Cartographer packet analyzer: runs Zeek over a stored capture and streams its logs back.

Runs in its own container with the evidence volume mounted read-only, no database credentials
and no route to the outside world. The worker calls it over the internal network:

    GET  /health                    -> {"status": "ok", "zeek": "<version>"}
    POST /zeek  {"sha256": "<hex>"} -> NDJSON: one {"_log": name, ...record} per line, then a
                                       final {"_summary": {...}} line

Only files already in the evidence store can be analyzed, named by their SHA-256. Zeek runs
unmodified as a separate process, with a time limit, in a scratch directory removed afterwards.
Standard library only.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EVIDENCE_DIR = Path(os.environ.get("CARTOGRAPHER_EVIDENCE_DIR", "/var/lib/cartographer/evidence"))
SCRATCH_DIR = Path(os.environ.get("CARTOGRAPHER_SCRATCH_DIR", "/scratch"))
ZEEK = os.environ.get("CARTOGRAPHER_ZEEK_BIN", "zeek")
TIMEOUT = int(os.environ.get("CARTOGRAPHER_ZEEK_TIMEOUT", "3600"))
MAX_JOBS = int(os.environ.get("CARTOGRAPHER_PACKET_JOBS", "1"))
LOGS = ("conn", "dns", "http", "ssl", "dhcp", "smb_mapping", "smb_files", "tcp_syn", "weird")
# mac-logging adds MAC addresses to conn.log; dhcp/software logs the DHCP vendor class (option
# 60) as client_software, which device identification reads (ADR 0033). tcp-syn.zeek logs SYN
# and SYN-ACK header values for operating system hints (ADR 0037).
SCRIPTS = (
    "policy/protocols/conn/mac-logging",
    "policy/protocols/dhcp/software",
    str(Path(__file__).resolve().parent / "tcp-syn.zeek"),
)

slots = threading.BoundedSemaphore(MAX_JOBS)


def zeek_version() -> str:
    out = subprocess.run([ZEEK, "--version"], capture_output=True, text=True, timeout=30)
    return out.stdout.strip().rsplit(" ", 1)[-1]


class Handler(BaseHTTPRequestHandler):
    server_version = "cartographer-packets"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:  # keep logs to one line per request
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _json(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path != "/health":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        try:
            return self._json(HTTPStatus.OK, {"status": "ok", "zeek": zeek_version()})
        except Exception as exc:  # noqa: BLE001
            return self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": type(exc).__name__})

    def do_POST(self) -> None:
        if self.path != "/zeek":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= 1024:
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad request"})
        try:
            sha = str(json.loads(self.rfile.read(length))["sha256"])
        except (ValueError, KeyError, TypeError):
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "bad request"})
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "sha256 must be 64 hex digits"})
        capture = EVIDENCE_DIR / sha[:2] / sha[2:4] / sha
        if not capture.is_file():
            return self._json(HTTPStatus.NOT_FOUND, {"error": "no such evidence file"})
        if not slots.acquire(blocking=False):
            return self._json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "analyzer busy"})
        work = Path(tempfile.mkdtemp(prefix="zeek-", dir=SCRATCH_DIR))
        try:
            self._run(capture, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
            slots.release()

    def _run(self, capture: Path, work: Path) -> None:
        cmd = [ZEEK, "-C", "-r", str(capture), "LogAscii::use_json=T", *SCRIPTS]
        try:
            proc = subprocess.run(
                cmd, cwd=work, capture_output=True, text=True, timeout=TIMEOUT, check=False
            )
        except subprocess.TimeoutExpired:
            return self._json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": f"Zeek ran longer than {TIMEOUT} s."})
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
            return self._json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": "Zeek could not read the capture: " + " / ".join(tail)[:500]},
            )
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        counts: dict[str, int] = {}
        for name in LOGS:
            path = work / f"{name}.log"
            if not path.exists():
                continue
            with path.open("rb") as f:
                for line in f:
                    line = line.strip()
                    if not line.startswith(b"{"):
                        continue
                    counts[name] = counts.get(name, 0) + 1
                    self.wfile.write(b'{"_log":"' + name.encode() + b'",' + line[1:] + b"\n")
        summary = {"_summary": {"zeek": zeek_version(), "records": counts,
                                "stderr": proc.stderr.strip()[-500:]}}  # fmt: skip
        self.wfile.write(json.dumps(summary).encode() + b"\n")


def main() -> None:
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    port = int(os.environ.get("CARTOGRAPHER_PACKETS_PORT", "8100"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104 - internal network only
    print(f"cartographer-packets listening on {port}, Zeek {zeek_version()}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
