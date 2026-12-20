"""Cartographer AI relay: the only route from Cartographer to a language model (ADR 0015).

Runs in its own container, started with the Compose profile "ai". It holds no database
credentials. The API and the worker call it over the internal backend network, and it forwards
to an OpenAI-compatible endpoint (Ollama, vLLM, LM Studio, llama.cpp, or a paid provider):

    GET  /health                      -> {"status": "ok", "allowed": [...], "allow_remote": bool,
                                          "key_set": bool}
    POST /models {base_url, location}  -> {"models": [...], "addresses": [...], "external": bool}
    POST /chat   {base_url, location, model, messages, max_tokens, temperature,
                  response_format?}
                                       -> {"content", "model", "finish_reason", "usage"}

The relay does not trust its caller:

- It only talks to base URLs the operator listed in CARTOGRAPHER_AI_ALLOWED_URLS when starting
  the container. Nothing is allowed when that is empty.
- It resolves the host and refuses any endpoint with a public address unless the operator set
  CARTOGRAPHER_AI_ALLOW_REMOTE=true and the caller says the administrator chose a remote
  provider. The connection goes to the address that was checked, so a DNS change between the
  check and the request cannot point it somewhere else.
- The API key comes from CARTOGRAPHER_AI_API_KEY (or _FILE) and is only sent over HTTPS. It is
  never returned and never stored in the database.
- Redirects are not followed, replies are size-capped, and only "system" and "user" messages
  with plain text are forwarded (no tools, no images). A JSON schema for the answer's shape may
  be passed on as response_format. CARTOGRAPHER_AI_REASONING_EFFORT, when set, is added as
  reasoning_effort.

Standard library only.
"""

import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PORT = int(os.environ.get("CARTOGRAPHER_AI_PORT", "8300"))
TIMEOUT = float(os.environ.get("CARTOGRAPHER_AI_TIMEOUT", "300"))
ALLOW_REMOTE = os.environ.get("CARTOGRAPHER_AI_ALLOW_REMOTE", "false").lower() == "true"
MAX_REQUEST = 256 * 1024
MAX_REPLY = 2 * 1024 * 1024
MAX_MESSAGES = 8
MAX_TOKENS = 16384
MAX_SCHEMA = 64 * 1024
# Optional: sent as "reasoning_effort" with every chat request. "none" turns thinking off for
# Ollama's Qwen 3.5/3.6 and Gemma 4 models. Leave unset for servers that reject the field.
REASONING_EFFORT = os.environ.get("CARTOGRAPHER_AI_REASONING_EFFORT", "").strip().lower()
if REASONING_EFFORT not in ("", "none", "low", "medium", "high"):
    raise SystemExit("CARTOGRAPHER_AI_REASONING_EFFORT must be none, low, medium or high.")


class Refused(Exception):  # noqa: N818 - mirrors the scanner
    def __init__(self, message: str, status: int = HTTPStatus.UNPROCESSABLE_ENTITY) -> None:
        super().__init__(message)
        self.status = status


def normalize(url: str) -> str:
    """Canonical form used to compare a requested base URL with the allowed list."""
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Refused(f"Not an http(s) URL: {url!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise Refused("A base URL may not carry credentials, a query or a fragment.")
    default = 443 if parts.scheme == "https" else 80
    port = parts.port or default
    host = parts.hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port != default:
        netloc += f":{port}"
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path.rstrip("/"), "", ""))


def allowed_urls() -> list[str]:
    raw = os.environ.get("CARTOGRAPHER_AI_ALLOWED_URLS", "")
    out: list[str] = []
    for item in raw.replace("\n", ",").split(","):
        if item.strip():
            out.append(normalize(item))
    return out


def api_key() -> str:
    path = os.environ.get("CARTOGRAPHER_AI_API_KEY_FILE", "")
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    return os.environ.get("CARTOGRAPHER_AI_API_KEY", "").strip()


def is_internal(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_private or ip.is_loopback or ip.is_link_local


def resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise Refused(f"Cannot resolve {host}: {exc.strerror}", HTTPStatus.BAD_GATEWAY) from exc
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    if not seen:
        raise Refused(f"{host} has no address.", HTTPStatus.BAD_GATEWAY)
    return seen


class Target:
    """A checked endpoint: allowed by the operator, resolved, and classified."""

    def __init__(self, base_url: str, location: str) -> None:
        base = normalize(base_url)
        if base not in allowed_urls():
            raise Refused(
                "This base URL is not in CARTOGRAPHER_AI_ALLOWED_URLS on the AI relay.",
                HTTPStatus.FORBIDDEN,
            )
        if location not in ("local", "remote"):
            raise Refused("location must be 'local' or 'remote'.")
        parts = urllib.parse.urlsplit(base)
        self.scheme = parts.scheme
        self.host = parts.hostname or ""
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.path = parts.path
        self.addresses = resolve(self.host, self.port)
        self.external = not all(is_internal(a) for a in self.addresses)
        if self.external:
            if not ALLOW_REMOTE:
                raise Refused(
                    f"{self.host} has a public address and this relay does not allow remote "
                    "providers (CARTOGRAPHER_AI_ALLOW_REMOTE is not true).",
                    HTTPStatus.FORBIDDEN,
                )
            if location != "remote":
                raise Refused(
                    f"{self.host} has a public address, but the provider is set up as local. "
                    "An administrator has to choose a remote provider and confirm that data "
                    "will leave the network.",
                    HTTPStatus.FORBIDDEN,
                )
        self.address = self.addresses[0]

    def request(self, method: str, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
        headers = {"Accept": "application/json", "Host": self._host_header()}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        key = api_key()
        if key and self.scheme == "https":
            headers["Authorization"] = f"Bearer {key}"
        conn = self._connection()
        try:
            conn.request(method, self.path + path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_REPLY + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise Refused(f"Could not reach {self.host}: {exc}", HTTPStatus.BAD_GATEWAY) from exc
        finally:
            conn.close()
        if len(raw) > MAX_REPLY:
            raise Refused("The provider's reply was too large.", HTTPStatus.BAD_GATEWAY)
        if resp.status >= 300:
            raise Refused(
                f"The provider answered {resp.status}: {_error_text(raw)}", HTTPStatus.BAD_GATEWAY
            )
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise Refused("The provider did not answer with JSON.", HTTPStatus.BAD_GATEWAY) from exc
        if not isinstance(parsed, dict):
            raise Refused("Unexpected reply from the provider.", HTTPStatus.BAD_GATEWAY)
        return parsed

    def _host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"

    def _connection(self) -> http.client.HTTPConnection:
        address, port, host = self.address, self.port, self.host
        if self.scheme == "https":
            context = ssl.create_default_context()
            ca_file = os.environ.get("CARTOGRAPHER_AI_CA_FILE", "")
            if ca_file:
                # An internal certificate authority, for a self-hosted server on HTTPS.
                context.load_verify_locations(cafile=ca_file)

            class Pinned(http.client.HTTPSConnection):
                def connect(self) -> None:
                    sock = socket.create_connection((address, port), timeout=TIMEOUT)
                    self.sock = context.wrap_socket(sock, server_hostname=host)

            return Pinned(host, port, timeout=TIMEOUT, context=context)
        return http.client.HTTPConnection(address, port, timeout=TIMEOUT)


def _error_text(raw: bytes) -> str:
    try:
        parsed = json.loads(raw)
        err = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(err, dict):
            return str(err.get("message", ""))[:300]
        if isinstance(err, str):
            return err[:300]
    except ValueError:
        pass
    return raw[:300].decode("utf-8", "replace")


def models(body: dict[str, Any]) -> dict[str, Any]:
    target = Target(str(body.get("base_url", "")), str(body.get("location", "")))
    reply = target.request("GET", "/models", None)
    names = [
        str(m.get("id"))
        for m in reply.get("data", [])
        if isinstance(m, dict) and isinstance(m.get("id"), str)
    ]
    return {"models": sorted(names), "addresses": target.addresses, "external": target.external}


def chat(body: dict[str, Any]) -> dict[str, Any]:
    target = Target(str(body.get("base_url", "")), str(body.get("location", "")))
    model = body.get("model")
    if not isinstance(model, str) or not model or len(model) > 200:
        raise Refused("A model name is required.")
    messages = body.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise Refused("messages must be a list of 1 to 8 entries.")
    clean: list[dict[str, str]] = []
    for m in messages:
        if (
            not isinstance(m, dict)
            or m.get("role") not in ("system", "user")
            or not isinstance(m.get("content"), str)
        ):
            raise Refused("Only system and user messages with text content are forwarded.")
        clean.append({"role": m["role"], "content": m["content"]})
    max_tokens = body.get("max_tokens", 800)
    temperature = body.get("temperature", 0.2)
    if not isinstance(max_tokens, int) or not 1 <= max_tokens <= MAX_TOKENS:
        raise Refused(f"max_tokens must be between 1 and {MAX_TOKENS}.")
    if not isinstance(temperature, (int, float)) or not 0 <= temperature <= 2:
        raise Refused("temperature must be between 0 and 2.")
    payload: dict[str, Any] = {
        "model": model,
        "messages": clean,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "stream": False,
    }
    response_format = body.get("response_format")
    if response_format is not None:
        payload["response_format"] = check_response_format(response_format)
    if REASONING_EFFORT:
        payload["reasoning_effort"] = REASONING_EFFORT
    started = time.monotonic()
    reply = target.request("POST", "/chat/completions", payload)
    choices = reply.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise Refused("The provider's reply had no answer in it.", HTTPStatus.BAD_GATEWAY)
    message = choices[0].get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise Refused("The provider's answer was not text.", HTTPStatus.BAD_GATEWAY)
    usage = reply.get("usage") if isinstance(reply.get("usage"), dict) else {}
    return {
        "content": content,
        "model": str(reply.get("model") or model),
        "finish_reason": str(choices[0].get("finish_reason") or ""),
        "usage": {
            "prompt_tokens": _int(usage.get("prompt_tokens")),
            "completion_tokens": _int(usage.get("completion_tokens")),
        },
        "duration_ms": int((time.monotonic() - started) * 1000),
        "external": target.external,
    }


def check_response_format(value: Any) -> dict[str, Any]:
    """Only a JSON schema answer format is forwarded: {"type": "json_schema", "json_schema":
    {"name", "schema", "strict"}}. It asks the provider to constrain the answer's shape and
    carries no data from the workspace."""
    if not isinstance(value, dict) or value.get("type") != "json_schema":
        raise Refused("response_format must be a json_schema format.")
    spec = value.get("json_schema")
    if not isinstance(spec, dict) or not isinstance(spec.get("schema"), dict):
        raise Refused("response_format.json_schema.schema must be an object.")
    name = spec.get("name", "answer")
    if not isinstance(name, str) or not name.replace("_", "").isalnum() or len(name) > 64:
        raise Refused("response_format.json_schema.name must be a short identifier.")
    if len(json.dumps(spec["schema"])) > MAX_SCHEMA:
        raise Refused("The answer schema is too large.")
    return {
        "type": "json_schema",
        "json_schema": {"name": name, "schema": spec["schema"], "strict": True},
    }


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and value >= 0 else None


def health() -> dict[str, Any]:
    try:
        allowed = allowed_urls()
        problem = ""
    except Refused as exc:
        allowed, problem = [], str(exc)
    return {
        "status": "ok" if not problem else "misconfigured",
        "allowed": allowed,
        "allow_remote": ALLOW_REMOTE,
        "key_set": bool(api_key()),
        "problem": problem,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "cartographer-ai"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Requests carry analyst data; log only the method, path and status.
        return

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        print(f"{self.command} {self.path} {status}", flush=True)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(HTTPStatus.OK, health())
        else:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        handlers = {"/models": models, "/chat": chat}
        handler = handlers.get(self.path)
        if handler is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_REQUEST:
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request size not allowed"})
            return
        try:
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise Refused("Expected a JSON object.")
            self._send(HTTPStatus.OK, handler(body))
        except Refused as exc:
            self._send(exc.status, {"error": str(exc)})
        except ValueError:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # noqa: S104 - container port
    server.daemon_threads = True
    print(f"cartographer-ai listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
