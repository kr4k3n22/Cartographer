"""Packet captures, reconstructed by Zeek in the packet analyzer container.

The worker asks the analyzer to run Zeek over a stored capture and reads back Zeek's logs as
JSON lines. From them it stores conversations (conn.log) and protocol transactions (DNS, HTTP,
TLS, DHCP, SMB), and proposes one host observation per local address with the services that
answered. Everything Zeek reports is untrusted text: values are length-capped and never
interpreted.

`ingest` takes any iterator of Zeek-shaped records, so uploaded Zeek logs and flow CSV exports
(see zeek_log and flow_csv) are stored the same way. Records from those sources may carry
`_count` (how many source records one row stands for) and `_last_ts`, and may lack Zeek's
local_orig/local_resp, in which case private and reserved addresses count as local.
"""

import ipaddress
import json
import re
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import insert
from sqlalchemy.orm import Session

from cartographer.core.models import (
    Conversation,
    EndpointEvent,
    EvidenceItem,
    ImportJob,
    ProtocolEvent,
)
from cartographer.core.parsers import ParsedHost, ParsedService, ParseError, ParseResult, cap
from cartographer.core.settings import get_settings

VERSION = "zeek_capture/1"
BATCH = 5000
MAX_CONVERSATIONS = 5_000_000
MAX_EVENTS = 5_000_000
MAX_HOSTS = 50_000
# Connection states in which the responder completed a handshake or answered.
ANSWERED = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}


def answered_row(row: dict[str, Any]) -> bool:
    """Whether the responder answered. Zeek's connection state decides when there is one;
    sources without it (flow exports) count a responder as answering when it sent data."""
    if row["conn_state"]:
        return row["conn_state"] in ANSWERED or (
            row["proto"] == "udp" and (row["resp_pkts"] or 0) > 0
        )
    return (row["resp_bytes"] or 0) > 0 or (row["resp_pkts"] or 0) > 0


def _ts(value: Any) -> datetime:
    try:
        return datetime.fromtimestamp(float(value), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return datetime.fromtimestamp(0, tz=UTC)


def _int(value: Any) -> int | None:
    return int(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return ""


def is_local(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_link_local


def _mac(value: Any) -> str:
    text = cap(str(value or ""), 17).lower()
    return text if len(text) == 17 and text.count(":") == 5 else ""


def records(sha256: str) -> Iterator[dict[str, Any]]:
    """Stream Zeek log records for one stored capture from the analyzer service."""
    settings = get_settings()
    body = json.dumps({"sha256": sha256}).encode()
    request = urllib.request.Request(  # noqa: S310 - fixed internal URL from settings
        f"{settings.packets_url.rstrip('/')}/zeek",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        response = urllib.request.urlopen(request, timeout=settings.packets_timeout)  # noqa: S310
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read() or b"{}").get("error", "")
        except ValueError:
            detail = ""
        raise ParseError(detail or f"Packet analyzer returned {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ParseError(
            "The packet analyzer (cartographer-packets) is not reachable. Check it with "
            "'docker compose ps cartographer-packets', then retry the import."
        ) from exc
    with response:
        for raw in response:
            try:
                rec = json.loads(raw)
            except ValueError as exc:
                raise ParseError("Packet analyzer sent a malformed record.") from exc
            if isinstance(rec, dict):
                yield rec


@dataclass
class _Host:
    ip: str
    first: datetime
    last: datetime
    macs: set[str] = field(default_factory=set)
    dhcp_macs: set[str] = field(default_factory=set)
    hostnames: set[str] = field(default_factory=set)
    # Names the machine reported for itself (Sysmon's Computer field).
    self_names: set[str] = field(default_factory=set)
    dns_names: set[str] = field(default_factory=set)
    as_orig: int = 0
    as_resp: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    peers: set[str] = field(default_factory=set)
    services: dict[tuple[str, int], ParsedService] = field(default_factory=dict)

    def seen(self, when: datetime) -> None:
        self.first = min(self.first, when)
        self.last = max(self.last, when)


_FINGERPRINTS = {
    "ja3": re.compile(r"[0-9a-f]{32}"),
    "ja3s": re.compile(r"[0-9a-f]{32}"),
    "ja4": re.compile(r"[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}"),
}


def _summary(log: str, r: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if log == "dns":
        q = cap(r.get("query"), 253)
        answers = [cap(str(a), 253) for a in (r.get("answers") or [])][:20]
        rtype = cap(r.get("qtype_name"), 16)
        result = ", ".join(answers) or cap(r.get("rcode_name"), 32) or "no answer"
        return f"{q} {rtype} → {result}", {"query": q, "qtype": rtype, "answers": answers,
                                           "rcode": cap(r.get("rcode_name"), 32)}  # fmt: skip
    if log == "http":
        mimes = [cap(str(m), 100) for m in (r.get("resp_mime_types") or [])][:5]
        d: dict[str, Any] = {"method": cap(r.get("method"), 16), "host": cap(r.get("host"), 253),
             "uri": cap(r.get("uri"), 1000), "status": _int(r.get("status_code")),
             "user_agent": cap(r.get("user_agent"), 300), "mime_types": mimes}  # fmt: skip
        return f"{d['method']} {d['host']}{d['uri'][:200]} → {d['status'] or 'no response'}", d
    if log == "ssl":
        d = {"server_name": cap(r.get("server_name"), 253), "version": cap(r.get("version"), 32),
             "established": bool(r.get("established")), "subject": cap(r.get("subject"), 300),
             "issuer": cap(r.get("issuer"), 300)}  # fmt: skip
        # Fingerprints added by sensor-side Zeek packages. Only JA3, JA3S (BSD-3) and JA4
        # (BSD-3) are read; the other JA4+ methods are under the FoxIO licence and are ignored.
        for key, pattern in _FINGERPRINTS.items():
            value = str(r.get(key) or "").strip().lower()
            if pattern.fullmatch(value):
                d[key] = value
        name = d["server_name"] or "no server name"
        return f"TLS {name}{' ' + d['version'] if d['version'] else ''}" + (
            "" if d["established"] else " (not established)"
        ), d
    if log == "dhcp":
        d = {"host_name": cap(r.get("host_name"), 253), "mac": _mac(r.get("mac")),
             "assigned_addr": _ip(r.get("assigned_addr")), "domain": cap(r.get("domain"), 253),
             "msg_types": [cap(str(m), 16) for m in (r.get("msg_types") or [])][:8],
             "client_fqdn": cap(r.get("client_fqdn"), 253),
             # Option 60 vendor class: Zeek's protocols/dhcp/software policy logs it as
             # client_software; some sensor packages log it as vendor_class.
             "client_software": cap(r.get("client_software") or r.get("vendor_class"),
                                    200)}  # fmt: skip
        return f"DHCP {d['host_name'] or '?'} {d['mac']} → {d['assigned_addr'] or '?'}", d
    if log == "kerberos":
        d = {
            "request_type": cap(r.get("request_type"), 8),
            "client": cap(r.get("client"), 300),
            "service": cap(r.get("service"), 300),
            "success": r.get("success"),
            "error_msg": cap(r.get("error_msg"), 100),
            "cipher": cap(r.get("cipher"), 64),
            "forwardable": r.get("forwardable"),
        }
        outcome = "ok" if d["success"] is True else (d["error_msg"] or "failed")
        return (
            f"Kerberos {d['request_type']} {d['client'] or '?'} → {d['service'] or '?'}"
            f"{' (' + d['cipher'] + ')' if d['cipher'] else ''} {outcome}"
        ), d
    if log == "dce_rpc":
        d = {
            "endpoint": cap(r.get("endpoint"), 100),
            "operation": cap(r.get("operation"), 100),
            "named_pipe": cap(r.get("named_pipe"), 200),
        }
        return f"DCE-RPC {d['endpoint']} {d['operation']}".strip(), d
    if log == "rdp":
        d = {
            "cookie": cap(r.get("cookie"), 200),
            "result": cap(r.get("result"), 64),
            "security_protocol": cap(r.get("security_protocol"), 32),
            "client_name": cap(r.get("client_name"), 200),
        }
        return f"RDP {d['cookie'] or d['client_name'] or '?'} {d['result']}".strip(), d
    if log == "ssh":
        d = {
            "client": cap(r.get("client"), 200),
            "server": cap(r.get("server"), 200),
            "auth_success": r.get("auth_success"),
            "direction": cap(r.get("direction"), 16),
            "version": _int(r.get("version")),
        }
        outcome = {True: "auth ok", False: "auth failed"}.get(d["auth_success"], "auth unknown")
        return f"SSH {d['client'] or '?'} → {d['server'] or '?'} {outcome}", d
    if log == "tcp_syn":
        # Header values from Cartographer's tcp-syn.zeek: the sender's TTL as received and its
        # TCP options. Used for operating system hints (ADR 0035).
        d = {"host": _ip(r.get("host")), "is_orig": bool(r.get("is_orig")),
             "ttl": _int(r.get("ttl")), "df": bool(r.get("df")),
             "win_size": _int(r.get("win_size")), "win_scale": _int(r.get("win_scale")),
             "mss": _int(r.get("mss")), "sack_ok": bool(r.get("sack_ok")),
             "ts_opt": bool(r.get("ts_opt"))}  # fmt: skip
        kind = "SYN" if d["is_orig"] else "SYN-ACK"
        return (f"{kind} from {d['host'] or '?'} TTL {d['ttl']} window {d['win_size']}"
                f" scale {d['win_scale']} MSS {d['mss']}"), d  # fmt: skip
    if log == "smb_mapping":
        d = {"path": cap(r.get("path"), 500), "share_type": cap(r.get("share_type"), 32)}
        return f"SMB tree connect {d['path']}", d
    d = {"action": cap(r.get("action"), 32), "path": cap(r.get("path"), 500),
         "name": cap(r.get("name"), 500)}  # fmt: skip
    return f"SMB {d['action']} {d['path']}\\{d['name']}".strip(), d


def ingest(
    db: Session,
    job: ImportJob,
    item: EvidenceItem,
    source: Iterable[dict[str, Any]] | None = None,
) -> ParseResult:
    """Read Zeek-shaped records (by default, the analyzer's output for this capture) into
    conversations and protocol events (flushed, not committed) and return one proposed host
    per local address. The source must end with a `_summary` record."""
    hosts: dict[str, _Host] = {}
    external: set[str] = set()
    conv_batch: list[dict[str, Any]] = []
    event_batch: list[dict[str, Any]] = []
    endpoint_batch: list[dict[str, Any]] = []
    counts = {
        "conversations": 0,
        "protocol_events": 0,
        "weird": 0,
        "source_records": 0,
        "endpoint_events": 0,
    }
    warnings: list[str] = []
    first: datetime | None = None
    last: datetime | None = None
    summary: dict[str, Any] = {}
    base: dict[str, Any] = {
        "workspace_id": job.workspace_id,
        "evidence_id": item.id,
        "job_id": job.id,
    }

    def host(ip: str, when: datetime) -> _Host | None:
        h = hosts.get(ip)
        if h is None:
            if len(hosts) >= MAX_HOSTS:
                return None
            h = hosts[ip] = _Host(ip=ip, first=when, last=when)
        h.seen(when)
        return h

    def flush() -> None:
        if conv_batch:
            db.execute(insert(Conversation), conv_batch)
            conv_batch.clear()
        if event_batch:
            db.execute(insert(ProtocolEvent), event_batch)
            event_batch.clear()
        if endpoint_batch:
            db.execute(insert(EndpointEvent), endpoint_batch)
            endpoint_batch.clear()

    for rec in records(item.sha256) if source is None else source:
        if "_summary" in rec:
            summary = rec["_summary"] if isinstance(rec["_summary"], dict) else {}
            continue
        log = rec.get("_log")
        when = _ts(rec.get("ts"))
        orig, resp = _ip(rec.get("id.orig_h")), _ip(rec.get("id.resp_h"))
        if log == "weird":
            counts["weird"] += 1
            continue
        if log == "conn":
            if not orig or not resp:
                continue
            first = when if first is None else min(first, when)
            last = when if last is None else max(last, when)
            count = _int(rec.get("_count")) or 1
            if count < 1:
                count = 1
            counts["conversations"] += 1
            counts["source_records"] += count
            if counts["conversations"] > MAX_CONVERSATIONS:
                continue
            last_ts = _ts(rec["_last_ts"]) if rec.get("_last_ts") is not None else None
            if last_ts is not None:
                last = last_ts if last is None else max(last, last_ts)
            row: dict[str, Any] = {
                **base,
                "uid": cap(rec.get("uid"), 32),
                "ts": when,
                "duration": rec.get("duration")
                if isinstance(rec.get("duration"), float | int)
                else None,
                "proto": cap(rec.get("proto"), 8),
                "service": cap(rec.get("service"), 64),
                "orig_h": orig,
                "orig_p": _int(rec.get("id.orig_p")) or 0,
                "resp_h": resp,
                "resp_p": _int(rec.get("id.resp_p")) or 0,
                "orig_bytes": _int(rec.get("orig_bytes")),
                "resp_bytes": _int(rec.get("resp_bytes")),
                "orig_pkts": _int(rec.get("orig_pkts")),
                "resp_pkts": _int(rec.get("resp_pkts")),
                "orig_ip_bytes": _int(rec.get("orig_ip_bytes")),
                "resp_ip_bytes": _int(rec.get("resp_ip_bytes")),
                "conn_state": cap(rec.get("conn_state"), 8),
                "history": cap(rec.get("history"), 64),
                "orig_l2": _mac(rec.get("orig_l2_addr")),
                "resp_l2": _mac(rec.get("resp_l2_addr")),
                "record_count": count,
                "last_ts": last_ts,
            }
            conv_batch.append(row)
            for ip, local, mac, is_orig in (
                (orig, rec.get("local_orig", is_local(orig)), row["orig_l2"], True),
                (resp, rec.get("local_resp", is_local(resp)), row["resp_l2"], False),
            ):
                if not local:
                    external.add(ip)
                    continue
                h = host(ip, when)
                if h is None:
                    continue
                if last_ts is not None:
                    h.seen(last_ts)
                if mac:
                    h.macs.add(mac)
                if is_orig:
                    h.as_orig += count
                    h.bytes_out += row["orig_bytes"] or 0
                    h.peers.add(resp)
                else:
                    h.as_resp += count
                    h.bytes_in += row["orig_bytes"] or 0
                    h.peers.add(orig)
            r = hosts.get(resp)
            answered = answered_row(row)
            if r is not None and answered and row["proto"] in ("tcp", "udp"):
                key = (row["proto"], row["resp_p"])
                if key not in r.services:
                    r.services[key] = ParsedService(
                        protocol=row["proto"],
                        port=row["resp_p"],
                        state="answered",
                        service_name=row["service"].split(",")[0][:100],
                        method="passive",
                    )
        elif log == "endpoint":
            counts["endpoint_events"] += 1
            if counts["endpoint_events"] > MAX_EVENTS:
                continue
            endpoint_batch.append(
                {
                    **base,
                    "ts": when,
                    "computer": cap(rec.get("computer"), 253),
                    "event_id": _int(rec.get("event_id")) or 0,
                    "kind": cap(rec.get("kind"), 32),
                    "process_guid": cap(rec.get("process_guid"), 64),
                    "parent_process_guid": cap(rec.get("parent_process_guid"), 64),
                    "image": cap(rec.get("image"), 500),
                    "command_line": cap(rec.get("command_line"), 8000),
                    "parent_image": cap(rec.get("parent_image"), 500),
                    "parent_command_line": cap(rec.get("parent_command_line"), 8000),
                    "user_name": cap(rec.get("user"), 200),
                    "target": cap(rec.get("target"), 1000),
                    "granted_access": cap(rec.get("granted_access"), 32),
                    "hashes": cap(rec.get("hashes"), 500),
                    "orig_h": _ip(rec.get("orig_h")),
                    "orig_p": _int(rec.get("orig_p")),
                    "resp_h": _ip(rec.get("resp_h")),
                    "resp_p": _int(rec.get("resp_p")),
                    "proto": cap(rec.get("proto"), 8),
                    "extra": rec.get("extra") if isinstance(rec.get("extra"), dict) else {},
                }
            )
        elif log == "host_hint":
            ip = _ip(rec.get("ip"))
            if ip and is_local(ip):
                h = host(ip, when)
                if h is not None:
                    if rec.get("host_name"):
                        h.self_names.add(cap(rec.get("host_name"), 253).lower())
                    if rec.get("dns_name"):
                        h.dns_names.add(cap(rec.get("dns_name"), 253).lower())
        elif log in (
            "dns",
            "http",
            "ssl",
            "dhcp",
            "smb_mapping",
            "smb_files",
            "kerberos",
            "dce_rpc",
            "rdp",
            "ssh",
            "tcp_syn",
        ):
            counts["protocol_events"] += 1
            if counts["protocol_events"] > MAX_EVENTS:
                continue
            text, detail = _summary(log, rec)
            event_batch.append({
                **base, "uid": cap(rec.get("uid"), 32), "ts": when,
                "protocol": "smb" if log.startswith("smb") else ("tls" if log == "ssl" else log),
                "orig_h": orig, "resp_h": resp, "resp_p": _int(rec.get("id.resp_p")),
                "summary": cap(text, 500), "detail": detail,
            })  # fmt: skip
            if log == "dns":
                for answer in detail["answers"]:
                    h = hosts.get(_ip(answer))
                    if h is not None and detail["query"]:
                        h.dns_names.add(detail["query"].rstrip(".").lower())
            elif log == "dhcp" and detail["assigned_addr"]:
                h = host(detail["assigned_addr"], when)
                if h is not None:
                    if detail["host_name"]:
                        h.hostnames.add(detail["host_name"].lower())
                    if detail["mac"]:
                        h.dhcp_macs.add(detail["mac"])
        if len(conv_batch) >= BATCH or len(event_batch) >= BATCH or len(endpoint_batch) >= BATCH:
            flush()
    flush()
    if not summary:
        raise ParseError(
            "The packet analyzer stopped before finishing the capture."
            if source is None
            else "The file ended before the parser finished reading it."
        )
    if counts["conversations"] > MAX_CONVERSATIONS:
        warnings.append(
            f"Stored the first {MAX_CONVERSATIONS} of {counts['conversations']} conversations."
        )
    if len(hosts) >= MAX_HOSTS:
        warnings.append(f"Proposed hosts were limited to {MAX_HOSTS}.")
    if counts["endpoint_events"] > MAX_EVENTS:
        warnings.append(
            f"Stored the first {MAX_EVENTS} of {counts['endpoint_events']} endpoint events."
        )
    if counts["conversations"] == 0 and counts["endpoint_events"] == 0:
        warnings.append(
            "Zeek found no IP conversations in this capture."
            if source is None
            else "No IP conversations were found in this file."
        )

    # A MAC is only proposed for an address when the two map one to one in this capture.
    # A router's MAC appears with every remote address behind it and is left out.
    mac_owners: dict[str, set[str]] = {}
    for h in hosts.values():
        for mac in h.macs:
            mac_owners.setdefault(mac, set()).add(h.ip)

    parsed: list[ParsedHost] = []
    for h in sorted(hosts.values(), key=lambda x: ipaddress.ip_address(x.ip)):
        kind = "ipv6" if ":" in h.ip else "ipv4"
        identifiers: list[tuple[str, str]] = [(kind, h.ip)]
        macs = set(h.dhcp_macs) | {
            m for m in h.macs if len(h.macs) == 1 and mac_owners[m] == {h.ip}
        }
        identifiers += [("mac", m) for m in sorted(macs)]
        names = sorted(h.self_names) + sorted(h.hostnames - h.self_names)
        identifiers += [("fqdn" if "." in n else "hostname", n) for n in names[:5]]
        label = names[0] if names else (sorted(h.dns_names)[0] if h.dns_names else h.ip)
        data = {
            "addresses": [{"kind": kind, "value": h.ip}]
            + [{"kind": "mac", "value": m} for m in sorted(macs)],
            "hostnames": [{"name": n, "type": "reported by the host"} for n in sorted(h.self_names)]
            + [{"name": n, "type": "dhcp"} for n in sorted(h.hostnames - h.self_names)]
            + [{"name": n, "type": "dns answer"} for n in sorted(h.dns_names)[:10]],
            "first_seen": h.first.isoformat(),
            "last_seen": h.last.isoformat(),
            "conversations_started": h.as_orig,
            "conversations_answered": h.as_resp,
            "bytes_sent": h.bytes_out,
            "peers": len(h.peers),
        }
        services = sorted(h.services.values(), key=lambda s: (s.protocol, s.port))
        parsed.append(
            ParsedHost(
                label=label,
                observed_at=h.first,
                identifiers=identifiers,
                data=data,
                services=services,
            )
        )
    stats: dict[str, Any] = {
        **counts,
        "local_hosts": len(hosts),
        "external_hosts": len(external),
        "capture_start": first.isoformat() if first else None,
        "capture_end": last.isoformat() if last else None,
    }
    if source is None:
        stats["zeek_version"] = summary.get("zeek", "")
        stats["zeek_records"] = summary.get("records", {})
    else:
        stats.update({k: v for k, v in summary.items() if k != "warnings"})
        warnings.extend(str(w) for w in summary.get("warnings", [])[:50])
    return ParseResult(hosts=parsed, stats=stats, warnings=warnings)
