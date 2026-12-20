"""Nmap XML output (``-oX``). Reads hosts, addresses, hostnames, ports, services and OS guesses.

Only hosts reported up are kept. Ports are kept when their state is open, open|filtered or
unfiltered; closed and filtered ports are counted but not stored.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError as XmlParseError
from defusedxml.ElementTree import iterparse

from cartographer.core.parsers import ParsedHost, ParsedService, ParseError, ParseResult, cap

VERSION = "nmap_xml/1"
MAX_HOSTS = 100_000
MAX_PORTS_PER_HOST = 70_000
KEPT_STATES = {"open", "open|filtered", "unfiltered"}


def _time(value: str | None) -> datetime | None:
    if not value or not value.isdigit():
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _host(el: Element, scan_start: datetime | None, warnings: list[str]) -> ParsedHost | None:
    status = el.find("status")
    state = status.get("state", "") if status is not None else ""
    if state != "up":
        return None
    identifiers: list[tuple[str, str]] = []
    addresses: list[dict[str, str]] = []
    for addr in el.findall("address"):
        kind = addr.get("addrtype", "")
        value = cap(addr.get("addr"), 100)
        if kind in ("ipv4", "ipv6", "mac") and value:
            identifiers.append((kind, value))
            entry = {"kind": kind, "value": value}
            if vendor := cap(addr.get("vendor"), 200):
                entry["vendor"] = vendor
            addresses.append(entry)
    hostnames: list[dict[str, str]] = []
    for hn in el.findall("hostnames/hostname"):
        name = cap(hn.get("name"), 253).rstrip(".").lower()
        if not name:
            continue
        hostnames.append({"name": name, "type": cap(hn.get("type"), 16)})
        identifiers.append(("fqdn" if "." in name else "hostname", name))
    os_guesses = [
        {"name": cap(m.get("name"), 200), "accuracy": _int(m.get("accuracy"))}
        for m in el.findall("os/osmatch")[:5]
    ]
    services: list[ParsedService] = []
    # What Nmap's version detection said about the device itself, kept for device
    # identification (ADR 0033): os type, device type, host name and CPE names per port.
    hints: list[dict[str, Any]] = []
    # TTLs of the replies (privileged scans record reason_ttl). ARP replies and localhost carry
    # 0 and are left out. Device identification reads the initial TTL from these (ADR 0037).
    ttls: dict[tuple[str, int], int] = {}

    def reply_ttl(node: Element | None) -> None:
        if node is None:
            return
        ttl = _int(node.get("reason_ttl"))
        reason = cap(node.get("reason"), 32)
        if ttl and 0 < ttl <= 255 and reason and reason != "arp-response" and len(ttls) < 10:
            ttls[(reason, ttl)] = ttls.get((reason, ttl), 0) + 1

    reply_ttl(status)
    counts: dict[str, int] = {}
    for port in el.findall("ports/port"):
        st = port.find("state")
        reply_ttl(st)
        port_state = cap(st.get("state") if st is not None else "", 32)
        counts[port_state] = counts.get(port_state, 0) + 1
        number = _int(port.get("portid"))
        if port_state not in KEPT_STATES or number is None or not 0 <= number <= 65535:
            continue
        if len(services) >= MAX_PORTS_PER_HOST:
            warnings.append("A host listed more ports than the limit; extra ports were skipped.")
            break
        svc = port.find("service")
        if svc is not None:
            hint = {
                "port": number,
                "protocol": cap(port.get("protocol"), 16),
                "ostype": cap(svc.get("ostype"), 64),
                "devicetype": cap(svc.get("devicetype"), 64),
                "hostname": cap(svc.get("hostname"), 253),
                "cpe": [cap(c.text, 200) for c in svc.findall("cpe")[:5] if c.text],
            }
            if hint["ostype"] or hint["devicetype"] or hint["hostname"] or hint["cpe"]:
                hints.append(hint)
        services.append(
            ParsedService(
                protocol=cap(port.get("protocol"), 16),
                port=number,
                state=port_state,
                service_name=cap(svc.get("name") if svc is not None else "", 100),
                product=cap(svc.get("product") if svc is not None else "", 200),
                version=cap(svc.get("version") if svc is not None else "", 100),
                extra_info=cap(svc.get("extrainfo") if svc is not None else "", 300),
                method=cap(svc.get("method") if svc is not None else "", 32),
            )
        )
    for extra in el.findall("ports/extraports"):
        key = cap(extra.get("state"), 32)
        counts[key] = counts.get(key, 0) + (_int(extra.get("count")) or 0)
    if not identifiers:
        warnings.append("Skipped a host with no address.")
        return None
    label = hostnames[0]["name"] if hostnames else next(v for k, v in identifiers if k != "mac")
    data: dict[str, Any] = {
        "addresses": addresses,
        "hostnames": hostnames,
        "os_guesses": os_guesses,
        "status_reason": cap(status.get("reason") if status is not None else "", 64),
        "port_state_counts": counts,
    }
    if hints:
        data["service_hints"] = hints[:200]
    if ttls:
        data["reply_ttls"] = [{"reason": r, "ttl": t, "count": n} for (r, t), n in ttls.items()]
    return ParsedHost(
        label=label,
        observed_at=_time(el.get("starttime")) or scan_start,
        identifiers=identifiers,
        data=data,
        services=services,
    )


def parse(path: Path) -> ParseResult:
    hosts: list[ParsedHost] = []
    warnings: list[str] = []
    stats: dict[str, Any] = {"hosts_up": 0, "hosts_skipped": 0, "services": 0}
    scan_start: datetime | None = None
    saw_root = False
    # Nmap writes "<!DOCTYPE nmaprun>" at the top of every file, so a bare DOCTYPE is allowed.
    # Entity declarations and external references are still refused (billion laughs, XXE).
    try:
        for event, el in iterparse(
            str(path),
            events=("start", "end"),
            forbid_dtd=False,
            forbid_entities=True,
            forbid_external=True,
        ):
            if event == "start":
                if el.tag == "nmaprun" and not saw_root:
                    saw_root = True
                    scan_start = _time(el.get("start"))
                    stats["scanner_version"] = cap(el.get("version"), 32)
                    stats["args"] = cap(el.get("args"), 2000)
                    stats["scan_started"] = scan_start.isoformat() if scan_start else None
                elif not saw_root:
                    raise ParseError("Not Nmap XML: the root element is not <nmaprun>.")
                continue
            if el.tag == "host":
                if len(hosts) >= MAX_HOSTS:
                    raise ParseError(f"More than {MAX_HOSTS} hosts in one file.")
                host = _host(el, scan_start, warnings)
                if host is None:
                    stats["hosts_skipped"] += 1
                else:
                    hosts.append(host)
                    stats["hosts_up"] += 1
                    stats["services"] += len(host.services)
                el.clear()
            elif el.tag == "finished":
                stats["scan_finished"] = t.isoformat() if (t := _time(el.get("time"))) else None
                if el.get("exit") == "error":
                    warnings.append("Nmap reported that the scan ended with an error.")
    except DefusedXmlException as exc:
        raise ParseError(f"Rejected unsafe XML construct: {type(exc).__name__}.") from exc
    except XmlParseError as exc:
        # A truncated or broken file is rejected whole rather than half-imported.
        raise ParseError(f"Malformed XML: {exc}.") from exc
    if not saw_root:
        raise ParseError("Not Nmap XML: no <nmaprun> element.")
    return ParseResult(hosts=hosts, stats=stats, warnings=list(dict.fromkeys(warnings)))
