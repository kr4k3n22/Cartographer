# ruff: noqa: E501  (signal constructors are kept on few lines for review)
"""Device identification: what kind of device is an asset? (ADR 0033)

A deterministic, explainable scorer like the server role scorer (ADR 0010), over records that
are already stored. For each asset it gathers the passive and offline signals the workspace
holds about it:

- MAC addresses, looked up in the bundled IEEE registry (core/oui.py);
- DHCP records: host name, client FQDN and vendor class (option 60);
- host names from any source: the asset's own name and identifiers, DHCP, Sysmon, Nmap;
- mDNS services and names the device announced (Zeek logs mDNS in dns.log);
- HTTP user agents the device sent;
- DNS names it looked up and TLS server names it asked for, against a table of
  device-specific services (console networks, TV platforms, OS connection tests);
- the TCP ports it answered on, and ports open in scans;
- Nmap service banners, the os and device type hints in them, CPE names and OS guesses;
- Sysmon events from the machine, and SSH banners;
- TCP SYN and SYN-ACK header values (tcp-syn.zeek) and reply TTLs in Nmap scans (ADR 0037);
- JA4 TLS client fingerprints, against an operator-supplied list (ADR 0037).

Rules in core/device_rules.py turn each observed value into weighted claims about five
attributes: operating system, OS version, device class, vendor and model. A value's score is
1 - exp(-sum of weights), summed over distinct rules (one rule seen many times counts once, a
little more with more records). A more specific value inherits support from its parent
(Linux supports Android, "plays media" supports TV) instead of competing with it. Scores rank how
strongly the records agree; they are not calibrated probabilities, and the interface says so.
Every claim keeps the observed value, the rule, and up to three evidence ids.
"""

import json
import math
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, Integer, String, and_, cast, func, or_, select, true, update
from sqlalchemy.orm import Session

from cartographer.core import audit, ja4, oui, roles
from cartographer.core import device_rules as R  # noqa: N812
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    DeviceIdentification,
    EndpointEvent,
    HostObservation,
    IdentifierKind,
    ProtocolEvent,
    ServiceObservation,
)
from cartographer.core.parsers.zeek_capture import ANSWERED

METHOD = "device-rules-v1"
EVIDENCE_PER_SIGNAL = 3
SHOW_AT = 0.35  # an attribute value below this score is not reported
SUGGEST_AT = 0.6  # the device class score needed to suggest an asset type
LEVELS = ((0.85, "high"), (0.6, "medium"), (0.0, "low"))
MAX_VALUES_PER_HOST = 300
MDNS_PORT = 5353
MDNS_GROUPS = ("224.0.0.251", "ff02::fb")
_SERVICE = re.compile(r"(?:^|\.)(_[a-z0-9-]{1,40})\._(?:tcp|udp)\.local\.?$", re.I)
_SERVICE_IN = re.compile(r"\.(_[a-z0-9-]{1,40})\._(?:tcp|udp)\.local", re.I)
_INSTANCE = re.compile(r"^(.{1,120}?)\._[a-z0-9-]{1,40}\._(?:tcp|udp)\.local\.?$", re.I)


def level(score: float) -> str:
    return next(name for at, name in LEVELS if score >= at)


def _ev(values: Any) -> list[str]:
    return [str(v) for v in (values or []) if v][:EVIDENCE_PER_SIGNAL]


@dataclass
class Signal:
    source: str
    rule: str
    observed: str
    weight: float
    claims: dict[str, str]
    note: str = ""
    records: int = 1
    evidence_ids: list[str] = field(default_factory=list)

    def strength(self) -> float:
        return 0.75 + 0.25 * roles.saturate(self.records, 10)

    def out(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "rule": self.rule,
            "observed": self.observed[:300],
            "weight": self.weight,
            "claims": self.claims,
            "note": self.note,
            "records": self.records,
            "evidence_ids": self.evidence_ids,
        }


@dataclass
class Facts:
    """What the workspace holds about one asset."""

    ips: list[str] = field(default_factory=list)
    macs: set[str] = field(default_factory=set)
    # name -> where it came from
    names: dict[str, str] = field(default_factory=dict)
    signals: list[Signal] = field(default_factory=list)
    basis: dict[str, int] = field(default_factory=lambda: defaultdict(int))


# --- gathering --------------------------------------------------------------------------------


def _short(name: str) -> str:
    return name.strip().rstrip(".").split(".", 1)[0].lower()


def _domain_filter(column: ColumnElement[str]) -> ColumnElement[bool]:
    """Only names some domain rule covers, so the database does the narrowing."""
    clauses: list[ColumnElement[bool]] = []
    for suffix, _w, _c, _n in R.DOMAIN:
        clauses.append(column == suffix)
        clauses.append(column.like("%." + suffix))
    return or_(*clauses)


def gather(
    db: Session, ws: uuid.UUID, assets: list[Asset], start: datetime, end: datetime
) -> dict[uuid.UUID, Facts]:
    facts: dict[uuid.UUID, Facts] = {a.id: Facts() for a in assets}
    ids = list(facts)
    if not ids:
        return facts
    for a in assets:
        facts[a.id].names.setdefault(a.name.strip().lower()[:253], "asset name")
    for asset_id, kind, value in db.execute(
        select(AssetIdentifier.asset_id, AssetIdentifier.kind, AssetIdentifier.value).where(
            AssetIdentifier.asset_id.in_(ids), AssetIdentifier.valid_to.is_(None)
        )
    ).all():
        f = facts[asset_id]
        if kind in (IdentifierKind.IPV4, IdentifierKind.IPV6):
            f.ips.append(value)
        elif kind == IdentifierKind.MAC:
            if m := oui.normalise(value):
                f.macs.add(m)
        elif kind in (IdentifierKind.HOSTNAME, IdentifierKind.FQDN, IdentifierKind.NETBIOS):
            f.names.setdefault(value.lower(), f"{kind.value} identifier")
    by_ip: dict[str, uuid.UUID] = {}
    by_mac: dict[str, uuid.UUID] = {}
    for asset_id, f in facts.items():
        for ip in f.ips:
            by_ip.setdefault(ip, asset_id)
        for mac in f.macs:
            by_mac.setdefault(mac, asset_id)
    ips = list(by_ip)
    window = (ProtocolEvent.workspace_id == ws, ProtocolEvent.ts >= start, ProtocolEvent.ts < end)

    # DHCP: by MAC first (it follows the device across addresses), else by assigned address.
    mac_col = func.lower(func.coalesce(ProtocolEvent.detail["mac"].astext, ""))
    addr_col = func.coalesce(ProtocolEvent.detail["assigned_addr"].astext, "")
    dhcp_cols = (
        mac_col,
        addr_col,
        func.lower(func.coalesce(ProtocolEvent.detail["host_name"].astext, "")),
        func.lower(func.coalesce(ProtocolEvent.detail["client_fqdn"].astext, "")),
        func.coalesce(ProtocolEvent.detail["client_software"].astext, ""),
    )
    if by_mac or ips:
        for mac, addr, host, fqdn, vendor_class, n, ev in db.execute(
            select(
                *dhcp_cols, func.count(), func.array_agg(func.distinct(ProtocolEvent.evidence_id))
            )
            .where(
                *window,
                ProtocolEvent.protocol == "dhcp",
                or_(mac_col.in_(list(by_mac) or [""]), addr_col.in_(ips or [""])),
            )
            .group_by(*dhcp_cols)
            .limit(20_000)
        ).all():
            owner = by_mac.get(mac) or by_ip.get(addr)
            if owner is None:
                continue
            f = facts[owner]
            f.basis["dhcp_records"] += int(n)
            for name, where in ((host, "DHCP host name"), (fqdn, "DHCP client FQDN")):
                if name:
                    f.names.setdefault(name[:253], where)
            if vendor_class:
                _rule_signals(f, "DHCP vendor class", R.DHCP_VENDOR, vendor_class, int(n), _ev(ev))
            if mac and mac not in f.macs and by_mac.get(mac) is None:
                f.macs.add(mac)  # a MAC the DHCP server handed this asset's address to

    if ips:
        # HTTP user agents the device sent.
        ua = func.coalesce(ProtocolEvent.detail["user_agent"].astext, "")
        per_host: dict[str, int] = defaultdict(int)
        for ip, agent, n, ev in db.execute(
            select(ProtocolEvent.orig_h, ua, func.count(),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(*window, ProtocolEvent.protocol == "http", ProtocolEvent.orig_h.in_(ips), ua != "")
            .group_by(ProtocolEvent.orig_h, ua)
            .limit(50_000)
        ).all():  # fmt: skip
            per_host[ip] += 1
            if per_host[ip] > MAX_VALUES_PER_HOST:
                continue
            f = facts[by_ip[ip]]
            f.basis["user_agents"] += 1
            _rule_signals(f, "HTTP user agent", R.USER_AGENT, agent, int(n), _ev(ev))

        # DNS names looked up (not mDNS) and TLS server names requested.
        query = func.lower(func.coalesce(ProtocolEvent.detail["query"].astext, ""))
        sni = func.lower(func.coalesce(ProtocolEvent.detail["server_name"].astext, ""))
        for source, protocol, col, cond in (
            ("DNS lookup", "dns", query, ProtocolEvent.resp_p.is_distinct_from(MDNS_PORT)),
            ("TLS server name", "tls", sni, true()),
        ):
            for ip, name, n, ev in db.execute(
                select(ProtocolEvent.orig_h, col, func.count(),
                       func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
                .where(*window, ProtocolEvent.protocol == protocol, ProtocolEvent.orig_h.in_(ips),
                       cond, _domain_filter(col))
                .group_by(ProtocolEvent.orig_h, col)
                .limit(50_000)
            ).all():  # fmt: skip
                f = facts[by_ip[ip]]
                f.basis["dns_names" if protocol == "dns" else "tls_names"] += 1
                hit = R.domain_rule(name)
                if hit:
                    suffix, weight, claims, note = hit
                    f.signals.append(
                        Signal(source, f"domain:{suffix}", name, weight, dict(claims), note,
                               int(n), _ev(ev))
                    )  # fmt: skip

        # JA4 TLS client fingerprints, against the operator's list (core/ja4.py).
        ja4_table = ja4.table()
        if ja4_table:
            fp_col = func.lower(func.coalesce(ProtocolEvent.detail["ja4"].astext, ""))
            for ip, fp, n, ev in db.execute(
                select(ProtocolEvent.orig_h, fp_col, func.count(),
                       func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
                .where(*window, ProtocolEvent.protocol == "tls", ProtocolEvent.orig_h.in_(ips),
                       fp_col != "")
                .group_by(ProtocolEvent.orig_h, fp_col)
                .limit(20_000)
            ).all():  # fmt: skip
                entries = ja4_table.get(fp)
                f = facts[by_ip[ip]]
                f.basis["ja4_fingerprints"] += 1
                if not entries:
                    continue
                systems = {o for e in entries if (o := ja4.os_claim(e))}
                if len(systems) != 1:
                    continue  # unlisted OS, or the list names several: no claim
                verified = any(e.verified for e in entries)
                label = "; ".join(
                    " on ".join(x for x in (e.application, e.os or e.device) if x)
                    for e in entries[:3]
                )
                f.signals.append(Signal("JA4 fingerprint", f"ja4:{fp}", fp, 0.6 if verified else 0.35,
                                        {"os": systems.pop()},
                                        f"Listed in the operator's {entries[0].source} as {label}"
                                        f"{' (verified)' if verified else ' (unverified)'}. Many TLS "
                                        "clients build the same JA4 on every system, so this is a weak hint.",
                                        int(n), _ev(ev)))  # fmt: skip

        # mDNS records the device sent with answers: its own services and names.
        answers = ProtocolEvent.detail["answers"]
        q_text = func.coalesce(ProtocolEvent.detail["query"].astext, "")
        a_text = cast(answers, String)
        per_host.clear()
        for ip, q, ans, n, ev in db.execute(
            select(ProtocolEvent.orig_h, q_text, a_text, func.count(),
                   func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(*window, ProtocolEvent.protocol == "dns", ProtocolEvent.orig_h.in_(ips),
                   or_(ProtocolEvent.resp_p == MDNS_PORT, ProtocolEvent.resp_h.in_(MDNS_GROUPS)),
                   func.coalesce(func.jsonb_array_length(answers), 0) > 0)
            .group_by(ProtocolEvent.orig_h, q_text, a_text)
            .limit(50_000)
        ).all():  # fmt: skip
            per_host[ip] += 1
            if per_host[ip] > MAX_VALUES_PER_HOST:
                continue
            f = facts[by_ip[ip]]
            f.basis["mdns_records"] += 1
            _mdns(f, str(q or ""), _answers(ans), int(n), _ev(ev))

        # SSH banners: as server (it answered) and as client.
        for side, where, as_server in (
            (ProtocolEvent.resp_h, "server", True),
            (ProtocolEvent.orig_h, "client", False),
        ):
            key = "server" if as_server else "client"
            banner = func.coalesce(ProtocolEvent.detail[key].astext, "")
            for ip, text, n, ev in db.execute(
                select(side, banner, func.count(),
                       func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
                .where(*window, ProtocolEvent.protocol == "ssh", side.in_(ips), banner != "")
                .group_by(side, banner)
                .limit(5_000)
            ).all():  # fmt: skip
                f = facts[by_ip[ip]]
                rules = (
                    R.BANNER if as_server else (R.BANNER[1],)
                )  # only OpenSSH_for_Windows as client
                _rule_signals(f, f"SSH {where} banner", rules, text, int(n), _ev(ev))

        # TCP/IP header signatures of SYN and SYN-ACK packets it sent (tcp-syn.zeek).
        d = ProtocolEvent.detail
        sig_cols = (
            func.coalesce(d["host"].astext, ""),
            cast(func.coalesce(d["ttl"].astext, "0"), Integer),
            cast(func.coalesce(d["win_size"].astext, "0"), Integer),
            cast(func.coalesce(d["win_scale"].astext, "-1"), Integer),
            func.coalesce(d["ts_opt"].astext, "false") == "true",
        )
        per_host.clear()
        for ip, ttl, win, scale, ts_opt, n, ev in db.execute(
            select(*sig_cols, func.count(), func.array_agg(func.distinct(ProtocolEvent.evidence_id)))
            .where(*window, ProtocolEvent.protocol == "tcp_syn", sig_cols[0].in_(ips))
            .group_by(*sig_cols)
            .order_by(func.count().desc())
            .limit(20_000)
        ).all():  # fmt: skip
            per_host[ip] += 1
            if per_host[ip] > 5:
                continue
            f = facts[by_ip[ip]]
            f.basis["tcp_signatures"] += 1
            hit = R.tcp_stack(int(ttl), int(win), int(scale), bool(ts_opt))
            if hit:
                rid, weight, claims, note = hit
                observed = f"TTL {ttl}, window {win}, scale {scale}, timestamps {'on' if ts_opt else 'off'}"
                f.signals.append(Signal("TCP SYN signature", rid, observed, weight, claims, note,
                                        int(n), _ev(ev)))  # fmt: skip

        # TCP ports the device answered on.
        answered: dict[uuid.UUID, dict[int, tuple[int, list[str]]]] = defaultdict(dict)
        for ip, port, n, ev in db.execute(
            select(Conversation.resp_h, Conversation.resp_p, func.count(func.distinct(Conversation.orig_h)),
                   func.array_agg(func.distinct(Conversation.evidence_id)))
            .where(Conversation.workspace_id == ws, Conversation.ts >= start, Conversation.ts < end,
                   Conversation.conn_state.in_(ANSWERED), Conversation.proto == "tcp",
                   Conversation.resp_h.in_(ips), Conversation.resp_p < roles.EPHEMERAL_FROM)
            .group_by(Conversation.resp_h, Conversation.resp_p)
        ).all():  # fmt: skip
            answered[by_ip[ip]][int(port)] = (int(n), _ev(ev))
        for asset_id, ports in answered.items():
            facts[asset_id].basis["answered_ports"] += len(ports)
            _port_signals(facts[asset_id], "Answered ports", ports)

    # Scans: open ports, banners, and Nmap's own hints.
    scanned: dict[uuid.UUID, dict[int, tuple[int, list[str]]]] = defaultdict(dict)
    for owner_id, port, proto, _name, product, version, info, ev in db.execute(
        select(ServiceObservation.asset_id, ServiceObservation.port, ServiceObservation.protocol,
               ServiceObservation.service_name, ServiceObservation.product, ServiceObservation.version,
               ServiceObservation.extra_info, ServiceObservation.evidence_id)
        .where(ServiceObservation.asset_id.in_(ids), ServiceObservation.state == "open")
        .limit(100_000)
    ).all():  # fmt: skip
        if owner_id is None:
            continue
        f = facts[owner_id]
        if str(proto).lower() == "tcp":
            prior = scanned[owner_id].get(int(port), (0, []))
            scanned[owner_id][int(port)] = (prior[0] + 1, (prior[1] + [str(ev)])[:3])
        text = " ".join(str(x) for x in (product, version, info) if x)
        if text:
            f.basis["banners"] += 1
            _rule_signals(f, f"Scan banner {port}/{proto}", R.BANNER, text, 1, [str(ev)])
    for asset_id, ports in scanned.items():
        facts[asset_id].basis["scanned_ports"] += len(ports)
        _port_signals(facts[asset_id], "Open ports in a scan", ports, scale=0.7)

    for asset_id, data, ev in db.execute(
        select(HostObservation.asset_id, HostObservation.data, HostObservation.evidence_id).where(
            HostObservation.asset_id.in_(ids)
        )
    ).all():
        f = facts[asset_id]
        f.basis["host_observations"] += 1
        _host_observation(f, data or {}, [str(ev)])

    # Sysmon: events whose Computer is one of the asset's names.
    short_names: dict[str, uuid.UUID] = {}
    for asset_id, f in facts.items():
        for name in f.names:
            if s := _short(name):
                short_names.setdefault(s, asset_id)
    if short_names:
        computer = func.lower(func.split_part(EndpointEvent.computer, ".", 1))
        for name, n, win, nix, ev in db.execute(
            select(computer, func.count(),
                   func.bool_or(EndpointEvent.image.like("%\\\\%")),
                   func.bool_or(EndpointEvent.image.like("/%")),
                   func.array_agg(func.distinct(EndpointEvent.evidence_id)))
            .where(EndpointEvent.workspace_id == ws, EndpointEvent.ts >= start,
                   EndpointEvent.ts < end, computer.in_(list(short_names)))
            .group_by(computer)
        ).all():  # fmt: skip
            f = facts[short_names[name]]
            f.basis["sysmon_events"] += int(n)
            if win:
                f.signals.append(Signal("Sysmon", "sysmon.windows", name, 1.6, {"os": "Windows"},
                                        "Sysmon events with Windows file paths came from this machine.",
                                        int(n), _ev(ev)))  # fmt: skip
            elif nix:
                f.signals.append(Signal("Sysmon", "sysmon.linux", name, 1.2, {"os": "Linux"},
                                        "Sysmon for Linux events came from this machine.",
                                        int(n), _ev(ev)))  # fmt: skip

    for f in facts.values():
        _mac_signals(f)
        for name, where in list(f.names.items()):
            _rule_signals(f, f"Host name ({where})", R.HOSTNAME, name, 1, [])
            # Names can also hold the mDNS-style model strings ([TV] Samsung ...).
            _rule_signals(f, f"Host name ({where})", R.MDNS_INSTANCE, name, 1, [])
    return facts


def _answers(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(a) for a in raw][:40]
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
            return [str(a) for a in value][:40] if isinstance(value, list) else []
        except ValueError:
            return []
    return []


def _rule_signals(
    f: Facts, source: str, rules: tuple[R.Rule, ...], text: str, records: int, ev: list[str]
) -> None:
    text = text.strip()[:500]
    if not text:
        return
    for rule in rules:
        hit = R.apply(rule, text)
        if hit and hit[0]:
            f.signals.append(
                Signal(source, rule.id, text, rule.weight, hit[0], hit[1], records, ev)
            )


def _mdns(f: Facts, query: str, answers: list[str], records: int, ev: list[str]) -> None:
    services: set[str] = set()
    for value in [query, *answers]:
        for m in _SERVICE_IN.finditer(value + "."):
            services.add(m.group(1).lower())
        if m2 := _SERVICE.search(value):
            services.add(m2.group(1).lower())
    for svc in sorted(services):
        if svc in R.MDNS_SERVICE:
            weight, claims, note = R.MDNS_SERVICE[svc]
            if claims:
                f.signals.append(Signal("mDNS service", f"mdns:{svc}", svc, weight, dict(claims),
                                        note, records, ev))  # fmt: skip
    for value in answers:
        inst = _INSTANCE.match(value.strip())
        if inst:
            _rule_signals(f, "mDNS instance name", R.MDNS_INSTANCE, inst.group(1), records, ev)
            f.names.setdefault(inst.group(1).lower()[:253], "mDNS instance name")
        for key, raw in R.MDNS_TXT.findall(value):
            text = raw.strip()
            if not text:
                continue
            key = key.lower()
            if key == "model":
                claims = R.apple_model_claims(text)
                if claims:
                    f.signals.append(Signal("mDNS TXT model", "mdns.txt.model", text, 1.4, claims,
                                            "Apple devices publish their model identifier.",
                                            records, ev))  # fmt: skip
            elif key == "md":
                claims = {"model": text}
                if text.lower().startswith(("chromecast", "google")):
                    claims["vendor"] = "Google"
                f.signals.append(Signal("mDNS TXT model", "mdns.txt.md", text, 1.2, claims,
                                        "Google Cast devices publish their model (md=).", records, ev))  # fmt: skip
            elif key in ("ty", "usb_mdl"):
                f.signals.append(Signal("mDNS TXT model", f"mdns.txt.{key}", text, 1.2,
                                        {"model": text, "device_class": "printer"},
                                        "Printers publish their make and model.", records, ev))  # fmt: skip
            elif key == "usb_mfg":
                f.signals.append(Signal("mDNS TXT model", "mdns.txt.usb_mfg", text, 1.0,
                                        {"vendor": text, "device_class": "printer"},
                                        "Printers publish their maker.", records, ev))  # fmt: skip


def _port_signals(
    f: Facts, source: str, ports: dict[int, tuple[int, list[str]]], scale: float = 1.0
) -> None:
    present = set(ports)
    for needed, weight, claims, note in R.PORT_SETS:
        if needed <= present:
            ev: list[str] = []
            n = 0
            for p in sorted(needed):
                n = max(n, ports[p][0])
                ev = (ev + ports[p][1])[:EVIDENCE_PER_SIGNAL]
            observed = ", ".join(f"{p}/tcp" for p in sorted(needed))
            f.signals.append(Signal(source, "ports:" + "+".join(map(str, sorted(needed))),
                                    observed, round(weight * scale, 3), dict(claims), note, n, ev))  # fmt: skip


def _host_observation(f: Facts, data: dict[str, Any], ev: list[str]) -> None:
    for guess in data.get("os_guesses") or []:
        name, acc = str(guess.get("name") or ""), guess.get("accuracy") or 0
        for pattern, family in R.NMAP_OS:
            if name and pattern.search(name):
                weight = round(1.4 * min(100, int(acc)) / 100, 3)
                f.signals.append(Signal("Nmap OS guess", "nmap.os", f"{name} ({acc}%)", weight,
                                        {"os": family}, "Nmap's TCP/IP fingerprint match.", 1, ev))  # fmt: skip
                break
    for reply in (data.get("reply_ttls") or [])[:5]:
        ttl = reply.get("ttl")
        hit = R.tcp_stack(ttl) if isinstance(ttl, int) else None
        if hit:
            rid, weight, claims, note = hit
            f.signals.append(Signal("Scan reply TTL", rid.replace("tcp.", "reply."),
                                    f"{reply.get('reason')} TTL {ttl}", round(weight * 0.8, 3),
                                    claims, note, int(reply.get("count") or 1), ev))  # fmt: skip
    for hint in data.get("service_hints") or []:
        port = f"{hint.get('port')}/{hint.get('protocol')}"
        ostype = str(hint.get("ostype") or "").lower()
        if ostype in R.NMAP_OSTYPE:
            f.signals.append(Signal("Scan service hint", "nmap.ostype", f"{port} ostype {ostype}",
                                    0.8, {"os": R.NMAP_OSTYPE[ostype]}, "", 1, ev))  # fmt: skip
        devtype = str(hint.get("devicetype") or "").lower()
        if devtype in R.NMAP_DEVICETYPE:
            f.signals.append(Signal("Scan service hint", "nmap.devicetype", f"{port} device type {devtype}",
                                    0.8, {"device_class": R.NMAP_DEVICETYPE[devtype]}, "", 1, ev))  # fmt: skip
        if hint.get("hostname"):
            f.names.setdefault(str(hint["hostname"]).lower()[:253], "scan banner host name")
        for cpe in hint.get("cpe") or []:
            _cpe(f, str(cpe), ev)
    for addr in data.get("addresses") or []:
        if addr.get("kind") == "mac" and addr.get("value"):
            if m := oui.normalise(str(addr["value"])):
                f.macs.add(m)
    for hn in data.get("hostnames") or []:
        if hn.get("name"):
            f.names.setdefault(str(hn["name"]).lower()[:253], "scan host name")


def _cpe(f: Facts, cpe: str, ev: list[str]) -> None:
    parts = cpe.lower().removeprefix("cpe:/").split(":")
    if len(parts) < 3:
        return
    part, vendor, product = parts[0], parts[1], parts[2]
    if part == "o" and f"{vendor}:{product}" in R.CPE_OS:
        f.signals.append(Signal("Scan CPE", "cpe.os", cpe, 0.8,
                                {"os": R.CPE_OS[f"{vendor}:{product}"]}, "", 1, ev))  # fmt: skip
    elif part == "h" and vendor and product:
        f.signals.append(Signal("Scan CPE", "cpe.hardware", cpe, 0.8,
                                {"vendor": vendor.replace("_", " ").title(),
                                 "model": product.replace("_", " ")}, "", 1, ev))  # fmt: skip


def _mac_signals(f: Facts) -> None:
    for mac in sorted(f.macs):
        f.basis["macs"] += 1
        if oui.locally_administered(mac):
            f.basis["random_macs"] += 1
            prefix = mac[:8]
            if prefix in R.MAC_PREFIX:
                weight, claims, note = R.MAC_PREFIX[prefix]
                f.signals.append(
                    Signal("MAC prefix", f"mac:{prefix}", mac, weight, dict(claims), note)
                )
            continue
        if mac[:8] in R.MAC_PREFIX:
            weight, claims, note = R.MAC_PREFIX[mac[:8]]
            f.signals.append(
                Signal("MAC prefix", f"mac:{mac[:8]}", mac, weight, dict(claims), note)
            )
        vendor = oui.lookup(mac)
        if vendor is None:
            continue
        observed = f"{mac} → {vendor.organisation}"
        if vendor.organisation.startswith("IEEE Registration Authority"):
            f.signals.append(Signal("MAC vendor", "oui.sub_assigned", observed, 0.0, {},
                                    "A block the IEEE splits into smaller assignments; add the IEEE "
                                    "mam.csv and oui36.csv files to the reference folder to name it.",
                                    1, []))  # fmt: skip
            continue
        matched = False
        for rule in R.OUI_VENDOR:
            hit = R.apply(rule, vendor.organisation)
            if hit and hit[0]:
                matched = True
                note = "; ".join(x for x in (hit[1], vendor.source) if x)
                f.signals.append(Signal("MAC vendor", rule.id, observed, rule.weight, hit[0], note))
                break
        if not matched:
            f.signals.append(Signal("MAC vendor", "oui.other", observed, 0.0, {},
                                    f"{vendor.source}; no rule for this maker.", 1, []))  # fmt: skip


# --- scoring ----------------------------------------------------------------------------------

# A device class or vendor that follows from the operating system alone.
IMPLIED: dict[str, dict[str, str]] = {
    "Windows": {"device_class": "computer"}, "macOS": {"device_class": "computer", "vendor": "Apple"},
    "iOS": {"device_class": "phone", "vendor": "Apple"}, "iPadOS": {"device_class": "tablet", "vendor": "Apple"},
    "tvOS": {"device_class": "media_player", "vendor": "Apple"}, "ChromeOS": {"device_class": "laptop"},
    "Tizen": {"device_class": "tv"}, "webOS": {"device_class": "tv"},
    "Roku OS": {"device_class": "media_player", "vendor": "Roku"},
    "PlayStation system software": {"device_class": "game_console", "vendor": "Sony"},
    "Xbox system software": {"device_class": "game_console", "vendor": "Microsoft"},
    "Nintendo Switch system software": {"device_class": "game_console", "vendor": "Nintendo"},
    "Windows Server": {"device_class": "server"}, "Android": {"device_class": "mobile"},
    "Raspberry Pi OS": {"device_class": "sbc", "vendor": "Raspberry Pi"},
}  # fmt: skip
IMPLIED_WEIGHT = 0.4


def _ancestors(attr: str, value: str) -> list[str]:
    out: list[str] = []
    parents = R.PARENTS.get(attr, {})
    while value in parents and len(out) < 6:
        value = parents[value]
        out.append(value)
    return out


def _canonical(attr: str, value: str) -> str:
    value = re.sub(r"\s+", " ", value).strip()[:200]
    if attr == "device_class":
        return value if value in R.CLASSES else ""
    if attr == "vendor" and value.isupper() and len(value) > 4:
        return value.title()
    return value


@dataclass
class _Cand:
    value: str
    score: float
    ancestors: list[str]
    signals: list[int]


def resolve(signals: list[Signal]) -> dict[str, dict[str, Any]]:
    """Per attribute, every candidate value with its score and the signals behind it."""
    # attr -> value key -> rule -> (contribution, signal index)
    support: dict[str, dict[str, dict[str, tuple[float, int]]]] = defaultdict(
        lambda: defaultdict(dict)
    )
    display: dict[tuple[str, str], str] = {}
    for i, s in enumerate(signals):
        for attr, raw_value in s.claims.items():
            value = _canonical(attr, raw_value)
            if attr not in R.ATTRS or not value or s.weight <= 0:
                continue
            key = value.lower()
            display.setdefault((attr, key), value)
            c = s.weight * s.strength()
            prior = support[attr][key].get(s.rule)
            if prior is None or c > prior[0]:
                support[attr][key][s.rule] = (c, i)
    out: dict[str, dict[str, Any]] = {}
    for attr, values in support.items():
        raw = {k: sum(c for c, _ in rules.values()) for k, rules in values.items()}
        cands: list[_Cand] = []
        for key in values:
            name = display[(attr, key)]
            ancestors = [a.lower() for a in _ancestors(attr, name)]
            effective = raw[key] + sum(raw.get(a, 0.0) for a in ancestors)
            cands.append(
                _Cand(name, round(1 - math.exp(-effective), 3), ancestors,
                      sorted({i for _, i in values[key].values()}))
            )  # fmt: skip
        cands.sort(key=lambda c: (-c.score, -len(c.ancestors)))
        top = cands[0]
        related = {top.value.lower(), *top.ancestors}
        rivals = [
            c for c in cands[1:]
            if c.value.lower() not in related and top.value.lower() not in c.ancestors
        ]  # fmt: skip
        out[attr] = {
            "value": top.value if top.score >= SHOW_AT else "",
            "score": top.score,
            "level": level(top.score),
            "contested": bool(rivals and rivals[0].score >= 0.6 * top.score),
            "candidates": [
                {"value": c.value, "score": c.score, "signals": c.signals} for c in cands[:6]
            ],
        }
    return out


def _noun(cls: str) -> str:
    text = R.CLASSES[cls][0]
    return text if text.isupper() or text.startswith("TV") else text[0].lower() + text[1:]


# Product lines that follow from the maker and class alone.
PRODUCT_LINES = {
    ("Apple", "phone"): "iPhone", ("Apple", "tablet"): "iPad", ("Apple", "laptop"): "MacBook",
    ("Apple", "computer"): "Mac",
}  # fmt: skip


def label_for(vendor: str, model: str, cls: str, os_name: str) -> str:
    if model:
        text = (
            model if not vendor or model.lower().startswith(vendor.lower()) else f"{vendor} {model}"
        )
        if cls == "tv" and not re.search(r"\btv\b", text, re.I):
            text += " TV"
        return text
    if cls:
        if (vendor, cls) in PRODUCT_LINES:
            return f"{vendor} {PRODUCT_LINES[(vendor, cls)]}"
        if vendor:
            return f"{vendor} {_noun(cls)}"
        if os_name:
            return f"{os_name} {_noun(cls)}"
        return R.CLASSES[cls][0]
    if vendor:
        return f"{vendor} device"
    if os_name:
        return f"{os_name} device"
    return ""


def identify(facts: Facts) -> dict[str, Any]:
    signals = list(facts.signals)
    first = resolve(signals)
    os_name = first.get("os", {}).get("value", "")
    if os_name and os_name in IMPLIED:
        signals.append(Signal("Implied", f"implied:{os_name}", os_name, IMPLIED_WEIGHT,
                              dict(IMPLIED[os_name]), "Follows from the operating system.", 1, []))  # fmt: skip
    attrs = resolve(signals)
    get = {a: attrs.get(a, {}).get("value", "") for a in R.ATTRS}
    cls = get["device_class"]
    confidence = (
        attrs.get("device_class", attrs.get("os", {})).get("score", 0.0)
        if cls or get["os"]
        else 0.0
    )
    return {
        "label": label_for(get["vendor"], get["model"], cls, get["os"]),
        "device_class": cls,
        "os": get["os"],
        "os_version": get["os_version"],
        "vendor": get["vendor"],
        "model": get["model"],
        "confidence": round(float(confidence), 3),
        "attributes": {"values": attrs, "signals": [s.out() for s in signals]},
        "basis": {**dict(facts.basis), "names": sorted(facts.names)[:20], "macs": sorted(facts.macs)[:10],
                  "addresses": facts.ips[:10], "missing": _missing(facts)},
    }  # fmt: skip


def _missing(f: Facts) -> list[str]:
    """What would help, in words, when a source has nothing for this device."""
    out = []
    if not f.macs:
        out.append(
            "No MAC address recorded. Zeek's dhcp.log, or a scan run with raw sockets on the same LAN, records one."
        )
    elif f.basis.get("random_macs") == f.basis.get("macs"):
        out.append(
            "Only randomized (locally administered) MAC addresses: the maker cannot be read from them."
        )
    if not f.basis.get("dhcp_records"):
        out.append(
            "No DHCP records. Zeek's dhcp.log gives the host name; load protocols/dhcp/software in Zeek to log the vendor class too."
        )
    if not (
        f.basis.get("user_agents")
        or f.basis.get("dns_names")
        or f.basis.get("tls_names")
        or f.basis.get("mdns_records")
    ):
        out.append("No DNS, TLS, HTTP or mDNS records from this address in the window.")
    if not (
        f.basis.get("banners") or f.basis.get("scanned_ports") or f.basis.get("answered_ports")
    ):
        out.append("No open ports or service banners. A Service versions scan adds banners.")
    if not f.basis.get("tcp_signatures"):
        out.append(
            "No TCP SYN signatures. Load Cartographer's tcp-syn.zeek on the sensor (packet captures imported into Cartographer already use it)."
        )
    return out  # fmt: skip


def suggestion(result: dict[str, Any], current_type: str) -> str:
    """An asset type to offer for review: only when the recorded type is unknown and the device
    class is well supported."""
    cls = result["device_class"]
    if not cls or current_type not in ("unknown", ""):
        return ""
    score = result["attributes"]["values"].get("device_class", {}).get("score", 0.0)
    if score < SUGGEST_AT:
        return ""
    return R.CLASSES[cls][1]


def assets_to_identify(db: Session, ws: uuid.UUID, ids: list[uuid.UUID] | None) -> list[Asset]:
    q = select(Asset).where(Asset.workspace_id == ws)
    if ids:
        q = q.where(Asset.id.in_(ids))
    return list(db.scalars(q.order_by(Asset.name)))


def latest(db: Session, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, DeviceIdentification]:
    """The newest identification of each asset."""
    if not asset_ids:
        return {}
    newest = (
        select(DeviceIdentification.asset_id, func.max(DeviceIdentification.created_at).label("at"))
        .where(DeviceIdentification.asset_id.in_(asset_ids))
        .group_by(DeviceIdentification.asset_id)
        .subquery()
    )
    rows = db.scalars(
        select(DeviceIdentification).join(
            newest,
            and_(
                DeviceIdentification.asset_id == newest.c.asset_id,
                DeviceIdentification.created_at == newest.c.at,
            ),
        )
    )
    return {r.asset_id: r for r in rows}


@dataclass
class RunResult:
    start: datetime
    end: datetime
    identified: int
    pending: int


def run(
    db: Session,
    ws: uuid.UUID,
    actor_id: uuid.UUID,
    actor_name: str,
    *,
    asset_ids: list[uuid.UUID] | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    correlation_id: str = "",
    trigger: str = "request",
) -> RunResult:
    """Identify the chosen assets (all by default) and store one row per asset that has any
    records. Earlier undecided rows are superseded. The caller commits."""
    if start is None or end is None:
        start, end = roles.default_window(db, ws, datetime.now(UTC))
    assets = assets_to_identify(db, ws, asset_ids)
    facts = gather(db, ws, assets, start, end)
    pending = identified = 0
    for asset in assets:
        f = facts[asset.id]
        if not f.signals and not f.ips and not f.macs:
            continue  # nothing recorded about it
        result = identify(f)
        suggested = suggestion(result, asset.asset_type)
        if suggested and db.scalar(
            select(func.count()).where(
                DeviceIdentification.asset_id == asset.id,
                DeviceIdentification.state == "rejected",
                DeviceIdentification.suggested_type == suggested,
            )
        ):
            result["basis"]["previously_rejected"] = suggested
            suggested = ""
        db.execute(
            update(DeviceIdentification)
            .where(
                DeviceIdentification.asset_id == asset.id,
                DeviceIdentification.state.in_(("pending", "informational")),
            )
            .values(state="superseded")
        )
        db.add(
            DeviceIdentification(
                workspace_id=ws,
                asset_id=asset.id,
                window_start=start,
                window_end=end,
                method=METHOD,
                label=result["label"][:300],
                device_class=result["device_class"],
                os=result["os"][:100],
                os_version=result["os_version"][:100],
                vendor=result["vendor"][:200],
                model=result["model"][:200],
                confidence=min(1.0, max(0.0, result["confidence"])),
                attributes=result["attributes"],
                basis=result["basis"],
                current_type=asset.asset_type,
                suggested_type=suggested,
                state="pending" if suggested else "informational",
                created_by=actor_id,
            )
        )
        identified += 1
        pending += bool(suggested)
    audit.record(
        db,
        action="device_identification.run",
        actor_id=actor_id,
        actor_name=actor_name,
        workspace_id=ws,
        object_type="workspace",
        object_id=ws,
        new={"window_start": start.isoformat(), "window_end": end.isoformat(),
             "identified": identified, "pending": pending, "method": METHOD, "trigger": trigger},
        correlation_id=correlation_id,
    )  # fmt: skip
    return RunResult(start, end, identified, pending)
