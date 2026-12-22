# ruff: noqa: E501  (the role table is kept one port per entry for review)
"""Server role inference: does an asset act as a server, and as which kind?

A deterministic, explainable scorer over stored records. For each of the asset's current
addresses it counts, in a window:

- the services it answered (sessions where it was the responder and the handshake completed),
  with how many distinct clients used each one;
- protocol records where it was the responder (DNS answers, HTTP responses, Kerberos, SMB, ...);
- open ports from imported scans, which show something listening but not that it is used.

Each role has weighted signals. A signal's strength grows with the number of clients (or
records) on a log scale and saturates, so one busy client does not make a server. Role scores and
the overall server score are 1 - exp(-sum of weighted strengths): 0 means no supporting records,
values near 1 mean many independent signals agree. They are heuristic scores for ranking and
review, not calibrated probabilities, and the interface says so. Every signal lists the records
it came from. Absence of records is never read as evidence that a host is not a server.
"""

import math
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Conversation,
    IdentifierKind,
    ProtocolEvent,
    ServiceObservation,
)
from cartographer.core.parsers.zeek_capture import ANSWERED

METHOD = "rules-v1"
DEFAULT_WINDOW = timedelta(days=30)
SUGGEST_ROLE_AT = 0.5
SUGGEST_SERVER_AT = 0.6
EPHEMERAL_FROM = 49152
EVIDENCE_PER_SIGNAL = 3


@dataclass(frozen=True)
class Role:
    id: str
    label: str
    asset_type: str
    # (port, proto) -> (weight, service name shown to the analyst)
    ports: dict[tuple[int, str], tuple[float, str]]
    # protocol record kind (as stored) -> (weight, description)
    protocols: dict[str, tuple[float, str]] = field(default_factory=dict)
    # Roles whose signals are common on workstations too only add a little to "is a server".
    weak: bool = False


def _p(*items: tuple[int, str, float, str]) -> dict[tuple[int, str], tuple[float, str]]:
    return {(port, proto): (weight, name) for port, proto, weight, name in items}


ROLES: dict[str, Role] = {
    r.id: r
    for r in (
        Role("web", "Web server", "web_server",
             _p((80, "tcp", 1.0, "HTTP"), (443, "tcp", 1.0, "HTTPS"), (8080, "tcp", 0.6, "HTTP alt"),
                (8443, "tcp", 0.7, "HTTPS alt"), (8000, "tcp", 0.4, "HTTP alt"), (8888, "tcp", 0.4, "HTTP alt")),
             {"http": (1.0, "answered HTTP requests"), "tls": (0.5, "answered TLS handshakes")}),
        Role("database", "Database server", "database_server",
             _p((1433, "tcp", 1.0, "SQL Server"), (3306, "tcp", 1.0, "MySQL/MariaDB"),
                (5432, "tcp", 1.0, "PostgreSQL"), (1521, "tcp", 1.0, "Oracle"),
                (27017, "tcp", 0.9, "MongoDB"), (6379, "tcp", 0.7, "Redis/Valkey"),
                (9042, "tcp", 0.7, "Cassandra"), (50000, "tcp", 0.6, "Db2"))),
        Role("domain_controller", "Domain controller", "domain_controller",
             _p((88, "tcp", 1.0, "Kerberos"), (88, "udp", 1.0, "Kerberos"), (389, "tcp", 0.8, "LDAP"),
                (389, "udp", 0.5, "LDAP"), (636, "tcp", 0.6, "LDAPS"), (3268, "tcp", 0.9, "Global catalog"),
                (3269, "tcp", 0.6, "Global catalog TLS"), (464, "tcp", 0.5, "Kerberos password"),
                (445, "tcp", 0.2, "SMB")),
             {"kerberos": (1.0, "answered Kerberos requests"),
              "drsuapi": (1.0, "answered directory replication calls")}),
        Role("dns", "DNS server", "dns_server",
             _p((53, "udp", 1.0, "DNS"), (53, "tcp", 0.6, "DNS")),
             {"dns": (1.0, "answered DNS queries")}),
        Role("dhcp", "DHCP server", "dhcp_server",
             _p((67, "udp", 1.0, "DHCP")), {"dhcp": (1.0, "answered DHCP requests")}),
        Role("file", "File server", "file_server",
             _p((445, "tcp", 0.8, "SMB"), (2049, "tcp", 0.9, "NFS"), (2049, "udp", 0.6, "NFS"),
                (21, "tcp", 0.6, "FTP"), (139, "tcp", 0.3, "NetBIOS session")),
             {"smb": (0.8, "served SMB file shares")}),
        Role("mail", "Mail server", "mail_server",
             _p((25, "tcp", 1.0, "SMTP"), (587, "tcp", 0.9, "SMTP submission"), (465, "tcp", 0.8, "SMTPS"),
                (993, "tcp", 0.7, "IMAPS"), (143, "tcp", 0.6, "IMAP"), (995, "tcp", 0.6, "POP3S"),
                (110, "tcp", 0.5, "POP3"))),
        Role("voip", "VoIP call control", "voip_server",
             _p((5060, "udp", 1.0, "SIP"), (5060, "tcp", 0.9, "SIP"), (5061, "tcp", 1.0, "SIP over TLS"),
                (2000, "tcp", 0.8, "Cisco SCCP"), (1720, "tcp", 0.8, "H.323"), (4569, "udp", 0.8, "IAX2"))),
        Role("ntp", "Time server", "ntp_server", _p((123, "udp", 0.8, "NTP"))),
        Role("proxy", "Proxy", "proxy",
             _p((3128, "tcp", 1.0, "HTTP proxy"), (1080, "tcp", 0.7, "SOCKS"), (8080, "tcp", 0.3, "HTTP proxy"))),
        Role("print", "Printer or print server", "printer",
             _p((9100, "tcp", 1.0, "Raw printing"), (631, "tcp", 0.8, "IPP"), (515, "tcp", 0.8, "LPD"))),
        Role("log", "Log collector", "log_collector",
             _p((514, "udp", 1.0, "Syslog"), (514, "tcp", 0.8, "Syslog"), (6514, "tcp", 0.9, "Syslog over TLS"),
                (5044, "tcp", 0.7, "Beats"))),
        Role("ot", "Industrial controller or OT server", "ot_device",
             _p((502, "tcp", 1.0, "Modbus/TCP"), (102, "tcp", 0.9, "Siemens S7"), (20000, "tcp", 1.0, "DNP3"),
                (44818, "tcp", 1.0, "EtherNet/IP"), (2222, "udp", 0.6, "EtherNet/IP I/O"),
                (47808, "udp", 0.9, "BACnet"), (4840, "tcp", 0.9, "OPC UA"))),
        Role("remote_admin", "Remote administration target", "server",
             _p((22, "tcp", 0.4, "SSH"), (3389, "tcp", 0.4, "RDP"), (5985, "tcp", 0.5, "WinRM"),
                (5986, "tcp", 0.5, "WinRM TLS")),
             {"rdp": (0.3, "accepted RDP sessions"), "ssh": (0.3, "accepted SSH sessions")},
             weak=True),
    )
}  # fmt: skip


@dataclass
class Signal:
    kind: str  # "service", "protocol" or "scan"
    detail: str
    weight: float
    strength: float
    clients: int = 0
    records: int = 0
    evidence_ids: list[str] = field(default_factory=list)

    def out(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "detail": self.detail,
            "weight": self.weight,
            "strength": round(self.strength, 3),
            "contribution": round(self.weight * self.strength, 3),
            "clients": self.clients,
            "records": self.records,
            "evidence_ids": self.evidence_ids,
        }


def saturate(n: int, full_at: int) -> float:
    """0 for nothing, rising on a log scale to 1 at full_at."""
    if n <= 0:
        return 0.0
    return min(1.0, math.log2(1 + n) / math.log2(1 + full_at))


def score(raw: float) -> float:
    return round(1 - math.exp(-raw), 3)


@dataclass
class Observed:
    # (port, proto) -> (distinct clients, sessions, evidence ids)
    services: dict[tuple[int, str], tuple[int, int, list[str]]] = field(default_factory=dict)
    # protocol kind -> (records, distinct clients, evidence ids)
    protocols: dict[str, tuple[int, int, list[str]]] = field(default_factory=dict)
    # (port, proto) -> (service name, evidence ids) from scans
    scanned: dict[tuple[int, str], tuple[str, list[str]]] = field(default_factory=dict)
    inbound_clients: int = 0
    outbound_peers: int = 0


def addresses(db: Session, asset_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    rows = db.execute(
        select(AssetIdentifier.asset_id, AssetIdentifier.value).where(
            AssetIdentifier.asset_id.in_(asset_ids),
            AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
            AssetIdentifier.valid_to.is_(None),
        )
    ).all()
    out: dict[uuid.UUID, list[str]] = defaultdict(list)
    for asset_id, value in rows:
        out[asset_id].append(value)
    return out


def default_window(db: Session, ws: uuid.UUID, now: datetime) -> tuple[datetime, datetime]:
    """The 30 days up to the newest stored session, so imported history is assessed as it was."""
    latest = db.scalar(select(func.max(Conversation.ts)).where(Conversation.workspace_id == ws))
    end = (latest + timedelta(seconds=1)) if latest else now
    return end - DEFAULT_WINDOW, end


def _ev(values: Any) -> list[str]:
    return [str(v) for v in (values or []) if v][:EVIDENCE_PER_SIGNAL]


def observe(
    db: Session, ws: uuid.UUID, ips: list[str], start: datetime, end: datetime
) -> dict[str, Observed]:
    """Records about each address in the window, gathered in a few grouped queries."""
    obs: dict[str, Observed] = {ip: Observed() for ip in ips}
    if not ips:
        return obs
    conv_window = (
        Conversation.workspace_id == ws,
        Conversation.ts >= start,
        Conversation.ts < end,
        # A connection Sysmon and the sensor both recorded counts once (ADR 0031).
        Conversation.matched_conversation_id.is_(None),
    )
    answered = Conversation.conn_state.in_(ANSWERED)
    for ip, port, proto, clients, sessions, evidence in db.execute(
        select(
            Conversation.resp_h,
            Conversation.resp_p,
            Conversation.proto,
            func.count(func.distinct(Conversation.orig_h)),
            func.sum(Conversation.record_count),
            func.array_agg(func.distinct(Conversation.evidence_id)),
        )
        .where(
            *conv_window, answered, Conversation.resp_h.in_(ips), Conversation.resp_p.is_not(None)
        )
        .group_by(Conversation.resp_h, Conversation.resp_p, Conversation.proto)
    ).all():
        if port < EPHEMERAL_FROM:
            obs[ip].services[(int(port), str(proto))] = (
                int(clients),
                int(sessions or 0),
                _ev(evidence),
            )
    for ip, n in db.execute(
        select(Conversation.resp_h, func.count(func.distinct(Conversation.orig_h)))
        .where(*conv_window, answered, Conversation.resp_h.in_(ips))
        .group_by(Conversation.resp_h)
    ).all():
        obs[ip].inbound_clients = int(n)
    for ip, n in db.execute(
        select(Conversation.orig_h, func.count(func.distinct(Conversation.resp_h)))
        .where(*conv_window, Conversation.orig_h.in_(ips))
        .group_by(Conversation.orig_h)
    ).all():
        obs[ip].outbound_peers = int(n)

    kind = ProtocolEvent.protocol
    endpoint = func.lower(func.coalesce(ProtocolEvent.detail["endpoint"].astext, ""))
    for ip, protocol, ep, records, clients, evidence in db.execute(
        select(
            ProtocolEvent.resp_h,
            kind,
            endpoint,
            func.count(),
            func.count(func.distinct(ProtocolEvent.orig_h)),
            func.array_agg(func.distinct(ProtocolEvent.evidence_id)),
        )
        .where(
            ProtocolEvent.workspace_id == ws,
            ProtocolEvent.ts >= start,
            ProtocolEvent.ts < end,
            ProtocolEvent.resp_h.in_(ips),
        )
        .group_by(ProtocolEvent.resp_h, kind, endpoint)
    ).all():
        key = "drsuapi" if protocol == "dce_rpc" and ep == "drsuapi" else str(protocol)
        prior = obs[ip].protocols.get(key, (0, 0, []))
        obs[ip].protocols[key] = (
            prior[0] + int(records),
            max(prior[1], int(clients)),
            (prior[2] + _ev(evidence))[:EVIDENCE_PER_SIGNAL],
        )
    return obs


def scanned(db: Session, asset_id: uuid.UUID) -> dict[tuple[int, str], tuple[str, list[str]]]:
    out: dict[tuple[int, str], tuple[str, list[str]]] = {}
    for port, proto, name, evidence in db.execute(
        select(
            ServiceObservation.port,
            ServiceObservation.protocol,
            func.max(ServiceObservation.service_name),
            func.array_agg(func.distinct(ServiceObservation.evidence_id)),
        )
        .where(ServiceObservation.asset_id == asset_id, ServiceObservation.state == "open")
        .group_by(ServiceObservation.port, ServiceObservation.protocol)
    ).all():
        out[(int(port), str(proto).lower())] = (str(name or ""), _ev(evidence))
    return out


def assess(obs: list[Observed]) -> dict[str, Any]:
    """Combine what was observed for all of an asset's addresses into scores and signals."""
    services: dict[tuple[int, str], tuple[int, int, list[str]]] = {}
    protocols: dict[str, tuple[int, int, list[str]]] = {}
    scans: dict[tuple[int, str], tuple[str, list[str]]] = {}
    inbound = outbound = 0
    for o in obs:
        for k, v in o.services.items():
            p = services.get(k, (0, 0, []))
            services[k] = (p[0] + v[0], p[1] + v[1], (p[2] + v[2])[:EVIDENCE_PER_SIGNAL])
        for k2, v2 in o.protocols.items():
            p2 = protocols.get(k2, (0, 0, []))
            protocols[k2] = (p2[0] + v2[0], p2[1] + v2[1], (p2[2] + v2[2])[:EVIDENCE_PER_SIGNAL])
        scans.update(o.scanned)
        inbound += o.inbound_clients
        outbound += o.outbound_peers

    roles: list[dict[str, Any]] = []
    server_raw = 0.0
    for role in ROLES.values():
        signals: list[Signal] = []
        for (port, proto), (weight, name) in role.ports.items():
            if (port, proto) in services:
                clients, sessions, ev = services[(port, proto)]
                signals.append(
                    Signal("service", f"answered {name} on {port}/{proto}", weight,
                           saturate(clients, 10), clients=clients, records=sessions, evidence_ids=ev)
                )  # fmt: skip
            elif (port, proto) in scans:
                svc, ev = scans[(port, proto)]
                signals.append(
                    Signal("scan", f"{port}/{proto} open in a scan ({svc or name})", weight, 0.5,
                           evidence_ids=ev)
                )  # fmt: skip
        for key, (weight, text) in role.protocols.items():
            if key in protocols:
                records, clients, ev = protocols[key]
                signals.append(
                    Signal("protocol", text, weight, saturate(records, 20), clients=clients,
                           records=records, evidence_ids=ev)
                )  # fmt: skip
        if not signals:
            continue
        raw = sum(s.weight * s.strength for s in signals)
        server_raw += raw * (0.3 if role.weak else 1.0)
        roles.append(
            {
                "role": role.id,
                "label": role.label,
                "asset_type": role.asset_type,
                "score": score(raw),
                "signals": [s.out() for s in sorted(signals, key=lambda s: -s.weight * s.strength)],
            }
        )
    # Being answered by many different clients on any port also points to a server.
    server_raw += 0.5 * saturate(inbound, 20)
    roles.sort(key=lambda r: -float(r["score"]))
    return {
        "server_score": score(server_raw),
        "roles": roles,
        "basis": {
            "services_answered": len(services),
            "inbound_clients": inbound,
            "outbound_peers": outbound,
            "protocol_records": sum(v[0] for v in protocols.values()),
            "scanned_open_ports": len(scans),
        },
    }


def suggestion(result: dict[str, Any], current_type: str) -> str:
    """The asset type an analyst could accept, or "" when the records do not point clearly to
    one, or it is already the recorded type."""
    roles = result["roles"]
    top = roles[0] if roles else None
    suggested = ""
    if top and top["score"] >= SUGGEST_ROLE_AT and result["server_score"] >= SUGGEST_ROLE_AT:
        suggested = str(top["asset_type"])
    elif result["server_score"] >= SUGGEST_SERVER_AT:
        suggested = "server"
    if suggested == "server" and current_type not in ("unknown", "workstation", "laptop", ""):
        return ""  # a specific recorded type is not replaced by the generic one
    return "" if suggested == current_type else suggested


def assets_to_assess(db: Session, ws: uuid.UUID, ids: list[uuid.UUID] | None) -> list[Asset]:
    q = select(Asset).where(Asset.workspace_id == ws)
    if ids:
        q = q.where(Asset.id.in_(ids))
    return list(db.scalars(q.order_by(Asset.name)))
