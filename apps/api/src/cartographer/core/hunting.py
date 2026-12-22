"""Hunting views over stored connection records.

Each view groups conversations in a time window so an analyst can look for living-off-the-land
behaviour that no single record shows: who uses administrative protocols on whom, which hosts
face the internet and what edge devices do, destinations almost nobody contacts, and
connections that repeat on a steady clock. Every row is a lead with record counts and evidence
links, never a verdict; the numbers are heuristics and labelled that way in the API and UI.
"""

from __future__ import annotations

import ipaddress
import itertools
import statistics
import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.core.detections import RULES, Rule, _is_external
from cartographer.core.models import Asset, AssetIdentifier, Conversation

MAX_ROWS = 200_000
EVIDENCE_PER_ROW = 3
TOP = 500

# Administrative and remote-access protocols by responder port.
ADMIN_PORTS: dict[int, tuple[str, str]] = {
    22: ("SSH", "T1021.004"),
    23: ("Telnet", "T1021"),
    135: ("RPC endpoint mapper", "T1021.003"),
    445: ("SMB", "T1021.002"),
    3389: ("RDP", "T1021.001"),
    5900: ("VNC", "T1021.005"),
    5985: ("WinRM", "T1021.006"),
    5986: ("WinRM over TLS", "T1021.006"),
}
# One source reaching this many hosts over admin protocols is called out as fan-out.
FAN_OUT_AT = 5

# Ports used to manage network devices: admin protocols plus web consoles, SNMP and NETCONF.
MGMT_PORTS = set(ADMIN_PORTS) | {80, 443, 161, 830}

EDGE_TYPES = {
    "router", "firewall", "vpn_concentrator", "load_balancer", "proxy", "security_appliance",
}  # fmt: skip

# Slow, periodic connections ("beacons"): at least this many connections over at least this
# long, with gaps whose spread (coefficient of variation) is at most PERIODIC_CV.
PERIODIC_MIN_CONNECTIONS = 8
PERIODIC_MIN_SPAN = timedelta(hours=2)
PERIODIC_CV = 0.25
# A destination is rare when at most this many internal hosts contacted it in the window.
RARE_MAX_SOURCES = 1


def _connected(c: Conversation) -> bool:
    """True when the responder answered (not a refused or unanswered attempt)."""
    return c.conn_state not in {"REJ", "S0", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}


@dataclass
class _Agg:
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    bytes: int = 0
    evidence: list[str] = field(default_factory=list)
    times: list[datetime] = field(default_factory=list)
    peers: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)

    def add(self, c: Conversation, peer: str = "", keep_times: bool = False) -> None:
        self.count += c.record_count
        last = c.last_ts or c.ts
        self.first = c.ts if self.first is None or c.ts < self.first else self.first
        self.last = last if self.last is None or last > self.last else self.last
        self.bytes += (c.orig_bytes or 0) + (c.resp_bytes or 0)
        ev = str(c.evidence_id)
        if ev not in self.evidence and len(self.evidence) < EVIDENCE_PER_ROW:
            self.evidence.append(ev)
        if keep_times:
            self.times.append(c.ts)
        if peer:
            self.peers.add(peer)
        self.ports.add(c.resp_p)

    def base(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "first_seen": self.first,
            "last_seen": self.last,
            "bytes": self.bytes,
            "evidence_ids": self.evidence,
        }


def conversations(
    db: Session, ws: uuid.UUID, start: datetime, end: datetime, *where: Any
) -> tuple[list[Conversation], bool]:
    rows = list(
        db.scalars(
            select(Conversation)
            .where(
                Conversation.workspace_id == ws,
                Conversation.ts >= start,
                Conversation.ts < end,
                # A connection Sysmon and the sensor both recorded counts once (ADR 0031).
                Conversation.matched_conversation_id.is_(None),
                *where,
            )
            .order_by(Conversation.ts)
            .limit(MAX_ROWS + 1)
        )
    )
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS


def asset_names(db: Session, ws: uuid.UUID) -> tuple[dict[str, tuple[str, str, str]], set[str]]:
    """Address -> (asset id, name, type), and the addresses of edge-type assets."""
    rows = db.execute(
        select(AssetIdentifier.value, Asset.id, Asset.name, Asset.asset_type)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(Asset.workspace_id == ws, AssetIdentifier.kind.in_(("ipv4", "ipv6")))
    ).all()
    names: dict[str, tuple[str, str, str]] = {}
    edge: set[str] = set()
    for value, aid, name, kind in rows:
        try:
            addr = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        names.setdefault(addr, (str(aid), name, kind))
        if kind in EDGE_TYPES:
            edge.add(addr)
    return names, edge


def _who(names: dict[str, tuple[str, str, str]], addr: str) -> dict[str, Any]:
    hit = names.get(addr)
    return {
        "address": addr,
        "asset_id": hit[0] if hit else None,
        "asset_name": hit[1] if hit else None,
        "asset_type": hit[2] if hit else None,
    }


def admin_activity(
    rows: Iterable[Conversation],
    earlier: Iterable[Conversation],
    names: dict[str, tuple[str, str, str]],
    have_earlier: bool,
) -> dict[str, Any]:
    """Who used administrative protocols on whom, and which pairs are new."""
    pairs: dict[tuple[str, str, int], _Agg] = defaultdict(_Agg)
    for c in rows:
        if c.resp_p in ADMIN_PORTS and c.proto == "tcp" and _connected(c):
            pairs[(c.orig_h, c.resp_h, c.resp_p)].add(c, peer=c.resp_h)
    seen_before = {
        (c.orig_h, c.resp_h, c.resp_p)
        for c in earlier
        if c.resp_p in ADMIN_PORTS and c.proto == "tcp" and _connected(c)
    }
    targets: dict[str, set[str]] = defaultdict(set)
    for (src, dst, _), _a in pairs.items():
        targets[src].add(dst)
    items = []
    for (src, dst, port), agg in pairs.items():
        name, technique = ADMIN_PORTS[port]
        items.append(
            {
                "source": _who(names, src),
                "target": _who(names, dst),
                "port": port,
                "protocol": name,
                "technique": technique,
                "new": have_earlier and (src, dst, port) not in seen_before,
                "source_external": _is_external(src),
                **agg.base(),
            }
        )
    items.sort(key=lambda i: (not i["new"], -len(targets[i["source"]["address"]]), -i["count"]))
    wide = sorted(
        ((s, len(t)) for s, t in targets.items() if len(t) >= FAN_OUT_AT), key=lambda x: -x[1]
    )
    fan_out = [{"source": _who(names, s), "targets": n} for s, n in wide]
    return {"pairs": items[:TOP], "total": len(items), "fan_out": fan_out}


def edge_exposure(
    rows: Iterable[Conversation], names: dict[str, tuple[str, str, str]], edge: set[str]
) -> dict[str, Any]:
    """Internal hosts that answered external sources, and what edge-type devices did."""
    inbound: dict[tuple[str, int], _Agg] = defaultdict(_Agg)
    edge_out: dict[tuple[str, str, int], _Agg] = defaultdict(_Agg)
    edge_mgmt: dict[tuple[str, str, int], _Agg] = defaultdict(_Agg)
    for c in rows:
        if not _connected(c):
            continue
        orig_ext, resp_ext = _is_external(c.orig_h), _is_external(c.resp_h)
        if orig_ext and not resp_ext:
            inbound[(c.resp_h, c.resp_p)].add(c, peer=c.orig_h)
        if c.orig_h in edge and resp_ext:
            edge_out[(c.orig_h, c.resp_h, c.resp_p)].add(c)
        if c.resp_h in edge and not orig_ext and c.resp_p in MGMT_PORTS:
            edge_mgmt[(c.orig_h, c.resp_h, c.resp_p)].add(c)
    exposed = [
        {
            "host": _who(names, host),
            "port": port,
            "external_sources": len(agg.peers),
            "edge_device": host in edge,
            **agg.base(),
        }
        for (host, port), agg in inbound.items()
    ]
    exposed.sort(key=lambda r: (-r["external_sources"], -r["count"]))
    outbound = [
        {"device": _who(names, d), "destination": dst, "port": p, **agg.base()}
        for (d, dst, p), agg in edge_out.items()
    ]
    outbound.sort(key=lambda r: -r["count"])
    management = [
        {"source": _who(names, s), "device": _who(names, d), "port": p, **agg.base()}
        for (s, d, p), agg in edge_mgmt.items()
    ]
    management.sort(key=lambda r: -r["count"])
    return {
        "edge_devices": len(edge),
        "exposed": exposed[:TOP],
        "edge_outbound": outbound[:TOP],
        "edge_management": management[:TOP],
    }


def periodicity(times: list[datetime]) -> dict[str, float] | None:
    """Median gap and how regular the gaps are, for at least PERIODIC_MIN_CONNECTIONS times."""
    if len(times) < PERIODIC_MIN_CONNECTIONS:
        return None
    times = sorted(times)
    if times[-1] - times[0] < PERIODIC_MIN_SPAN:
        return None
    gaps = [(b - a).total_seconds() for a, b in itertools.pairwise(times)]
    gaps = [g for g in gaps if g > 0]
    if len(gaps) < PERIODIC_MIN_CONNECTIONS - 1:
        return None
    mean = statistics.fmean(gaps)
    cv = statistics.pstdev(gaps) / mean if mean else 1.0
    return {"median_gap_seconds": statistics.median(gaps), "gap_cv": round(cv, 3)}


def rare_and_slow(
    rows: Iterable[Conversation], names: dict[str, tuple[str, str, str]]
) -> dict[str, Any]:
    """External destinations almost nobody contacts, and connections on a steady clock."""
    by_dest: dict[str, _Agg] = defaultdict(_Agg)
    by_flow: dict[tuple[str, str, int], _Agg] = defaultdict(_Agg)
    for c in rows:
        if _is_external(c.orig_h) or not _is_external(c.resp_h):
            continue
        by_dest[c.resp_h].add(c, peer=c.orig_h)
        if c.record_count == 1:
            by_flow[(c.orig_h, c.resp_h, c.resp_p)].add(c, keep_times=True)
    rare = [
        {
            "destination": dest,
            "sources": [_who(names, s) for s in sorted(agg.peers)],
            "ports": sorted(agg.ports),
            **agg.base(),
        }
        for dest, agg in by_dest.items()
        if len(agg.peers) <= RARE_MAX_SOURCES
    ]
    rare.sort(key=lambda r: (r["count"], r["first_seen"]))
    periodic = []
    for (src, dst, port), agg in by_flow.items():
        p = periodicity(agg.times)
        if p is None or p["gap_cv"] > PERIODIC_CV:
            continue
        periodic.append(
            {
                "source": _who(names, src),
                "destination": dst,
                "port": port,
                "regularity": round(1 - p["gap_cv"], 3),
                "bytes_per_connection": agg.bytes // max(agg.count, 1),
                "destination_sources": len(by_dest[dst].peers),
                **p,
                **agg.base(),
            }
        )
    periodic.sort(key=lambda r: (-r["regularity"], -r["count"]))
    return {
        "rare": rare[:TOP],
        "rare_total": len(rare),
        "periodic": periodic[:TOP],
        "periodic_total": len(periodic),
        "external_destinations": len(by_dest),
    }


# ATT&CK techniques the rules and views touch. IDs and names are from MITRE ATT&CK
# (Enterprise), (c) The MITRE Corporation, used under its terms of use. The tactic is the one
# this platform files the technique under; several techniques belong to more than one.
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1566.001": ("Spearphishing Attachment", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1204.002": ("Malicious File", "Execution"),
    "T1569.002": ("Service Execution", "Execution"),
    "T1053.005": ("Scheduled Task", "Execution"),
    "T1505.003": ("Web Shell", "Persistence"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1003.002": ("Security Account Manager", "Credential Access"),
    "T1003.003": ("NTDS", "Credential Access"),
    "T1003.006": ("DCSync", "Credential Access"),
    "T1558.003": ("Kerberoasting", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1021.002": ("SMB/Windows Admin Shares", "Lateral Movement"),
    "T1021.003": ("Distributed Component Object Model", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1021.005": ("VNC", "Lateral Movement"),
    "T1021.006": ("Windows Remote Management", "Lateral Movement"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1090": ("Proxy", "Command and Control"),
    "T1090.001": ("Internal Proxy", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    "T1029": ("Scheduled Transfer", "Exfiltration"),
}
TACTIC_ORDER = [
    "Initial Access", "Execution", "Persistence", "Defense Evasion", "Credential Access",
    "Lateral Movement", "Command and Control", "Exfiltration",
]  # fmt: skip

# What each hunting view helps look for. Views surface leads for an analyst; they are listed
# separately from rules, which match specific records.
VIEW_TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "admin": ("Admin protocol activity", tuple(sorted({t for _, t in ADMIN_PORTS.values()}))),
    "edge": ("Edge exposure", ("T1133", "T1190")),
    "rare": ("Rare destinations", ("T1071", "T1105")),
    "periodic": ("Slow periodic connections", ("T1071", "T1029")),
}

# Records each view reads, for "data in this workspace".
VIEW_NEEDS = "Zeek conn.log or flow records"


def coverage(
    rule_data: dict[str, bool],
    rule_hits: dict[str, int],
    have_conversations: bool,
    rules: dict[str, Rule] | None = None,
) -> list[dict[str, Any]]:
    """Per technique: which rules and views cover it and whether the data is there."""
    rows: dict[str, dict[str, Any]] = {}

    def row(tid: str) -> dict[str, Any]:
        name, tactic = TECHNIQUES.get(tid, (tid, "Other"))
        return rows.setdefault(
            tid,
            {"technique": tid, "name": name, "tactic": tactic, "rules": [], "views": []},
        )

    for rule in (rules or RULES).values():
        for tid in rule.techniques:
            row(tid)["rules"].append(
                {
                    "id": rule.id,
                    "title": rule.title,
                    "data_present": rule_data.get(rule.id, False),
                    "hits": rule_hits.get(rule.id, 0),
                }
            )
    for vid, (title, tids) in VIEW_TECHNIQUES.items():
        for tid in tids:
            row(tid)["views"].append(
                {"id": vid, "title": title, "data_present": have_conversations}
            )
    for r in rows.values():
        sources = r["rules"] + r["views"]
        if any(s["data_present"] for s in r["rules"]):
            r["state"] = "rule_with_data"
        elif any(s["data_present"] for s in r["views"]):
            r["state"] = "view_with_data"
        elif sources:
            r["state"] = "no_data"
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    return sorted(rows.values(), key=lambda r: (order.get(r["tactic"], 99), r["technique"]))
