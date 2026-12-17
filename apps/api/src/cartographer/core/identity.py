"""Identity view (ADR 0026): which accounts touched which hosts, and which could.

Observed access comes from stored records in a window: Sysmon process starts (an account ran a
process on a computer), Zeek Kerberos requests (an account asked for tickets from an address, and
for a service on a host) and sessions a BloodHound collector saw. Potential access comes from
BloodHound collector files: local admin, remote desktop, PowerShell remoting and DCOM rights,
directly or through group membership. The two are kept apart in every row.

Names are joined into one identity by a key of short domain and user name. Sysmon writes
``CORP\\alice``; Kerberos and BloodHound write ``alice@CORP.TEST``. Joining those assumes the
NetBIOS domain is the first label of the DNS realm, which is usual but not guaranteed, so that
join is reported as inferred.
"""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.core import graph
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    EndpointEvent,
    IdentifierKind,
    IdentityEdge,
    IdentityObject,
    ProtocolEvent,
)

MAX_IDENTITIES = 500
MAX_GROUP_DEPTH = 10
RIGHTS = ("AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM")
RIGHT_TEXT = {
    "AdminTo": "local administrator",
    "CanRDP": "may log on by remote desktop",
    "CanPSRemote": "may use PowerShell remoting",
    "ExecuteDCOM": "may run code through DCOM",
}
SKIP_DOMAINS = {"nt authority", "window manager", "font driver host", "nt service"}
SKIP_USERS = {"system", "local service", "network service", "anonymous logon", "krbtgt"}


@dataclass
class Access:
    kind: str
    basis: str  # observed | potential
    source: str  # sysmon | kerberos | bloodhound
    detail: str
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    via: str = ""
    evidence_ids: list[uuid.UUID] = field(default_factory=list)


@dataclass
class HostAccess:
    host: str
    asset_id: uuid.UUID | None
    asset_name: str
    access: list[Access] = field(default_factory=list)


@dataclass
class Identity:
    key: str
    user: str
    domain: str
    names: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    sid: str = ""
    enabled: bool | None = None
    admin_count: bool | None = None
    groups: list[str] = field(default_factory=list)
    hosts: dict[str, HostAccess] = field(default_factory=dict)

    def host(self, name: str) -> HostAccess:
        return self.hosts.setdefault(name, HostAccess(name, None, ""))


def split_name(raw: str) -> tuple[str, str, str] | None:
    """(user, short domain, naming system) for an account name, or None for names that are
    not people or service accounts worth showing."""
    name = raw.strip().lower()
    if not name or name.endswith("$"):
        return None
    if "\\" in name:
        domain, user = name.split("\\", 1)
        system = "netbios"
    elif "@" in name or "/" in name:
        sep = "@" if "@" in name else "/"
        user, realm = name.split(sep, 1)
        domain = realm.split(".")[0]
        system = "dns"
    else:
        user, domain, system = name, "", "none"
    user = user.strip()
    if not user or user.endswith("$") or domain in SKIP_DOMAINS or user in SKIP_USERS:
        return None
    return user, domain, system


def _assets_by_ip(db: Session, ws: uuid.UUID, ips: set[str]) -> dict[str, uuid.UUID]:
    if not ips:
        return {}
    rows = db.execute(
        select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
            AssetIdentifier.workspace_id == ws,
            AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
            AssetIdentifier.valid_to.is_(None),
            AssetIdentifier.value.in_(ips),
        )
    ).all()
    owners: dict[str, set[uuid.UUID]] = defaultdict(set)
    for value, asset_id in rows:
        owners[value].add(asset_id)
    return {ip: next(iter(a)) for ip, a in owners.items() if len(a) == 1}


def _host_rows(i: Identity) -> list[dict[str, Any]]:
    """One row per asset (names that resolve to the same asset are merged) or per unresolved
    host name or address. Repeated directory rows from re-imported files are merged too."""
    groups: dict[str, list[HostAccess]] = defaultdict(list)
    for h in i.hosts.values():
        groups[str(h.asset_id) if h.asset_id else h.host].append(h)
    rows = []
    for members in groups.values():
        access: list[Access] = []
        potential: dict[tuple[str, str], Access] = {}
        for h in members:
            for a in h.access:
                if a.basis == "potential":
                    if (a.kind, a.via) in potential:
                        seen = potential[(a.kind, a.via)].evidence_ids
                        seen.extend(e for e in a.evidence_ids if e not in seen)
                        continue
                    potential[(a.kind, a.via)] = a
                access.append(a)
        first = members[0]
        rows.append(
            {
                "host": ", ".join(sorted({m.host.removeprefix("ip:") for m in members})),
                "is_address": all(m.host.startswith("ip:") for m in members),
                "asset_id": first.asset_id,
                "asset_name": first.asset_name,
                "observed": any(a.basis == "observed" for a in access),
                "potential": any(a.basis == "potential" for a in access),
                "access": [a.__dict__ for a in access],
            }
        )
    return sorted(rows, key=lambda r: (r["asset_name"] or r["host"]).lower())


def compute(db: Session, ws: uuid.UUID, start: datetime, end: datetime) -> dict[str, Any]:
    people: dict[str, Identity] = {}
    systems: dict[str, set[str]] = defaultdict(set)

    def ident(raw: str, source: str) -> Identity | None:
        parts = split_name(raw)
        if parts is None:
            return None
        user, domain, system = parts
        key = f"{domain}\\{user}" if domain else user
        i = people.setdefault(key, Identity(key, user, domain))
        i.names[raw.strip()].add(source)
        systems[key].add(system)
        return i

    # Sysmon: an account ran processes on a computer.
    user = EndpointEvent.user_name
    rows = db.execute(
        select(
            user,
            func.lower(EndpointEvent.computer),
            func.count(),
            func.min(EndpointEvent.ts),
            func.max(EndpointEvent.ts),
            func.array_agg(func.distinct(EndpointEvent.evidence_id)),
        )
        .where(
            EndpointEvent.workspace_id == ws,
            EndpointEvent.ts >= start,
            EndpointEvent.ts < end,
            user != "",
            EndpointEvent.computer != "",
        )
        .group_by(user, func.lower(EndpointEvent.computer))
    ).all()
    for raw, computer, n, first, last, ev in rows:
        i = ident(raw, "sysmon")
        if i is None:
            continue
        i.host(computer).access.append(
            Access("ran_processes", "observed", "sysmon", "ran processes", int(n), first, last,
                   evidence_ids=list(ev)[:10])
        )  # fmt: skip

    # Kerberos: an account requested tickets from an address, for a service on a host.
    client = ProtocolEvent.detail["client"].astext
    service = func.lower(ProtocolEvent.detail["service"].astext)
    krows = db.execute(
        select(
            client,
            ProtocolEvent.orig_h,
            service,
            func.count(),
            func.min(ProtocolEvent.ts),
            func.max(ProtocolEvent.ts),
            func.array_agg(func.distinct(ProtocolEvent.evidence_id)),
        )
        .where(
            ProtocolEvent.workspace_id == ws,
            ProtocolEvent.protocol == "kerberos",
            ProtocolEvent.ts >= start,
            ProtocolEvent.ts < end,
            func.coalesce(client, "") != "",
        )
        .group_by(client, ProtocolEvent.orig_h, service)
    ).all()
    ip_owner = _assets_by_ip(db, ws, {r[1] for r in krows if r[1]})
    for raw, orig, svc, n, first, last, ev in krows:
        i = ident(raw, "kerberos")
        if i is None:
            continue
        if orig:
            i.host(f"ip:{orig}").access.append(
                Access("kerberos_from", "observed", "kerberos", f"requested tickets from {orig}",
                       int(n), first, last, evidence_ids=list(ev)[:10])
            )  # fmt: skip
            if orig in ip_owner:
                i.hosts[f"ip:{orig}"].asset_id = ip_owner[orig]
        target = (svc or "").split("/", 1)
        if len(target) == 2 and target[0] not in ("krbtgt", "kadmin") and target[1]:
            host = target[1].split(":")[0].split("@")[0]
            i.host(host).access.append(
                Access("kerberos_service", "observed", "kerberos",
                       f"requested a {target[0]} service ticket", int(n), first, last,
                       evidence_ids=list(ev)[:10])
            )  # fmt: skip

    # BloodHound: potential access through rights, directly or through groups, and sessions.
    objects = {
        o.sid: o
        for o in db.scalars(select(IdentityObject).where(IdentityObject.workspace_id == ws))
    }
    edges = list(db.scalars(select(IdentityEdge).where(IdentityEdge.workspace_id == ws)))
    member_of: dict[str, set[str]] = defaultdict(set)
    rights_by_source: dict[str, list[IdentityEdge]] = defaultdict(list)
    sessions_by_user: dict[str, list[IdentityEdge]] = defaultdict(list)
    for e in edges:
        if e.kind == "MemberOf":
            member_of[e.source_sid].add(e.target_sid)
        elif e.kind in RIGHTS:
            rights_by_source[e.source_sid].append(e)
        elif e.kind == "HasSession":
            sessions_by_user[e.target_sid].append(e)

    def groups_of(sid: str) -> dict[str, str]:
        """Group SID -> the group it was reached through (itself for direct membership)."""
        out: dict[str, str] = {}
        frontier = [(g, g) for g in member_of.get(sid, ())]
        for _ in range(MAX_GROUP_DEPTH):
            nxt: list[tuple[str, str]] = []
            for g, via in frontier:
                if g in out:
                    continue
                out[g] = via
                nxt.extend((p, via) for p in member_of.get(g, ()))
            frontier = nxt
        return out

    def label(sid: str) -> str:
        o = objects.get(sid)
        return o.name if o else sid

    for o in objects.values():
        if o.object_type != "user":
            continue
        raw = o.name if "@" in o.name or not (o.sam and o.domain) else f"{o.sam}@{o.domain}"
        i = ident(raw, "bloodhound")
        if i is None:
            continue
        i.sid, i.enabled, i.admin_count = o.sid, o.enabled, o.admin_count
        groups = groups_of(o.sid)
        i.groups = sorted(label(g) for g in groups)
        reach = [(o.sid, "")] + [
            (g, label(g) + (f" (member through {label(first)})" if first != g else ""))
            for g, first in groups.items()
        ]
        for src, via in reach:
            for e in rights_by_source.get(src, ()):
                computer = label(e.target_sid).lower()
                i.host(computer).access.append(
                    Access(e.kind, "potential", "bloodhound", RIGHT_TEXT[e.kind],
                           via=via, evidence_ids=[e.evidence_id])
                )  # fmt: skip
        for e in sessions_by_user.get(o.sid, ()):
            computer = label(e.source_sid).lower()
            i.host(computer).access.append(
                Access("session", "observed", "bloodhound", "session seen by the collector",
                       evidence_ids=[e.evidence_id])
            )  # fmt: skip

    # Resolve host names to assets.
    names = {h for i in people.values() for h in i.hosts if not h.startswith("ip:")}
    resolved = graph._Builder(db, ws, graph.Node("identity:", "account", "")).assets_for_hosts(
        names
    )
    asset_ids = set(resolved.values()) | {
        h.asset_id for i in people.values() for h in i.hosts.values() if h.asset_id
    }
    asset_names = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    for i in people.values():
        for name, h in i.hosts.items():
            if h.asset_id is None and name in resolved:
                h.asset_id = resolved[name]
            if h.asset_id is not None:
                h.asset_name = asset_names.get(h.asset_id, "")

    def score(i: Identity) -> tuple[int, int, str]:
        observed = sum(1 for h in i.hosts.values() if any(a.basis == "observed" for a in h.access))
        potential = sum(
            1 for h in i.hosts.values() if any(a.basis == "potential" for a in h.access)
        )
        return (-observed, -potential, i.key)

    ranked = sorted(people.values(), key=score)
    out = []
    for i in ranked[:MAX_IDENTITIES]:
        joined = len(systems[i.key] - {"none"}) > 1
        notes = []
        if joined:
            notes.append(
                f"Names from Sysmon ({i.domain.upper()}\\...) and Kerberos or BloodHound "
                f"(...@{i.domain.upper()}.*) are joined because the realm starts with the "
                "NetBIOS domain. That is usual but not certain."
            )
        out.append(
            {
                "key": i.key,
                "user": i.user,
                "domain": i.domain,
                "names": [{"name": n, "sources": sorted(s)} for n, s in sorted(i.names.items())],
                "join": "inferred" if joined else "same_name",
                "notes": notes,
                "sid": i.sid,
                "enabled": i.enabled,
                "admin_count": i.admin_count,
                "groups": i.groups[:100],
                "hosts": _host_rows(i)[:200],
            }
        )
    return {
        "start": start,
        "end": end,
        "identities": out,
        "total": len(people),
        "directory": {
            "objects": len(objects),
            "users": sum(1 for o in objects.values() if o.object_type == "user"),
            "computers": sum(1 for o in objects.values() if o.object_type == "computer"),
            "groups": sum(1 for o in objects.values() if o.object_type == "group"),
            "edges": len(edges),
        },
    }
