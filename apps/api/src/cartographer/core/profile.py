"""What one device did in a baseline, which accounts were seen on it, and a network-wide summary
of a baseline.

"Accounts seen on a device" is read from records, not from logon sessions: Sysmon events logged
by the device's computer name with a user, and Kerberos requests sent from its addresses. That an
account was seen does not mean a person was signed in at the time.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.core.baseline import FACETS, GROUP_OF, HOST_FACETS
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    BaselineEntry,
    EndpointEvent,
    IdentifierKind,
    ProtocolEvent,
)

ENTRIES_PER_FACET = 50
ACCOUNTS_LIMIT = 200
# Built-in Windows accounts: shown, but marked, since they run on every host.
SYSTEM_ACCOUNTS = {
    "nt authority\\system", "nt authority\\local service", "nt authority\\network service",
    "system", "local service", "network service", "font driver host\\umfd-0",
    "window manager\\dwm-1",
}  # fmt: skip


@dataclass
class Identity:
    addresses: list[str]
    names: list[str]


@dataclass
class Account:
    account: str
    source: str  # "sysmon" or "kerberos"
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    system: bool
    evidence_ids: list[uuid.UUID] = field(default_factory=list)
    detail: str = ""


def identity(db: Session, asset: Asset) -> Identity:
    """The asset's current addresses and host names (lowercase; FQDNs also by their first label,
    since Sysmon may log either form). The asset's display name is a label, not a host name,
    so it is not used."""
    rows = db.execute(
        select(AssetIdentifier.kind, AssetIdentifier.value).where(
            AssetIdentifier.asset_id == asset.id, AssetIdentifier.valid_to.is_(None)
        )
    ).all()
    addresses = sorted({v for k, v in rows if k in (IdentifierKind.IPV4, IdentifierKind.IPV6)})
    names: set[str] = set()
    for kind, value in rows:
        if kind in (IdentifierKind.HOSTNAME, IdentifierKind.FQDN, IdentifierKind.NETBIOS):
            v = value.strip().lower()
            if v:
                names.add(v)
                names.add(v.split(".")[0])
    return Identity(addresses, sorted(names))


def _computer_match(names: list[str]) -> Any:
    computer = func.lower(EndpointEvent.computer)
    return or_(computer.in_(names), func.split_part(computer, ".", 1).in_(names))


def device_baseline(db: Session, baseline_id: uuid.UUID, ident: Identity) -> dict[str, Any]:
    """Entries of one baseline about this device: its addresses' facets, its processes that
    connected out, and the accounts that ran processes on it."""
    out: dict[str, Any] = {}

    def take(facet: str, *where: Any) -> None:
        base = select(BaselineEntry).where(
            BaselineEntry.baseline_id == baseline_id, BaselineEntry.facet == facet, *where
        )
        total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
        if not total:
            return
        rows = db.scalars(base.order_by(BaselineEntry.count.desc()).limit(ENTRIES_PER_FACET))
        out[facet] = {
            "total": total,
            "items": [
                {"subject": e.subject, "value": e.value, "count": e.count,
                 "first_seen": e.first_seen, "last_seen": e.last_seen}
                for e in rows
            ],
        }  # fmt: skip

    if ident.addresses:
        for facet in HOST_FACETS:
            take(facet, BaselineEntry.subject.in_(ident.addresses))
    if ident.names:
        subject = BaselineEntry.subject
        short = func.split_part(subject, ".", 1)
        take("process_port", or_(subject.in_(ident.names), short.in_(ident.names)))
        value = BaselineEntry.value
        take(
            "account_host",
            or_(value.in_(ident.names), func.split_part(value, ".", 1).in_(ident.names)),
        )
    return out


def accounts_seen(
    db: Session, ws: uuid.UUID, ident: Identity, start: datetime | None, end: datetime | None
) -> list[Account]:
    accounts: list[Account] = []
    if ident.names:
        user = func.lower(EndpointEvent.user_name)
        where = [EndpointEvent.workspace_id == ws, _computer_match(ident.names), user != ""]
        if start:
            where.append(EndpointEvent.ts >= start)
        if end:
            where.append(EndpointEvent.ts < end)
        rows = db.execute(
            select(
                user,
                func.count(),
                func.min(EndpointEvent.ts),
                func.max(EndpointEvent.ts),
                func.array_agg(func.distinct(EndpointEvent.evidence_id)),
                func.array_agg(func.distinct(EndpointEvent.kind)),
            )
            .where(*where)
            .group_by(user)
            .order_by(func.max(EndpointEvent.ts).desc())
            .limit(ACCOUNTS_LIMIT)
        ).all()
        for name, n, first, last, evidence, kinds in rows:
            accounts.append(
                Account(
                    account=name,
                    source="sysmon",
                    count=int(n),
                    first_seen=first,
                    last_seen=last,
                    system=name in SYSTEM_ACCOUNTS or name.endswith("$"),
                    evidence_ids=[e for e in evidence if e][:3],
                    detail=", ".join(sorted(str(k) for k in kinds if k)),
                )
            )
    if ident.addresses:
        client = func.lower(ProtocolEvent.detail["client"].astext)
        where = [
            ProtocolEvent.workspace_id == ws,
            ProtocolEvent.protocol == "kerberos",
            ProtocolEvent.orig_h.in_(ident.addresses),
            func.coalesce(client, "") != "",
        ]
        if start:
            where.append(ProtocolEvent.ts >= start)
        if end:
            where.append(ProtocolEvent.ts < end)
        rows = db.execute(
            select(
                client,
                func.count(),
                func.min(ProtocolEvent.ts),
                func.max(ProtocolEvent.ts),
                func.array_agg(func.distinct(ProtocolEvent.evidence_id)),
                func.count(func.distinct(ProtocolEvent.detail["service"].astext)),
            )
            .where(*where)
            .group_by(client)
            .order_by(func.max(ProtocolEvent.ts).desc())
            .limit(ACCOUNTS_LIMIT)
        ).all()
        for name, n, first, last, evidence, services in rows:
            accounts.append(
                Account(
                    account=name,
                    source="kerberos",
                    count=int(n),
                    first_seen=first,
                    last_seen=last,
                    system=name.split("@")[0].endswith("$"),
                    evidence_ids=[e for e in evidence if e][:3],
                    detail=f"{services} service{'s' if services != 1 else ''}",
                )
            )
    accounts.sort(key=lambda a: (a.system, -(a.last_seen.timestamp() if a.last_seen else 0)))
    return accounts


def network_summary(db: Session, baseline_id: uuid.UUID, top: int = 10) -> dict[str, Any]:
    """Per facet: how many entries and subjects, and the values the most subjects share."""
    out: dict[str, Any] = {}
    counts = db.execute(
        select(
            BaselineEntry.facet,
            func.count(),
            func.count(func.distinct(BaselineEntry.subject)),
        )
        .where(BaselineEntry.baseline_id == baseline_id)
        .group_by(BaselineEntry.facet)
    ).all()
    for facet, entries, subjects in counts:
        if facet not in FACETS or facet in GROUP_OF.values():
            continue
        rows = db.execute(
            select(
                BaselineEntry.value,
                func.count(func.distinct(BaselineEntry.subject)).label("subjects"),
                func.sum(BaselineEntry.count).label("total"),
            )
            .where(BaselineEntry.baseline_id == baseline_id, BaselineEntry.facet == facet)
            .group_by(BaselineEntry.value)
            .order_by(
                func.count(func.distinct(BaselineEntry.subject)).desc(),
                func.sum(BaselineEntry.count).desc(),
            )
            .limit(top)
        ).all()
        out[facet] = {
            "entries": int(entries),
            "subjects": int(subjects),
            "top": [{"value": v, "subjects": int(s), "count": int(t or 0)} for v, s, t in rows],
        }
    return out
