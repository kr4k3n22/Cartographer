"""Indicator normalization and deterministic matching against stored records.

Matching is exact or bounded substring comparison on normalized fields, run as parameterized
queries. Indicator values are data: a YARA or Sigma reference is stored as text and never run.
A match means a stored record contains the value; it does not mean a compromise happened.
"""

import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from cartographer.core.models import Conversation, EndpointEvent, ProtocolEvent

HEX = {"md5": 32, "sha1": 40, "sha256": 64, "certificate_sha1": 40}
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")
# Types matched against stored records; the rest are kept for reference and export only.
MATCHABLE = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "filename",
    "file_path",
    "registry_key",
    "account",
}
MAX_MATCHES = 200


class IndicatorError(ValueError):
    pass


def normalize(kind: str, value: str) -> str:
    """The canonical form of an indicator value, or IndicatorError if it is not valid."""
    v = value.strip()
    if not v:
        raise IndicatorError("The indicator value is empty.")
    if len(v) > 2000:
        raise IndicatorError("Value is longer than 2,000 characters.")
    if kind in ("ipv4", "ipv6"):
        # Defanged forms are common in reports: 10[.]0[.]0[.]1
        v = v.replace("[.]", ".").replace("[:]", ":")
        try:
            ip = ipaddress.ip_address(v)
        except ValueError as e:
            raise IndicatorError(f"Not an IP address: {value}") from e
        if (kind == "ipv4") != (ip.version == 4):
            raise IndicatorError(f"Not an {kind.upper()} address: {value}")
        return str(ip)
    if kind == "domain":
        v = v.lower().replace("[.]", ".").rstrip(".")
        if not DOMAIN.match(v):
            raise IndicatorError(f"Not a domain name: {value}")
        return v
    if kind == "email":
        v = v.lower().replace("[@]", "@").replace("[.]", ".")
        if not EMAIL.match(v):
            raise IndicatorError(f"Not an email address: {value}")
        return v
    if kind in HEX:
        v = v.lower().replace(":", "")
        if len(v) != HEX[kind] or not re.fullmatch(r"[0-9a-f]+", v):
            raise IndicatorError(f"Not a {kind.upper()} value ({HEX[kind]} hex characters).")
        return v
    if kind == "url":
        v = v.replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")
        m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]+)(.*)$", v)
        if not m:
            raise IndicatorError(f"Not a URL: {value}")
        return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}"
    return v


def _like(v: str) -> str:
    return "%" + v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@dataclass
class Occurrence:
    record_type: str
    record_id: uuid.UUID
    evidence_id: uuid.UUID
    ts: datetime
    field: str
    summary: str


def _url_host(v: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#:]+)", v)
    return m.group(1) if m else ""


def matches(
    db: Session, workspace_id: uuid.UUID, kind: str, value: str, limit: int = MAX_MATCHES
) -> tuple[list[Occurrence], int]:
    """Stored records containing the indicator, newest first, and the total count."""
    if kind not in MATCHABLE:
        return [], 0
    out: list[Occurrence] = []
    total = 0

    def run(model: Any, cond: Any, rtype: str, field: str, summary: Any) -> None:
        nonlocal total
        where = (model.workspace_id == workspace_id) & cond
        total += db.scalar(select(func.count()).select_from(model).where(where)) or 0
        if len(out) >= limit:
            return
        for row in db.execute(
            select(model.id, model.evidence_id, model.ts, summary)
            .where(where)
            .order_by(model.ts.desc())
            .limit(limit - len(out))
        ):
            out.append(Occurrence(rtype, row[0], row[1], row[2], field, str(row[3] or "")[:300]))

    conv_summary = func.concat(
        Conversation.orig_h,
        " -> ",
        Conversation.resp_h,
        ":",
        Conversation.resp_p,
        "/",
        Conversation.proto,
    )
    if kind in ("ipv4", "ipv6"):
        run(
            Conversation,
            or_(Conversation.orig_h == value, Conversation.resp_h == value),
            "connection",
            "address",
            conv_summary,
        )
        run(
            ProtocolEvent,
            or_(ProtocolEvent.orig_h == value, ProtocolEvent.resp_h == value),
            "protocol_event",
            "address",
            ProtocolEvent.summary,
        )
        run(
            EndpointEvent,
            or_(EndpointEvent.orig_h == value, EndpointEvent.resp_h == value),
            "endpoint_event",
            "address",
            EndpointEvent.image,
        )
    elif kind in ("domain", "url"):
        host = value if kind == "domain" else _url_host(value)
        names = [
            func.lower(ProtocolEvent.detail["query"].astext),
            func.lower(ProtocolEvent.detail["host"].astext),
            func.lower(ProtocolEvent.detail["server_name"].astext),
        ]
        if kind == "domain":
            # The domain itself or any subdomain of it.
            cond = or_(*[or_(n == host, n.like("%." + host.replace("_", "\\_"))) for n in names])
        else:
            cond = or_(*[n == host for n in names])
        run(ProtocolEvent, cond, "protocol_event", "name", ProtocolEvent.summary)
        q = func.lower(EndpointEvent.extra["query"].astext)
        run(
            EndpointEvent,
            or_(q == host, q.like("%." + host.replace("_", "\\_")))
            if kind == "domain"
            else q == host,
            "endpoint_event",
            "dns query",
            EndpointEvent.image,
        )
        if kind == "url":
            run(
                EndpointEvent,
                EndpointEvent.command_line.ilike(_like(value)),
                "endpoint_event",
                "command line",
                EndpointEvent.command_line,
            )
    elif kind in ("md5", "sha1", "sha256"):
        run(
            EndpointEvent,
            EndpointEvent.hashes.ilike(_like(value)),
            "endpoint_event",
            "hashes",
            EndpointEvent.image,
        )
    elif kind in ("filename", "file_path", "registry_key"):
        field = EndpointEvent.target if kind == "registry_key" else EndpointEvent.image
        cond = or_(
            EndpointEvent.image.ilike(_like(value)),
            EndpointEvent.target.ilike(_like(value)),
            EndpointEvent.command_line.ilike(_like(value)),
        )
        if kind == "registry_key":
            cond = EndpointEvent.target.ilike(_like(value))
        run(EndpointEvent, cond, "endpoint_event", kind.replace("_", " "), field)
    elif kind == "account":
        run(
            EndpointEvent,
            func.lower(EndpointEvent.user_name) == value.lower(),
            "endpoint_event",
            "user",
            EndpointEvent.image,
        )
    out.sort(key=lambda o: o.ts, reverse=True)
    return out[:limit], total
