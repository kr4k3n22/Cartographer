"""Evidence parsers. Each turns one stored file into host and service observations.

Parsers treat their input as hostile: XML is parsed with entity expansion and DTDs disabled,
every string is length-capped, and counts are bounded. A parser never writes to the model
directly; it returns observations for an analyst to review.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class ParseError(Exception):
    """The file is not valid input for this parser. The job fails with this message."""


@dataclass
class ParsedService:
    protocol: str
    port: int
    state: str
    service_name: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    method: str = ""


@dataclass
class ParsedHost:
    label: str
    observed_at: datetime | None
    # Identifiers as (kind, value) with kind one of ipv4, ipv6, mac, hostname, fqdn.
    identifiers: list[tuple[str, str]]
    data: dict[str, Any]
    services: list[ParsedService] = field(default_factory=list)


@dataclass
class ParseResult:
    hosts: list[ParsedHost]
    stats: dict[str, Any]
    warnings: list[str]


def cap(value: str | None, limit: int) -> str:
    return (value or "").strip()[:limit]
