"""Validation and normalization of asset identifiers."""

import ipaddress
import re

from cartographer.core.models import IdentifierKind

_MAC = re.compile(r"^[0-9a-f]{12}$")
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NETBIOS = re.compile(r"^[A-Z0-9!@#$%^&()\-_'{}.~ ]{1,15}$")


class IdentifierError(ValueError):
    pass


def normalize(kind: IdentifierKind, raw: str) -> str:
    value = raw.strip()
    if not value:
        raise IdentifierError("Identifier value is empty.")
    match kind:
        case IdentifierKind.IPV4:
            try:
                return str(ipaddress.IPv4Address(value))
            except ValueError as exc:
                raise IdentifierError(f"Not a valid IPv4 address: {value}") from exc
        case IdentifierKind.IPV6:
            try:
                return str(ipaddress.IPv6Address(value))
            except ValueError as exc:
                raise IdentifierError(f"Not a valid IPv6 address: {value}") from exc
        case IdentifierKind.MAC:
            digits = re.sub(r"[^0-9a-fA-F]", "", value).lower()
            if not _MAC.match(digits) or re.sub(r"[0-9a-fA-F:.\-]", "", value):
                raise IdentifierError(f"Not a valid MAC address: {value}")
            return ":".join(digits[i : i + 2] for i in range(0, 12, 2))
        case IdentifierKind.HOSTNAME:
            lowered = value.lower()
            if not _HOST_LABEL.match(lowered):
                raise IdentifierError(f"Not a valid hostname (single label): {value}")
            return lowered
        case IdentifierKind.FQDN:
            lowered = value.lower().rstrip(".")
            labels = lowered.split(".")
            if (
                len(lowered) > 253
                or len(labels) < 2
                or not all(_HOST_LABEL.match(x) for x in labels)
            ):
                raise IdentifierError(f"Not a valid fully qualified domain name: {value}")
            return lowered
        case IdentifierKind.NETBIOS:
            upper = value.upper()
            if not _NETBIOS.match(upper):
                raise IdentifierError(f"Not a valid NetBIOS name: {value}")
            return upper
        case _:
            if len(value) > 300:
                raise IdentifierError("Identifier is longer than 300 characters.")
            return value


def detect_ip_kind(value: str) -> IdentifierKind:
    """IPv4 or IPv6 for an address string; raises IdentifierError otherwise."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise IdentifierError(f"Not a valid IP address: {value}") from exc
    return IdentifierKind.IPV4 if addr.version == 4 else IdentifierKind.IPV6
