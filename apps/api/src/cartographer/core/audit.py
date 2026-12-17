"""Audit trail helpers. Every mutation goes through record()."""

import enum
import ipaddress
import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import inspect
from sqlalchemy.orm import Session

from cartographer.core.models import AuditEvent, Base

# Never copied into audit records.
_REDACTED_COLUMNS = {"password_hash", "token_hash", "csrf_token"}


def _plain(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, enum.Enum):
        return value.value
    # CIDR and INET columns load as ipaddress objects, which JSON cannot hold.
    if isinstance(
        value,
        ipaddress.IPv4Network
        | ipaddress.IPv6Network
        | ipaddress.IPv4Address
        | ipaddress.IPv6Address
        | ipaddress.IPv4Interface
        | ipaddress.IPv6Interface,
    ):
        return str(value)
    if isinstance(value, list):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return value


def snapshot(obj: Base, exclude: frozenset[str] | set[str] = frozenset()) -> dict[str, Any]:
    """Column values for an audit record. ``exclude`` leaves out bulky columns."""
    mapper = inspect(obj.__class__)
    return {
        col.key: _plain(getattr(obj, col.key))
        for col in mapper.column_attrs
        if col.key not in _REDACTED_COLUMNS and col.key not in exclude
    }


def record(
    session: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None,
    actor_name: str = "",
    workspace_id: uuid.UUID | None = None,
    object_type: str = "",
    object_id: uuid.UUID | None = None,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
    outcome: str = "success",
    correlation_id: str = "",
) -> None:
    session.add(
        AuditEvent(
            user_id=actor_id,
            username=actor_name,
            workspace_id=workspace_id,
            action=action,
            object_type=object_type,
            object_id=object_id,
            prior=prior,
            new=new,
            outcome=outcome,
            correlation_id=correlation_id,
        )
    )
