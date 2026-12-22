"""Hunting views: admin protocol activity, edge exposure, rare and periodic destinations, and
ATT&CK coverage. Read-only; every row links to the evidence it came from."""

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanRead, Db
from cartographer.api.routes_detections import rule_data_present
from cartographer.api.schemas import AdminActivity, Coverage, EdgeExposure, RareAndSlow
from cartographer.core import detections, hunting
from cartographer.core.models import Conversation

router = APIRouter(tags=["hunting"])

DEFAULT_WINDOW = timedelta(days=7)
MAX_WINDOW = timedelta(days=92)
ATTRIBUTION = (
    "Technique IDs and names from MITRE ATT&CK, (c) The MITRE Corporation. "
    "Coverage means a rule or view looks for the technique, not that it would catch it."
)


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def window(
    db: Session, ws: uuid.UUID, start: datetime | None, end: datetime | None
) -> tuple[datetime, datetime]:
    """The requested window, or the week up to the newest stored connection."""
    if end is None:
        latest = db.scalar(select(func.max(Conversation.ts)).where(Conversation.workspace_id == ws))
        end = (latest + timedelta(seconds=1)) if latest else datetime.now(UTC)
    end = _utc(end)
    start = _utc(start) if start is not None else end - DEFAULT_WINDOW
    if start >= end:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The start time must be before the end time."
        )
    if end - start > MAX_WINDOW:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "A window can be at most 92 days."
        )
    return start, end


def compute(
    db: Session, ws: uuid.UUID, view: str, start: datetime, end: datetime
) -> dict[str, Any]:
    """The data behind one hunting view, as plain values. ``periodic`` is part of ``rare``."""
    if view == "admin":
        earlier_start = start - (end - start)
        admin = Conversation.resp_p.in_(list(hunting.ADMIN_PORTS))
        rows, truncated = hunting.conversations(db, ws, start, end, admin)
        earlier, _ = hunting.conversations(db, ws, earlier_start, start, admin)
        names, _edge = hunting.asset_names(db, ws)
        return {
            "start": start,
            "end": end,
            "records": len(rows),
            "truncated": truncated,
            "earlier_start": earlier_start,
            "earlier_records": len(earlier),
            "fan_out_at": hunting.FAN_OUT_AT,
            **hunting.admin_activity(rows, earlier, names, have_earlier=bool(earlier)),
        }
    if view == "edge":
        rows, truncated = hunting.conversations(db, ws, start, end)
        names, edge = hunting.asset_names(db, ws)
        return {
            "start": start,
            "end": end,
            "records": len(rows),
            "truncated": truncated,
            **hunting.edge_exposure(rows, names, edge),
        }
    if view in ("rare", "periodic"):
        rows, truncated = hunting.conversations(db, ws, start, end)
        names, _edge = hunting.asset_names(db, ws)
        return {
            "start": start,
            "end": end,
            "records": len(rows),
            "truncated": truncated,
            "min_connections": hunting.PERIODIC_MIN_CONNECTIONS,
            "min_span_hours": hunting.PERIODIC_MIN_SPAN.total_seconds() / 3600,
            "max_gap_cv": hunting.PERIODIC_CV,
            **hunting.rare_and_slow(rows, names),
        }
    if view == "coverage":
        hits, info = detections.run(db, ws, start, end, None)
        counts = Counter(h.rule for h in hits if h.suppressed_by is None)
        have_conversations = (
            db.scalar(select(Conversation.id).where(Conversation.workspace_id == ws).limit(1))
            is not None
        )
        rows_ = hunting.coverage(
            rule_data_present(db, ws), dict(counts), have_conversations, info["rules"]
        )
        return {"start": start, "end": end, "techniques": rows_, "attribution": ATTRIBUTION}
    raise ValueError(view)


@router.get("/workspaces/{workspace_id}/hunting/admin", response_model=AdminActivity)
def admin_activity(
    access: CanRead, db: Db, start: datetime | None = None, end: datetime | None = None
) -> AdminActivity:
    """Administrative protocol use between hosts. A pair is new when it did not occur in the
    window of the same length just before this one."""
    start, end = window(db, access.id, start, end)
    return AdminActivity.model_validate(compute(db, access.id, "admin", start, end))


@router.get("/workspaces/{workspace_id}/hunting/edge", response_model=EdgeExposure)
def edge_exposure(
    access: CanRead, db: Db, start: datetime | None = None, end: datetime | None = None
) -> EdgeExposure:
    """Hosts that answered connections from outside, and the traffic of edge-type devices
    (routers, firewalls, VPN concentrators, load balancers, proxies, security appliances)."""
    start, end = window(db, access.id, start, end)
    return EdgeExposure.model_validate(compute(db, access.id, "edge", start, end))


@router.get("/workspaces/{workspace_id}/hunting/rare", response_model=RareAndSlow)
def rare_and_slow(
    access: CanRead, db: Db, start: datetime | None = None, end: datetime | None = None
) -> RareAndSlow:
    """External destinations contacted by a single internal host, and connections that
    repeat at steady intervals."""
    start, end = window(db, access.id, start, end)
    return RareAndSlow.model_validate(compute(db, access.id, "rare", start, end))


@router.get("/workspaces/{workspace_id}/hunting/coverage", response_model=Coverage)
def coverage(
    access: CanRead, db: Db, start: datetime | None = None, end: datetime | None = None
) -> Coverage:
    """ATT&CK techniques the detection rules and hunting views look for, whether this
    workspace holds the records they need, and rule matches in the window."""
    start, end = window(db, access.id, start, end)
    return Coverage.model_validate(compute(db, access.id, "coverage", start, end))
