"""Living-off-the-land detections and Sysmon process chains."""

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import (
    DetectionHitOut,
    DetectionPage,
    DetectionRuleOut,
    EndpointEventOut,
    ProcessTree,
)
from cartographer.core import detections
from cartographer.core.models import EndpointEvent, ProtocolEvent

router = APIRouter(tags=["detections"])

MAX_WINDOW = timedelta(days=92)

# What each rule reads, to tell analysts whether the workspace has that data at all.
_NEEDS_ENDPOINT = {
    "lolbin_network": ["network_connect"],
    "lolbin_command": ["process_create"],
    "office_child_shell": ["process_create"],
    "server_child_shell": ["process_create"],
    "lsass_access": ["process_access"],
    "credential_store_copy": ["process_create", "file_create"],
    "port_proxy": ["process_create", "registry_set"],
    "ssh_tunnel": ["process_create"],
}
_NEEDS_PROTOCOL = {"dcsync": "dce_rpc", "kerberoasting": "kerberos", "remote_service": "dce_rpc"}


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def rule_data_present(db: Session, ws: uuid.UUID) -> dict[str, bool]:
    """Whether the workspace holds the kind of record each rule reads."""
    kinds = set(
        db.scalars(select(EndpointEvent.kind).where(EndpointEvent.workspace_id == ws).distinct())
    )
    protocols = {
        p
        for p in set(_NEEDS_PROTOCOL.values())
        if db.scalar(
            select(exists().where(ProtocolEvent.workspace_id == ws, ProtocolEvent.protocol == p))
        )
    }
    out = {}
    for rule in detections.rules_for(db, ws, include_disabled=True).values():
        if rule.source == "sigma":
            out[rule.id] = any(k in kinds for k in rule.kinds)
        elif rule.id in _NEEDS_PROTOCOL:
            out[rule.id] = _NEEDS_PROTOCOL[rule.id] in protocols
        else:
            out[rule.id] = any(k in kinds for k in _NEEDS_ENDPOINT.get(rule.id, []))
    return out


@router.get("/workspaces/{workspace_id}/detections/rules", response_model=list[DetectionRuleOut])
def list_rules(access: CanRead, db: Db) -> list[DetectionRuleOut]:
    present = rule_data_present(db, access.id)
    enabled = detections.rules_for(db, access.id)
    return [
        DetectionRuleOut(
            id=rule.id,
            title=rule.title,
            techniques=list(rule.techniques),
            level=rule.level,
            needs=rule.needs,
            description=rule.description,
            data_present=present[rule.id],
            source=rule.source,
            enabled=rule.id in enabled,
        )
        for rule in detections.rules_for(db, access.id, include_disabled=True).values()
    ]


@router.get("/workspaces/{workspace_id}/detections", response_model=DetectionPage)
def run_detections(
    start: datetime,
    end: datetime,
    access: CanRead,
    db: Db,
    rule: Annotated[list[str] | None, Query()] = None,
    level: Annotated[str | None, Query(pattern="^(low|medium|high)$")] = None,
    subject: Annotated[str | None, Query(max_length=300)] = None,
    include_suppressed: bool = False,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> DetectionPage:
    """Records in [start, end) that match the detection rules."""
    start, end = _utc(start), _utc(end)
    if start >= end:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The start time must be before the end time."
        )
    if end - start > MAX_WINDOW:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "A window can be at most 92 days."
        )
    known = detections.rules_for(db, access.id, include_disabled=True)
    for r in rule or []:
        if r not in known:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown rule {r!r}.")
    hits, info = detections.run(db, access.id, start, end, rule or None)
    suppressed = sum(1 for h in hits if h.suppressed_by is not None)
    if not include_suppressed:
        hits = [h for h in hits if h.suppressed_by is None]
    if level:
        hits = [h for h in hits if h.level == level]
    if subject:
        hits = [h for h in hits if h.subject.lower() == subject.lower()]
    by_rule = dict(Counter(h.rule for h in hits))
    items = [
        DetectionHitOut(
            rule=h.rule,
            title=h.title,
            techniques=h.techniques,
            rule_source=known[h.rule].source,
            ts=h.ts,
            last_ts=h.last_ts,
            subject=h.subject,
            summary=h.summary,
            level=h.level,
            evidence_id=h.evidence_id,
            record_kind=h.record_kind,
            record_id=h.record_id,
            computer=h.computer,
            address=h.address,
            image=h.image,
            command_line=h.command_line,
            parent_image=h.parent_image,
            parent_command_line=h.parent_command_line,
            user_name=h.user_name,
            process_guid=h.process_guid,
            count=h.count,
            related=h.related,
            suppressed_by=h.suppressed_by,
        )
        for h in hits[offset : offset + limit]
    ]
    return DetectionPage(
        start=start,
        end=end,
        items=items,
        total=len(hits),
        offset=offset,
        limit=limit,
        suppressed=suppressed,
        by_rule=by_rule,
        truncated_rules=info["truncated_rules"],
        failed_rules=info["failed_rules"],
    )


@router.get("/workspaces/{workspace_id}/traffic/process-tree", response_model=ProcessTree)
def process_tree(
    access: CanRead,
    db: Db,
    process_guid: Annotated[str, Query(min_length=1, max_length=64)],
) -> ProcessTree:
    """A Sysmon process with its ancestors, children and activity, from collected events."""
    tree = detections.process_tree(db, access.id, process_guid)

    def out(e: EndpointEvent) -> EndpointEventOut:
        return EndpointEventOut.model_validate(e)

    return ProcessTree(
        process=out(tree["process"]) if tree["process"] else None,
        ancestors=[out(e) for e in tree["ancestors"]],
        missing_parent=tree["missing_parent"],
        children=[out(e) for e in tree["children"]],
        activity=[out(e) for e in tree["activity"]],
    )
