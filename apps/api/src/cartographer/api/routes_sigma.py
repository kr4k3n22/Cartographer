"""Sigma rules written by analysts (ADR 0025): validate, test, save, enable and remove.

Saved rules run with the built-in detections wherever those run: the Detections page, the
overview, ATT&CK coverage and AI facts.
"""

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import func, literal, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import (
    SigmaCheck,
    SigmaRuleCreate,
    SigmaRuleOut,
    SigmaRuleUpdate,
    SigmaSource,
    SigmaTest,
    SigmaTestOut,
)
from cartographer.core import audit, detections, sigma
from cartographer.core.models import EndpointEvent, SigmaRule, User

router = APIRouter(tags=["sigma"])

MAX_RULES = 500
TEST_SAMPLE = 20


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    rule_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="sigma_rule",
        object_id=rule_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _compile(db: Session, source: str) -> sigma.Compiled:
    """Compile, then let PostgreSQL check each regular expression so a bad one is refused when
    the rule is saved rather than every time it runs."""
    try:
        compiled = sigma.compile_rule(source)
    except sigma.SigmaError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    for rx in compiled.regexes:
        try:
            with db.begin_nested():
                db.execute(select(literal("").op("~")(literal(rx))))
        except DBAPIError as exc:
            first = str(exc.orig).splitlines()[0]
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, f"Regular expression refused: {first}"
            ) from exc
    return compiled


def _check(c: sigma.Compiled) -> SigmaCheck:
    return SigmaCheck(
        title=c.title,
        rule_uid=c.rule_uid,
        description=c.description,
        author=c.author,
        sigma_status=c.status,
        sigma_level=c.sigma_level,
        level=c.level,
        category=c.category,
        record_kind=c.kind,
        techniques=c.techniques,
        tags=c.tags,
        references=c.references,
        falsepositives=c.falsepositives,
        fields=c.fields_used,
        notes=c.notes,
    )


def _out(db: Session, rows: list[SigmaRule]) -> list[SigmaRuleOut]:
    ids = {r.created_by for r in rows} | {r.updated_by for r in rows if r.updated_by}
    names = (
        dict(db.execute(select(User.id, User.display_name).where(User.id.in_(ids))).all())
        if ids
        else {}
    )
    out = []
    for r in rows:
        error = ""
        try:
            sigma.compile_rule(r.source)
        except sigma.SigmaError as exc:
            error = str(exc)
        out.append(
            SigmaRuleOut(
                id=r.id,
                detection_rule=f"{detections.SIGMA_PREFIX}{r.id}",
                title=r.title,
                rule_uid=r.rule_uid,
                description=r.description,
                author=r.author,
                sigma_status=r.sigma_status,
                sigma_level=r.sigma_level,
                level=r.level,
                category=r.category,
                techniques=list(r.techniques),
                enabled=r.enabled,
                source=r.source,
                sha256=r.sha256,
                error=error,
                created_at=r.created_at,
                created_by_name=names.get(r.created_by, ""),
                updated_at=r.updated_at,
                updated_by_name=names.get(r.updated_by, "") if r.updated_by else "",
                version=r.version,
            )
        )
    return out


def _rule(db: Session, ws: uuid.UUID, rule_id: uuid.UUID) -> SigmaRule:
    r = db.get(SigmaRule, rule_id)
    if r is None or r.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such rule in this workspace.")
    return r


def _apply(r: SigmaRule, source: str, c: sigma.Compiled) -> None:
    r.source = source
    r.sha256 = hashlib.sha256(source.encode()).hexdigest()
    r.title = c.title
    r.rule_uid = c.rule_uid
    r.description = c.description
    r.author = c.author
    r.sigma_status = c.status
    r.sigma_level = c.sigma_level
    r.level = c.level
    r.category = c.category
    r.techniques = c.techniques


def _snapshot(r: SigmaRule) -> dict[str, Any]:
    return audit.snapshot(r)


@router.get("/workspaces/{workspace_id}/sigma-rules", response_model=list[SigmaRuleOut])
def list_rules(access: CanRead, db: Db) -> list[SigmaRuleOut]:
    rows = list(
        db.scalars(
            select(SigmaRule)
            .where(SigmaRule.workspace_id == access.id)
            .order_by(SigmaRule.created_at)
        )
    )
    return _out(db, rows)


@router.post("/workspaces/{workspace_id}/sigma-rules/check", response_model=SigmaCheck)
def check_rule(body: SigmaSource, access: CanRead, db: Db) -> SigmaCheck:
    """Validate a rule without saving it."""
    return _check(_compile(db, body.source))


@router.post("/workspaces/{workspace_id}/sigma-rules/test", response_model=SigmaTestOut)
def test_rule(body: SigmaTest, access: CanEdit, db: Db) -> SigmaTestOut:
    """Run a rule, saved or not, over recent records and return a sample of what it matches.
    Nothing is stored."""
    compiled = _compile(db, body.source)
    latest = db.scalar(
        select(func.max(EndpointEvent.ts)).where(EndpointEvent.workspace_id == access.id)
    )
    end = (latest + timedelta(seconds=1)) if latest else datetime.now(UTC)
    start = end - timedelta(days=body.days)
    ctx = detections.Context(db, access.id, start, end)
    rule = detections.Rule(
        "sigma:test", compiled.title, tuple(compiled.techniques), compiled.level, "", ""
    )
    try:
        hits = detections._sigma_hits(ctx, rule, compiled)
    except DBAPIError as exc:
        msg = (
            "Stopped after 10 seconds."
            if "statement timeout" in str(exc.orig)
            else "The database refused the rule: " + str(exc.orig).splitlines()[0]
        )
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, msg) from exc
    scanned = db.scalar(
        select(func.count())
        .select_from(EndpointEvent)
        .where(
            EndpointEvent.workspace_id == access.id,
            EndpointEvent.kind == compiled.kind,
            EndpointEvent.ts >= start,
            EndpointEvent.ts < end,
        )
    )
    return SigmaTestOut(
        check=_check(compiled),
        start=start,
        end=end,
        records=scanned or 0,
        matches=len(hits),
        limited=len(hits) >= detections.MAX_SCAN_PER_RULE,
        sample=[
            {
                "ts": h.ts,
                "computer": h.computer,
                "image": h.image,
                "command_line": h.command_line,
                "parent_image": h.parent_image,
                "user_name": h.user_name,
                "summary": h.summary,
                "evidence_id": h.evidence_id,
                "record_id": h.record_id,
            }
            for h in hits[:TEST_SAMPLE]
        ],
    )


@router.post(
    "/workspaces/{workspace_id}/sigma-rules",
    response_model=SigmaRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_rule(body: SigmaRuleCreate, access: CanEdit, db: Db) -> SigmaRuleOut:
    compiled = _compile(db, body.source)
    count = db.scalar(
        select(func.count()).select_from(SigmaRule).where(SigmaRule.workspace_id == access.id)
    )
    if (count or 0) >= MAX_RULES:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"A workspace holds at most {MAX_RULES} rules."
        )
    r = SigmaRule(workspace_id=access.id, created_by=access.actor.id, enabled=body.enabled)
    _apply(r, body.source, compiled)
    db.add(r)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This exact rule is already in the workspace."
        ) from exc
    _log(db, access, "sigma_rule.created", r.id, new=_snapshot(r))
    db.commit()
    return _out(db, [r])[0]


@router.patch("/workspaces/{workspace_id}/sigma-rules/{rule_id}", response_model=SigmaRuleOut)
def update_rule(rule_id: uuid.UUID, body: SigmaRuleUpdate, access: CanEdit, db: Db) -> SigmaRuleOut:
    r = _rule(db, access.id, rule_id)
    check_version(r.version, body.version)
    prior = _snapshot(r)
    if body.source is not None:
        _apply(r, body.source, _compile(db, body.source))
    if body.enabled is not None:
        r.enabled = body.enabled
    r.updated_at = datetime.now(UTC)
    r.updated_by = access.actor.id
    r.version += 1
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This exact rule is already in the workspace."
        ) from exc
    _log(db, access, "sigma_rule.updated", r.id, prior, _snapshot(r))
    db.commit()
    return _out(db, [r])[0]


@router.delete(
    "/workspaces/{workspace_id}/sigma-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_rule(rule_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    r = _rule(db, access.id, rule_id)
    prior = _snapshot(r)
    db.delete(r)
    db.flush()
    _log(db, access, "sigma_rule.deleted", rule_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
