"""AI gateway (ADR 0015): provider settings, workspace opt-in and AI requests.

Three switches must all be on before anything goes to a model: the operator's
CARTOGRAPHER_AI_ENABLED (with the AI relay running and the provider's URL on its allowed list),
a system administrator's provider settings, and a workspace administrator's opt-in for that
workspace. A provider outside the network also needs the operator's CARTOGRAPHER_AI_ALLOW_REMOTE
on the relay and the administrator's confirmation that data will leave the network.
"""

import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.api import routes_blast
from cartographer.api.deps import CanEdit, CanManage, CanRead, Db, SystemAdmin, WorkspaceAccess
from cartographer.api.routes_hunting import window
from cartographer.api.schemas import (
    AiAdminOverview,
    AiExplainCommand,
    AiExplainSelection,
    AiModelsOut,
    AiModelsQuery,
    AiRelayState,
    AiRequestOut,
    AiSettingsOut,
    AiSettingsUpdate,
    AiStatus,
    AiTestResult,
    WorkspaceAiUpdate,
)
from cartographer.core import ai, audit, jobs, selection
from cartographer.core.models import (
    AdversaryPath,
    AiRequest,
    AiSettings,
    EndpointEvent,
    Segment,
    User,
)
from cartographer.core.permissions import Permission, allows
from cartographer.core.settings import get_settings

router = APIRouter(tags=["ai"])


def _relay_state() -> AiRelayState:
    try:
        h = ai.relay_health()
    except ai.RelayError as exc:
        return AiRelayState(reachable=False, error=str(exc))
    return AiRelayState(
        reachable=True,
        error=str(h.get("problem", "")),
        allowed=[str(u) for u in h.get("allowed", []) if isinstance(u, str)],
        allow_remote=bool(h.get("allow_remote")),
        key_set=bool(h.get("key_set")),
    )


def _username(db: Session, user_id: uuid.UUID | None) -> str:
    if user_id is None:
        return ""
    user = db.get(User, user_id)
    return user.username if user else ""


def _settings_out(db: Session, cfg: AiSettings) -> AiSettingsOut:
    saved = db.get(AiSettings, 1) is not None
    return AiSettingsOut(
        enabled=cfg.enabled,
        base_url=cfg.base_url,
        model=cfg.model,
        location=cfg.location,
        remote_acknowledged_at=cfg.remote_acknowledged_at,
        remote_acknowledged_by=_username(db, cfg.remote_acknowledged_by),
        max_output_tokens=cfg.max_output_tokens,
        temperature=cfg.temperature,
        context_window=cfg.context_window,
        structured_output=cfg.structured_output,
        updated_at=cfg.updated_at if saved else None,
        updated_by=_username(db, cfg.updated_by),
    )


def _host(base_url: str) -> str:
    return urllib.parse.urlsplit(base_url).hostname or ""


# --- system administration ------------------------------------------------------------------


@router.get("/admin/ai", response_model=AiAdminOverview)
def admin_overview(actor: SystemAdmin, db: Db) -> AiAdminOverview:
    cfg = ai.load_settings(db)
    return AiAdminOverview(
        operator_enabled=get_settings().ai_enabled,
        relay=_relay_state() if get_settings().ai_enabled else AiRelayState(reachable=False),
        settings=_settings_out(db, cfg),
    )


def _require_operator() -> None:
    if not get_settings().ai_enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "AI features are turned off on this server. The operator sets "
            "CARTOGRAPHER_AI_ENABLED=true and starts the AI relay first.",
        )


@router.post("/admin/ai/models", response_model=AiModelsOut)
def admin_models(body: AiModelsQuery, actor: SystemAdmin) -> AiModelsOut:
    """Ask the provider which models it offers. Goes through the relay, so the operator's
    allowed list and the remote rules apply."""
    _require_operator()
    try:
        r = ai.list_models(body.base_url, body.location)
    except ai.RelayError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return AiModelsOut(
        models=[str(m) for m in r.get("models", [])],
        addresses=[str(a) for a in r.get("addresses", [])],
        external=bool(r.get("external")),
    )


@router.put("/admin/ai", response_model=AiSettingsOut)
def admin_update(body: AiSettingsUpdate, actor: SystemAdmin, db: Db) -> AiSettingsOut:
    if body.location == "remote" and not body.remote_acknowledged:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "A remote provider receives the data you send to AI features. Confirm that this "
            "data may leave your network.",
        )
    if body.enabled:
        _require_operator()
        if not body.base_url or not body.model:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "A base URL and a model are required."
            )
        # Check with the relay before saving: the URL must be allowed, a public address needs a
        # remote provider, and the model must exist when the provider lists its models.
        try:
            r = ai.list_models(body.base_url, body.location)
        except ai.RelayError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        offered = [str(m) for m in r.get("models", [])]
        if offered and body.model not in offered:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"The provider does not offer the model {body.model!r}. It offers: "
                + ", ".join(offered[:20]),
            )
    cfg = db.get(AiSettings, 1)
    prior = audit.snapshot(cfg) if cfg else None
    if cfg is None:
        cfg = AiSettings(id=1)
        db.add(cfg)
    now = datetime.now(UTC)
    remote_changed = body.location == "remote" and (
        cfg.location != "remote"
        or cfg.base_url != body.base_url
        or cfg.remote_acknowledged_at is None
    )
    cfg.enabled = body.enabled
    cfg.base_url = body.base_url
    cfg.model = body.model
    cfg.location = body.location
    cfg.max_output_tokens = body.max_output_tokens
    cfg.temperature = body.temperature
    cfg.context_window = body.context_window
    cfg.structured_output = body.structured_output
    if body.location == "remote":
        if remote_changed:
            cfg.remote_acknowledged_at = now
            cfg.remote_acknowledged_by = actor.id
    else:
        cfg.remote_acknowledged_at = None
        cfg.remote_acknowledged_by = None
    cfg.updated_at = now
    cfg.updated_by = actor.id
    db.flush()
    audit.record(
        db,
        action="ai.settings_changed",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="ai_settings",
        prior=prior,
        new=audit.snapshot(cfg),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    return _settings_out(db, cfg)


@router.post("/admin/ai/test", response_model=AiTestResult)
def admin_test(actor: SystemAdmin, db: Db) -> AiTestResult:
    """Send a fixed one-line prompt (no workspace data) to the saved provider."""
    _require_operator()
    cfg = ai.load_settings(db)
    if not cfg.base_url or not cfg.model:
        raise HTTPException(status.HTTP_409_CONFLICT, "Save a provider and a model first.")
    try:
        reply = ai.chat(
            cfg,
            [{"role": "user", "content": "Reply with the single word: ready"}],
            max_tokens=20,
        )
        took = reply.get("duration_ms")
        result = AiTestResult(
            ok=True,
            reply=str(reply.get("content", ""))[:500],
            model=str(reply.get("model", "")),
            duration_ms=took if isinstance(took, int) else None,
        )
    except ai.RelayError as exc:
        result = AiTestResult(ok=False, error=str(exc))
    audit.record(
        db,
        action="ai.tested",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="ai_settings",
        new={"base_url": cfg.base_url, "model": cfg.model, "location": cfg.location,
             "ok": result.ok, "error": result.error},
        outcome="success" if result.ok else "failure",
        correlation_id=actor.correlation_id,
    )  # fmt: skip
    db.commit()
    return result


# --- workspaces -------------------------------------------------------------------------------


@router.get("/workspaces/{workspace_id}/ai/status", response_model=AiStatus)
def workspace_status(access: CanRead, db: Db) -> AiStatus:
    cfg = ai.load_settings(db)
    state = ai.availability(cfg, access.workspace)
    return AiStatus(
        available=state.available,
        reason=state.reason,
        model=cfg.model if cfg.enabled else "",
        provider_host=_host(cfg.base_url) if cfg.enabled else "",
        location=cfg.location,
        workspace_enabled=access.workspace.ai_enabled,
        can_manage=allows(access.role, Permission.MANAGE),
    )


@router.put("/workspaces/{workspace_id}/ai", response_model=AiStatus)
def workspace_toggle(body: WorkspaceAiUpdate, access: CanManage, db: Db) -> AiStatus:
    ws = access.workspace
    prior = {"ai_enabled": ws.ai_enabled}
    ws.ai_enabled = body.enabled
    audit.record(
        db,
        action="workspace.ai_changed",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="workspace",
        object_id=ws.id,
        prior=prior,
        new={"ai_enabled": ws.ai_enabled},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return workspace_status(access, db)


def _out(db: Session, rows: list[AiRequest]) -> list[AiRequestOut]:
    names = {
        u.id: u.username
        for u in db.scalars(select(User).where(User.id.in_({r.requested_by for r in rows})))
    }
    out = []
    for r in rows:
        o = AiRequestOut.model_validate(r)
        o.requested_by_name = names.get(r.requested_by, "")
        out.append(o)
    return out


def _start(db: Session, access: WorkspaceAccess, req: AiRequest) -> AiRequest:
    audit.record(
        db,
        action="ai.requested",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="ai_request",
        object_id=req.id,
        new={
            "feature": req.feature,
            "subject_type": req.subject_type,
            "subject_id": str(req.subject_id),
            "base_url": req.base_url,
            "model": req.model,
            "location": req.location,
            "input_sha256": req.input_sha256,
            "input_chars": len(req.input_text),
        },
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    if not jobs.enqueue_ai(req.id, access.actor.id):
        req.status = "failed"
        req.error = "The job queue could not be reached. Nothing was sent to the model."
        req.finished_at = datetime.now(UTC)
        db.commit()
    db.refresh(req)
    return req


@router.post(
    "/workspaces/{workspace_id}/ai/explain-command",
    response_model=AiRequestOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def explain_command(body: AiExplainCommand, access: CanEdit, db: Db) -> AiRequestOut:
    """Ask the model to explain one recorded process start. The answer is a suggestion."""
    cfg = ai.load_settings(db)
    state = ai.availability(cfg, access.workspace)
    if not state.available:
        raise HTTPException(status.HTTP_409_CONFLICT, state.reason)
    event = db.get(EndpointEvent, body.event_id)
    if event is None or event.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found.")
    if not event.command_line and not event.image:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "This event has no program or command line."
        )
    req = ai.new_request(
        db,
        cfg,
        workspace_id=access.id,
        user_id=access.actor.id,
        feature="explain_command",
        subject_type="endpoint_event",
        subject_id=event.id,
        input_text=ai.explain_command_input(event),
    )
    return _out(db, [_start(db, access, req)])[0]


@router.post(
    "/workspaces/{workspace_id}/ai/explain-selection",
    response_model=AiRequestOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def explain_selection(body: AiExplainSelection, access: CanEdit, db: Db) -> AiRequestOut:
    """Ask the model to explain selected assets or relationships, optionally with their blast
    radius, citing numbered facts from the workspace. The answer is a suggestion."""
    cfg = ai.load_settings(db)
    state = ai.availability(cfg, access.workspace)
    if not state.available:
        raise HTTPException(status.HTTP_409_CONFLICT, state.reason)
    if not body.asset_ids and not body.relationship_ids:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Select assets or relationships."
        )
    _, end = window(db, access.id, None, None)
    start = end - timedelta(days=body.days)
    radius = None
    if body.include_blast and body.asset_ids:
        radius = routes_blast.radius(db, access.id, body.asset_ids, body.depth, body.days)
    facts, covered = selection.facts(
        db,
        access.id,
        body.asset_ids,
        body.relationship_ids,
        start,
        end,
        radius.model_dump() if radius else None,
    )
    if not covered:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Nothing selected exists in this workspace.")
    subject_type, subject_id = (
        ("asset", body.asset_ids[0])
        if body.asset_ids
        else ("relationship", body.relationship_ids[0])
    )
    if body.segment_id is not None:
        if (
            db.scalar(
                select(Segment.id).where(
                    Segment.id == body.segment_id, Segment.workspace_id == access.id
                )
            )
            is None
        ):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such segment in this workspace.")
        subject_type, subject_id = "segment", body.segment_id
    elif body.path_id is not None:
        if (
            db.scalar(
                select(AdversaryPath.id).where(
                    AdversaryPath.id == body.path_id, AdversaryPath.workspace_id == access.id
                )
            )
            is None
        ):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such path in this workspace.")
        subject_type, subject_id = "adversary_path", body.path_id
    req = ai.new_request(
        db,
        cfg,
        workspace_id=access.id,
        user_id=access.actor.id,
        feature="explain_selection",
        subject_type=subject_type,
        subject_id=subject_id,
        input_text=ai.explain_selection_input(facts),
    )
    return _out(db, [_start(db, access, req)])[0]


@router.get("/workspaces/{workspace_id}/ai/requests", response_model=list[AiRequestOut])
def list_requests(
    access: CanRead,
    db: Db,
    subject_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AiRequestOut]:
    """The workspace's AI call log, newest first: what was sent, to which model, and the
    answer."""
    q = select(AiRequest).where(AiRequest.workspace_id == access.id)
    if subject_id is not None:
        q = q.where(AiRequest.subject_id == subject_id)
    rows = list(db.scalars(q.order_by(AiRequest.requested_at.desc()).limit(limit)))
    return _out(db, rows)


@router.get("/workspaces/{workspace_id}/ai/requests/{request_id}", response_model=AiRequestOut)
def get_request(request_id: uuid.UUID, access: CanRead, db: Db) -> AiRequestOut:
    req = db.get(AiRequest, request_id)
    if req is None or req.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "AI request not found.")
    return _out(db, [req])[0]
