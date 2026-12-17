"""Reports (ADR 0027): compose, read, and export as Markdown or STIX 2.1."""

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import ReportCreate, ReportOut, ReportUpdate
from cartographer.core import audit, reports
from cartographer.core.models import Finding, Report, TopologyMap, User

router = APIRouter(tags=["reports"])


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    report_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="report",
        object_id=report_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _out(db: Session, rows: list[Report]) -> list[ReportOut]:
    ids = {r.created_by for r in rows}
    names = (
        dict(db.execute(select(User.id, User.display_name).where(User.id.in_(ids))).all())
        if ids
        else {}
    )
    return [
        ReportOut(
            id=r.id,
            title=r.title,
            template=r.template,
            summary=r.summary,
            recommendations=r.recommendations,
            finding_ids=list(r.finding_ids),
            map_id=r.map_id,
            days=r.days,
            created_at=r.created_at,
            created_by_name=names.get(r.created_by, ""),
            updated_at=r.updated_at,
            version=r.version,
        )
        for r in rows
    ]


def _report(db: Session, ws: uuid.UUID, report_id: uuid.UUID) -> Report:
    r = db.get(Report, report_id)
    if r is None or r.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report in this workspace.")
    return r


def _check_refs(
    db: Session, ws: uuid.UUID, finding_ids: list[uuid.UUID] | None, map_id: uuid.UUID | None
) -> None:
    if finding_ids:
        found = set(
            db.scalars(
                select(Finding.id).where(Finding.workspace_id == ws, Finding.id.in_(finding_ids))
            )
        )
        if found != set(finding_ids):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "Some findings are not in this workspace."
            )
    if map_id is not None:
        m = db.get(TopologyMap, map_id)
        if m is None or m.workspace_id != ws:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "That map is not in this workspace."
            )


@router.get("/workspaces/{workspace_id}/reports", response_model=list[ReportOut])
def list_reports(access: CanRead, db: Db) -> list[ReportOut]:
    rows = list(
        db.scalars(
            select(Report)
            .where(Report.workspace_id == access.id)
            .order_by(Report.created_at.desc())
        )
    )
    return _out(db, rows)


@router.post(
    "/workspaces/{workspace_id}/reports",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
)
def create_report(body: ReportCreate, access: CanEdit, db: Db) -> ReportOut:
    _check_refs(db, access.id, body.finding_ids, body.map_id)
    r = Report(workspace_id=access.id, created_by=access.actor.id, **body.model_dump())
    db.add(r)
    db.flush()
    _log(db, access, "report.created", r.id, new=audit.snapshot(r))
    db.commit()
    return _out(db, [r])[0]


@router.get("/workspaces/{workspace_id}/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: uuid.UUID, access: CanRead, db: Db) -> ReportOut:
    return _out(db, [_report(db, access.id, report_id)])[0]


@router.patch("/workspaces/{workspace_id}/reports/{report_id}", response_model=ReportOut)
def update_report(report_id: uuid.UUID, body: ReportUpdate, access: CanEdit, db: Db) -> ReportOut:
    r = _report(db, access.id, report_id)
    check_version(r.version, body.version)
    _check_refs(db, access.id, body.finding_ids, body.map_id)
    prior = audit.snapshot(r)
    for name, value in body.model_dump(
        exclude={"version", "clear_map", "map_id"}, exclude_none=True
    ).items():
        setattr(r, name, value)
    if body.map_id is not None:
        r.map_id = body.map_id
    elif body.clear_map:
        r.map_id = None
    r.updated_at = datetime.now(UTC)
    r.updated_by = access.actor.id
    r.version += 1
    db.flush()
    _log(db, access, "report.updated", r.id, prior, audit.snapshot(r))
    db.commit()
    return _out(db, [r])[0]


@router.delete(
    "/workspaces/{workspace_id}/reports/{report_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_report(report_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    r = _report(db, access.id, report_id)
    prior = audit.snapshot(r)
    db.delete(r)
    db.flush()
    _log(db, access, "report.deleted", report_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/workspaces/{workspace_id}/reports/{report_id}/content")
def report_content(report_id: uuid.UUID, access: CanRead, db: Db) -> dict[str, Any]:
    """Everything the report shows, read fresh from the workspace."""
    content = reports.build(db, _report(db, access.id, report_id))
    return dict(json.loads(json.dumps(content, default=str)))


def _filename(title: str, ext: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", title).strip("-")[:80] or "report"
    return f"{stem}.{ext}"


@router.get("/workspaces/{workspace_id}/reports/{report_id}/export")
def export_report(
    report_id: uuid.UUID, access: CanRead, db: Db, format: Literal["markdown", "stix"]
) -> Response:
    """The report as a file. Each export is recorded in the audit log, since it takes data out
    of Cartographer."""
    r = _report(db, access.id, report_id)
    content = reports.build(db, r)
    if format == "markdown":
        body = reports.markdown(content)
        media, ext, extra = "text/markdown; charset=utf-8", "md", {}
    else:
        bundle, notes = reports.stix(content)
        body = json.dumps(bundle, indent=2)
        media, ext, extra = "application/stix+json;version=2.1", "json", {"notes": notes}
    _log(
        db,
        access,
        "report.exported",
        r.id,
        new={"format": format, "findings": len(content["findings"]), **extra},
    )
    db.commit()
    return Response(
        content=body,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{_filename(r.title, ext)}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
