"""Live ingest: sources that push Zeek or Sysmon records, and the endpoint they push to.

A source belongs to one workspace and has its own token and service account. The token is shown
once and only its SHA-256 is stored. A forwarder sends batches to ``POST /api/v1/ingest`` with
``Authorization: Bearer <token>``; each batch is stored unchanged as an evidence item and parsed
by the worker as the source's service account, so row-level security and the audit trail work
as they do for uploads. Sending the same batch twice (a forwarder retry) stores it once.
"""

import re
import secrets
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from cartographer.api.deps import CanManage, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    IngestBatchResult,
    IngestSourceCreate,
    IngestSourceOut,
    IngestSourceToken,
)
from cartographer.core import audit, evidence, ingest, jobs, tokens
from cartographer.core.models import (
    EvidenceFormat,
    EvidenceItem,
    ImportJob,
    IngestKind,
    IngestSource,
    JobStatus,
    User,
    WorkspaceMembership,
    WorkspaceRole,
)
from cartographer.core.settings import get_settings

router = APIRouter(tags=["ingest"])

TOKEN_PREFIX = "cgi_"  # noqa: S105 (a label in front of random tokens, not a secret)
FORMATS = {IngestKind.ZEEK: EvidenceFormat.ZEEK_LOG, IngestKind.SYSMON: EvidenceFormat.SYSMON}
# Not an Argon2 hash, so no password can ever match it.
_SERVICE_PASSWORD = "!service-account: no password"  # noqa: S105


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    obj_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="ingest_source",
        object_id=obj_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _public(source: IngestSource) -> dict[str, Any]:
    snap = audit.snapshot(source)
    snap.pop("token_hash", None)
    return snap


def _new_token() -> str:
    return TOKEN_PREFIX + tokens.new_token()


def _out(db: Session, sources: list[IngestSource]) -> list[IngestSourceOut]:
    ids = [s.id for s in sources]
    states: Counter[tuple[uuid.UUID | None, JobStatus]] = Counter()
    errors: dict[uuid.UUID, str] = {}
    if ids:
        rows = db.execute(
            select(EvidenceItem.ingest_source_id, ImportJob.status, func.count())
            .join(ImportJob, ImportJob.evidence_id == EvidenceItem.id)
            .where(EvidenceItem.ingest_source_id.in_(ids))
            .group_by(EvidenceItem.ingest_source_id, ImportJob.status)
        ).all()
        for source_id, state, n in rows:
            states[(source_id, state)] = n
        for source_id in ids:
            err = db.scalar(
                select(ImportJob.error)
                .join(EvidenceItem, EvidenceItem.id == ImportJob.evidence_id)
                .where(
                    EvidenceItem.ingest_source_id == source_id,
                    ImportJob.status == JobStatus.FAILED,
                )
                .order_by(ImportJob.created_at.desc())
                .limit(1)
            )
            if err:
                errors[source_id] = err
    out = []
    for s in sources:
        item = IngestSourceOut.model_validate(s)
        item.pending_jobs = states[(s.id, JobStatus.QUEUED)] + states[(s.id, JobStatus.RUNNING)]
        item.failed_jobs = states[(s.id, JobStatus.FAILED)]
        item.last_error = errors.get(s.id, "")
        out.append(item)
    return out


def _get(db: Session, workspace_id: uuid.UUID, source_id: uuid.UUID) -> IngestSource:
    source = db.get(IngestSource, source_id)
    if source is None or source.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Live source not found.")
    return source


@router.get("/workspaces/{workspace_id}/ingest-sources", response_model=list[IngestSourceOut])
def list_sources(access: CanRead, db: Db) -> list[IngestSourceOut]:
    sources = list(
        db.scalars(
            select(IngestSource)
            .where(IngestSource.workspace_id == access.id)
            .order_by(IngestSource.revoked_at.is_not(None), IngestSource.name)
        )
    )
    return _out(db, sources)


@router.post(
    "/workspaces/{workspace_id}/ingest-sources",
    response_model=IngestSourceToken,
    status_code=status.HTTP_201_CREATED,
)
def create_source(body: IngestSourceCreate, access: CanManage, db: Db) -> IngestSourceToken:
    """Create a source and its service account. The token is in this response only."""
    slug = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:30] or "source"
    service = User(
        username=f"ingest-{slug}-{secrets.token_hex(3)}",
        display_name=f"Live source: {body.name}"[:128],
        password_hash=_SERVICE_PASSWORD,
        is_service=True,
    )
    db.add(service)
    db.flush()
    db.add(
        WorkspaceMembership(workspace_id=access.id, user_id=service.id, role=WorkspaceRole.ANALYST)
    )
    token = _new_token()
    source = IngestSource(
        workspace_id=access.id,
        name=body.name,
        kind=body.kind,
        description=body.description,
        token_hash=tokens.token_hash(token),
        token_prefix=token[: len(TOKEN_PREFIX) + 4],
        service_user_id=service.id,
        created_by=access.actor.id,
    )
    db.add(source)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A live source with this name already exists."
        ) from exc
    _log(db, access, "ingest_source.created", source.id, new=_public(source))
    db.commit()
    return IngestSourceToken(source=_out(db, [source])[0], token=token)


@router.post(
    "/workspaces/{workspace_id}/ingest-sources/{source_id}/token",
    response_model=IngestSourceToken,
)
def replace_token(source_id: uuid.UUID, access: CanManage, db: Db) -> IngestSourceToken:
    """Issue a new token. The old one stops working at once."""
    source = _get(db, access.id, source_id)
    if source.revoked_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This source is revoked.")
    token = _new_token()
    prior = _public(source)
    source.token_hash = tokens.token_hash(token)
    source.token_prefix = token[: len(TOKEN_PREFIX) + 4]
    db.flush()
    _log(db, access, "ingest_source.token_replaced", source.id, prior, _public(source))
    db.commit()
    return IngestSourceToken(source=_out(db, [source])[0], token=token)


@router.post(
    "/workspaces/{workspace_id}/ingest-sources/{source_id}/revoke",
    response_model=IngestSourceOut,
)
def revoke_source(source_id: uuid.UUID, access: CanManage, db: Db) -> IngestSourceOut:
    """Stop accepting batches. What was received stays as evidence; batches already queued
    are still parsed."""
    source = _get(db, access.id, source_id)
    if source.revoked_at is None:
        prior = _public(source)
        source.revoked_at = datetime.now(UTC)
        service = db.get(User, source.service_user_id)
        if service is not None:
            service.is_active = False
        db.flush()
        _log(db, access, "ingest_source.revoked", source.id, prior, _public(source))
        db.commit()
    return _out(db, [source])[0]


# --- the push endpoint ----------------------------------------------------------------------


def _unauthorized(message: str = "Missing or invalid ingest token.") -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, message, headers={"WWW-Authenticate": "Bearer"}
    )


@router.post(
    "/ingest",
    response_model=IngestBatchResult,
    status_code=status.HTTP_202_ACCEPTED,
)
async def receive_batch(request: Request, db: Db) -> IngestBatchResult:
    """Receive one batch from a forwarder: JSON lines or a JSON array, optionally gzip.

    Zeek sources send Zeek's JSON records (wrapped in a ``message`` or ``log`` field is fine).
    Sysmon sources send Windows events as Winlogbeat, NXLog, Fluent Bit or PowerShell write
    them. The batch is stored as received and parsed later; this answer only says it was
    stored. Same bytes again are accepted and not stored twice.
    """
    header = request.headers.get("authorization", "")
    scheme, _, presented = header.partition(" ")
    if scheme.lower() != "bearer" or not presented.strip().startswith(TOKEN_PREFIX):
        raise _unauthorized()
    row = db.execute(
        text("SELECT source_id, workspace_id, service_user_id FROM ingest_source_for_token(:h)"),
        {"h": tokens.token_hash(presented.strip())},
    ).first()
    db.commit()
    if row is None:
        raise _unauthorized()
    source_id, workspace_id, service_user_id = row
    # From here on, every transaction runs as the source's service account.
    db.info["user_id"] = service_user_id

    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, "Content-Length is required.")
    size = int(declared)
    limit = get_settings().ingest_max_batch_bytes
    if size > limit:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"Batches over {limit} bytes are refused; send smaller batches.",
        )
    if size == 0:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The batch is empty.")
    encoding = request.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in ("identity", "gzip", ""):
        raise HTTPException(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Only gzip or uncompressed batches."
        )
    try:
        stored = await evidence.store_stream(request.stream(), size)
    except evidence.UploadTooLargeError as exc:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, str(exc)) from exc
    except (evidence.IncompleteUploadError, ClientDisconnect) as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "The batch was incomplete; nothing was stored."
        ) from exc
    if encoding == "gzip" and stored.head[:2] != b"\x1f\x8b":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Content-Encoding is gzip but the body is not."
        )

    source = db.get(IngestSource, source_id)
    if source is None or source.revoked_at is not None:
        raise _unauthorized()
    now = datetime.now(UTC)
    source.last_seen_at = now
    existing = db.scalar(
        select(EvidenceItem).where(
            EvidenceItem.workspace_id == workspace_id, EvidenceItem.sha256 == stored.sha256
        )
    )
    if existing is not None:
        db.commit()
        return IngestBatchResult(evidence_id=existing.id, duplicate=True, queued=False)

    fmt = FORMATS[source.kind]
    slug = re.sub(r"[^a-z0-9]+", "-", source.name.lower()).strip("-")[:60] or "source"
    suffix = ".json.gz" if stored.head[:2] == b"\x1f\x8b" else ".json"
    item = EvidenceItem(
        workspace_id=workspace_id,
        filename=f"{slug}-{now.strftime('%Y%m%dT%H%M%S.%fZ')}{suffix}",
        size_bytes=stored.size,
        sha256=stored.sha256,
        detected_format=fmt,
        description=f"Live {source.kind.value} batch",
        source_description=f"Pushed by live source {source.name}",
        collected_at=now,
        uploaded_by=service_user_id,
        ingest_source_id=source.id,
    )
    db.add(item)
    db.flush()
    job = ImportJob(
        workspace_id=workspace_id,
        evidence_id=item.id,
        parser=fmt,
        parser_version=ingest.parser_version(fmt),
        created_by=service_user_id,
        options={},
    )
    db.add(job)
    source.batches += 1
    source.bytes_received += stored.size
    db.flush()
    service = db.get(User, service_user_id)
    audit.record(
        db,
        action="evidence.received",
        actor_id=service_user_id,
        actor_name=service.username if service else "",
        workspace_id=workspace_id,
        object_type="evidence",
        object_id=item.id,
        new={**audit.snapshot(item), "job_id": str(job.id)},
        correlation_id=request.state.correlation_id,
    )
    db.commit()
    queued = jobs.enqueue_ingest(job.id, service_user_id)
    return IngestBatchResult(evidence_id=item.id, duplicate=False, queued=queued)
