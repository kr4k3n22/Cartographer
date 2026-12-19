"""Evidence upload and storage, import jobs, and review of what the evidence observed."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    BulkReview,
    BulkReviewResult,
    EvidenceOut,
    EvidenceUpdate,
    EvidenceUploaded,
    HostObservationOut,
    ImportJobOut,
    ObservationReview,
    Page,
    ParseRequest,
    ServiceObservationOut,
    UploadSessionOut,
    UploadStart,
)
from cartographer.core import audit, evidence, imports, ingest, inventory, jobs
from cartographer.core.models import (
    Asset,
    Criticality,
    EvidenceFormat,
    EvidenceItem,
    HostObservation,
    IdentifierKind,
    ImportJob,
    Investigation,
    JobStatus,
    ReviewState,
    Segment,
    ServiceObservation,
    UploadSession,
    User,
)
from cartographer.core.settings import get_settings

router = APIRouter(tags=["evidence"])


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    obj_type: str,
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
        object_type=obj_type,
        object_id=obj_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _get_evidence(db: Session, workspace_id: uuid.UUID, evidence_id: uuid.UUID) -> EvidenceItem:
    item = db.get(EvidenceItem, evidence_id)
    if item is None or item.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Evidence not found.")
    return item


def _evidence_out(db: Session, items: list[EvidenceItem]) -> list[EvidenceOut]:
    ids = [i.id for i in items]
    latest = ingest.latest_jobs(db, ids)
    names: dict[uuid.UUID, str] = {}
    if items:
        users = {i.uploaded_by for i in items}
        rows = db.execute(select(User.id, User.display_name).where(User.id.in_(users)))
        names = {uid: name for uid, name in rows}
    pending: dict[uuid.UUID, int] = {}
    if ids:
        pending = dict(
            db.execute(
                select(HostObservation.evidence_id, func.count())
                .where(
                    HostObservation.evidence_id.in_(ids),
                    HostObservation.review_state == ReviewState.PENDING,
                )
                .group_by(HostObservation.evidence_id)
            ).all()
        )
    out = []
    for item in items:
        row = EvidenceOut.model_validate(item)
        row.uploaded_by_name = names.get(item.uploaded_by, "")
        job = latest.get(item.id)
        row.latest_job = ImportJobOut.model_validate(job) if job else None
        row.pending_observations = pending.get(item.id, 0)
        out.append(row)
    return out


def _start_job(
    db: Session,
    access: WorkspaceAccess,
    item: EvidenceItem,
    fmt: EvidenceFormat | None = None,
    options: dict[str, Any] | None = None,
) -> ImportJob:
    fmt = fmt or item.detected_format
    if fmt == EvidenceFormat.FLOW_CSV and options is None:
        options = imports.default_flow_options(item)
    job = ImportJob(
        workspace_id=access.id,
        evidence_id=item.id,
        parser=fmt,
        parser_version=ingest.parser_version(fmt),
        created_by=access.actor.id,
        options=options or {},
    )
    db.add(job)
    db.flush()
    _log(
        db,
        access,
        "import.queued",
        "import_job",
        job.id,
        new={"evidence_id": str(item.id), "parser": fmt.value, "options": job.options},
    )
    return job


# --- evidence -------------------------------------------------------------------------------


SINGLE_UPLOAD_MAX = 8 * 1024 * 1024
CHUNK_SIZE = 4 * 1024 * 1024
STALE_UPLOAD = timedelta(hours=24)


def _check_investigation(db: Session, workspace_id: uuid.UUID, inv_id: uuid.UUID | None) -> None:
    if inv_id is not None:
        inv = db.get(Investigation, inv_id)
        if inv is None or inv.workspace_id != workspace_id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown investigation.")


def _register(
    db: Session,
    access: WorkspaceAccess,
    stored: evidence.StoredFile,
    filename: str,
    meta: dict[str, Any],
) -> EvidenceUploaded:
    """Record stored bytes as evidence in this workspace, or return the existing record."""
    existing = db.scalar(
        select(EvidenceItem).where(
            EvidenceItem.workspace_id == access.id, EvidenceItem.sha256 == stored.sha256
        )
    )
    if existing is not None:
        db.commit()
        return EvidenceUploaded(
            evidence=_evidence_out(db, [existing])[0], duplicate=True, queued=False
        )
    name = evidence.safe_filename(filename)
    item = EvidenceItem(
        workspace_id=access.id,
        investigation_id=meta.get("investigation_id"),
        filename=name,
        size_bytes=stored.size,
        sha256=stored.sha256,
        detected_format=evidence.detect_format(stored.head, name),
        description=meta.get("description", ""),
        source_description=meta.get("source_description", ""),
        collected_at=meta.get("collected_at"),
        uploaded_by=access.actor.id,
    )
    db.add(item)
    db.flush()
    _log(db, access, "evidence.uploaded", "evidence", item.id, new=audit.snapshot(item))
    job = _start_job(db, access, item) if item.detected_format != EvidenceFormat.UNKNOWN else None
    db.commit()
    queued = jobs.enqueue_ingest(job.id, access.actor.id) if job else False
    return EvidenceUploaded(evidence=_evidence_out(db, [item])[0], duplicate=False, queued=queued)


@router.post(
    "/workspaces/{workspace_id}/evidence",
    response_model=EvidenceUploaded,
    status_code=status.HTTP_201_CREATED,
)
async def upload_evidence(
    request: Request,
    access: CanEdit,
    db: Db,
    filename: Annotated[str, Query(min_length=1, max_length=1000)],
    description: Annotated[str, Query(max_length=20000)] = "",
    source_description: Annotated[str, Query(max_length=20000)] = "",
    collected_at: datetime | None = None,
    investigation_id: uuid.UUID | None = None,
) -> EvidenceUploaded:
    """Upload a small file (up to 8 MiB) as the raw request body.

    Larger files use the chunked upload endpoints. The file is stored once by SHA-256 and never
    changed; uploading the same bytes again into the same workspace returns the existing
    record. Recognized formats (Nmap XML, inventory CSV) are queued for parsing straight away.
    """
    declared = request.headers.get("content-length", "")
    if not declared.isdigit():
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, "Content-Length is required.")
    size = int(declared)
    if size > SINGLE_UPLOAD_MAX:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"Files over {SINGLE_UPLOAD_MAX} bytes must use the chunked upload endpoints.",
        )
    if size == 0:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The file is empty.")
    _check_investigation(db, access.id, investigation_id)
    try:
        stored = await evidence.store_stream(request.stream(), size)
    except evidence.UploadTooLargeError as exc:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, str(exc)) from exc
    except (evidence.IncompleteUploadError, ClientDisconnect) as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "The upload was incomplete; nothing was stored."
        ) from exc
    meta = {
        "description": description,
        "source_description": source_description,
        "collected_at": collected_at,
        "investigation_id": investigation_id,
    }
    return _register(db, access, stored, filename, meta)


# --- chunked uploads ------------------------------------------------------------------------


def _session_out(sess: UploadSession) -> UploadSessionOut:
    return UploadSessionOut(
        id=sess.id,
        filename=sess.filename,
        declared_size=sess.declared_size,
        received=sess.received,
        chunk_size=CHUNK_SIZE,
    )


def _get_session(
    db: Session, access: WorkspaceAccess, upload_id: uuid.UUID, *, lock: bool = False
) -> UploadSession:
    query = select(UploadSession).where(
        UploadSession.id == upload_id,
        UploadSession.workspace_id == access.id,
        UploadSession.created_by == access.actor.id,
    )
    sess = db.scalar(query.with_for_update() if lock else query)
    if sess is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Upload not found.")
    return sess


@router.post(
    "/workspaces/{workspace_id}/uploads",
    response_model=UploadSessionOut,
    status_code=status.HTTP_201_CREATED,
)
def start_upload(body: UploadStart, access: CanEdit, db: Db) -> UploadSessionOut:
    """Begin a chunked upload. Send the file with PUT .../uploads/{id}?offset=N in chunks of
    at most chunk_size bytes, in order, then POST .../uploads/{id}/complete."""
    limit = get_settings().max_upload_bytes
    if body.size > limit:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Upload limit is {limit} bytes.")
    _check_investigation(db, access.id, body.investigation_id)
    cutoff = datetime.now(UTC) - STALE_UPLOAD
    for stale in db.scalars(
        select(UploadSession).where(
            UploadSession.workspace_id == access.id, UploadSession.created_at < cutoff
        )
    ):
        evidence.incoming_path(str(stale.id)).unlink(missing_ok=True)
        db.delete(stale)
    sess = UploadSession(
        workspace_id=access.id,
        filename=evidence.safe_filename(body.filename),
        declared_size=body.size,
        meta=body.model_dump(mode="json", exclude={"filename", "size"}),
        created_by=access.actor.id,
    )
    db.add(sess)
    db.flush()
    _log(db, access, "upload.started", "upload", sess.id,
         new={"filename": sess.filename, "size": sess.declared_size})  # fmt: skip
    db.commit()
    return _session_out(sess)


@router.put("/workspaces/{workspace_id}/uploads/{upload_id}", response_model=UploadSessionOut)
async def upload_chunk(
    upload_id: uuid.UUID,
    request: Request,
    access: CanEdit,
    db: Db,
    offset: Annotated[int, Query(ge=0)],
) -> UploadSessionOut:
    sess = _get_session(db, access, upload_id, lock=True)
    if offset != sess.received:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Expected the chunk at offset {sess.received}, got {offset}.",
        )
    declared = request.headers.get("content-length", "")
    if not declared.isdigit() or int(declared) == 0:
        raise HTTPException(status.HTTP_411_LENGTH_REQUIRED, "Content-Length is required.")
    length = int(declared)
    if length > CHUNK_SIZE or offset + length > sess.declared_size:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Chunk too large.")
    path = evidence.incoming_path(str(sess.id))
    try:
        written = await evidence.append_chunk(path, offset, request.stream(), length)
    except (evidence.UploadTooLargeError, ClientDisconnect) as exc:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Chunk was not received whole.") from exc
    if written != length:
        with path.open("ab") as f:
            f.truncate(offset)
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Chunk was not received whole.")
    sess.received = offset + written
    db.commit()
    return _session_out(sess)


@router.post(
    "/workspaces/{workspace_id}/uploads/{upload_id}/complete",
    response_model=EvidenceUploaded,
    status_code=status.HTTP_201_CREATED,
)
def complete_upload(upload_id: uuid.UUID, access: CanEdit, db: Db) -> EvidenceUploaded:
    sess = _get_session(db, access, upload_id, lock=True)
    if sess.received != sess.declared_size:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Received {sess.received} of {sess.declared_size} bytes; upload is not complete.",
        )
    stored = evidence.finalize_incoming(evidence.incoming_path(str(sess.id)))
    meta: dict[str, Any] = dict(sess.meta)
    if meta.get("collected_at"):
        meta["collected_at"] = datetime.fromisoformat(meta["collected_at"])
    if meta.get("investigation_id"):
        meta["investigation_id"] = uuid.UUID(meta["investigation_id"])
    filename = sess.filename
    db.delete(sess)
    return _register(db, access, stored, filename, meta)


@router.delete(
    "/workspaces/{workspace_id}/uploads/{upload_id}", status_code=status.HTTP_204_NO_CONTENT
)
def abort_upload(upload_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    sess = _get_session(db, access, upload_id, lock=True)
    evidence.incoming_path(str(sess.id)).unlink(missing_ok=True)
    _log(db, access, "upload.aborted", "upload", sess.id, new={"received": sess.received})
    db.delete(sess)
    db.commit()


@router.get("/workspaces/{workspace_id}/evidence", response_model=list[EvidenceOut])
def list_evidence(
    access: CanRead,
    db: Db,
    ingest_source_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> list[EvidenceOut]:
    """Uploaded evidence, newest first. Batches from live sources are listed only when asked
    for by source, since a forwarder can send thousands of them."""
    query = select(EvidenceItem).where(EvidenceItem.workspace_id == access.id)
    if ingest_source_id is None:
        query = query.where(EvidenceItem.ingest_source_id.is_(None))
    else:
        query = query.where(EvidenceItem.ingest_source_id == ingest_source_id).limit(limit)
    items = list(db.scalars(query.order_by(EvidenceItem.uploaded_at.desc())))
    return _evidence_out(db, items)


@router.get("/workspaces/{workspace_id}/evidence/{evidence_id}", response_model=EvidenceOut)
def get_evidence(evidence_id: uuid.UUID, access: CanRead, db: Db) -> EvidenceOut:
    return _evidence_out(db, [_get_evidence(db, access.id, evidence_id)])[0]


@router.patch("/workspaces/{workspace_id}/evidence/{evidence_id}", response_model=EvidenceOut)
def update_evidence(
    evidence_id: uuid.UUID, body: EvidenceUpdate, access: CanEdit, db: Db
) -> EvidenceOut:
    """Edit descriptive metadata. The file, its hash and its name cannot change."""
    item = _get_evidence(db, access.id, evidence_id)
    prior = audit.snapshot(item)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("derived_from_id") is not None:
        try:
            imports.check_parent(db, item, changes["derived_from_id"])
        except imports.ImportChoiceError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    if changes.get("investigation_id") is not None:
        inv = db.get(Investigation, changes["investigation_id"])
        if inv is None or inv.workspace_id != access.id:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown investigation.")
    for field, value in changes.items():
        setattr(item, field, value)
    _log(db, access, "evidence.updated", "evidence", item.id, prior, audit.snapshot(item))
    db.commit()
    return _evidence_out(db, [item])[0]


@router.get("/workspaces/{workspace_id}/evidence/{evidence_id}/content")
def download_evidence(evidence_id: uuid.UUID, access: CanRead, db: Db) -> FileResponse:
    """The original bytes, always as a download. Never rendered by the browser."""
    item = _get_evidence(db, access.id, evidence_id)
    if item.external_path and not evidence.verify_item(item):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This file was read in place from the log folder and is no longer there unchanged.",
        )
    _log(db, access, "evidence.downloaded", "evidence", item.id)
    db.commit()
    ascii_name = item.filename.encode("ascii", "replace").decode().replace('"', "_")
    return FileResponse(
        evidence.item_path(item),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{ascii_name}"; '
            f"filename*=UTF-8''{quote(item.filename)}",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Evidence-SHA256": item.sha256,
        },
    )


@router.get(
    "/workspaces/{workspace_id}/evidence/{evidence_id}/jobs", response_model=list[ImportJobOut]
)
def list_jobs(evidence_id: uuid.UUID, access: CanRead, db: Db) -> list[ImportJob]:
    item = _get_evidence(db, access.id, evidence_id)
    return list(
        db.scalars(
            select(ImportJob)
            .where(ImportJob.evidence_id == item.id)
            .order_by(ImportJob.created_at.desc())
        )
    )


@router.post("/workspaces/{workspace_id}/evidence/{evidence_id}/parse", response_model=ImportJobOut)
def parse_evidence(
    evidence_id: uuid.UUID, access: CanEdit, db: Db, body: ParseRequest | None = None
) -> ImportJob:
    """Queue parsing, or retry after a failure. A succeeded import is not repeated, so the same
    evidence never produces duplicate observations. A job still waiting is resubmitted.

    A CSV can be imported as flows with a chosen mapping profile (`format: flow_csv`,
    `profile`), including one Cartographer did not recognize on upload."""
    item = _get_evidence(db, access.id, evidence_id)
    body = body or ParseRequest()
    fmt = body.format or item.detected_format
    if fmt != item.detected_format and not (
        fmt == EvidenceFormat.FLOW_CSV and item.detected_format in imports.CSV_LIKE
    ):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Only a CSV file can be imported with a different format.",
        )
    if fmt == EvidenceFormat.UNKNOWN:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "No parser for this file's format yet."
        )
    options = None
    if fmt == EvidenceFormat.FLOW_CSV and (body.profile or body.format):
        try:
            options = imports.flow_options(db, access.id, item, body.profile)
        except imports.ImportChoiceError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    job = ingest.latest_jobs(db, [item.id]).get(item.id)
    if job is not None and job.status == JobStatus.SUCCEEDED:
        raise HTTPException(status.HTTP_409_CONFLICT, "This evidence was already imported.")
    if job is not None and job.status == JobStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, "This evidence is being imported now.")
    if job is not None and job.status == JobStatus.QUEUED and options is not None:
        # A waiting job is replaced when the analyst chooses a different mapping.
        job.status = JobStatus.FAILED
        job.error = "Replaced by a new import request."
        job.finished_at = datetime.now(UTC)
        job = None
    if job is None or job.status == JobStatus.FAILED:
        job = _start_job(db, access, item, fmt, options)
        db.commit()
    jobs.enqueue_ingest(job.id, job.created_by)
    return job


# --- observations ---------------------------------------------------------------------------


def _observations_out(db: Session, rows: list[HostObservation]) -> list[HostObservationOut]:
    if not rows:
        return []
    ids = [r.id for r in rows]
    services: dict[uuid.UUID, list[ServiceObservation]] = {}
    for svc in db.scalars(
        select(ServiceObservation)
        .where(ServiceObservation.host_observation_id.in_(ids))
        .order_by(ServiceObservation.protocol, ServiceObservation.port)
    ):
        services.setdefault(svc.host_observation_id, []).append(svc)
    files = dict(
        db.execute(
            select(EvidenceItem.id, EvidenceItem.filename).where(
                EvidenceItem.id.in_({r.evidence_id for r in rows})
            )
        ).all()
    )
    asset_ids = {r.suggested_asset_id for r in rows if r.suggested_asset_id}
    asset_names = (
        dict(db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids))).all())
        if asset_ids
        else {}
    )
    out = []
    for r in rows:
        row = HostObservationOut.model_validate(r)
        row.evidence_filename = files.get(r.evidence_id, "")
        row.suggested_asset_name = (
            asset_names.get(r.suggested_asset_id, "") if r.suggested_asset_id else ""
        )
        row.services = [ServiceObservationOut.model_validate(s) for s in services.get(r.id, [])]
        out.append(row)
    return out


@router.get("/workspaces/{workspace_id}/observations", response_model=Page[HostObservationOut])
def list_observations(
    access: CanRead,
    db: Db,
    state: ReviewState | None = ReviewState.PENDING,
    evidence_id: uuid.UUID | None = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[HostObservationOut]:
    query = select(HostObservation).where(HostObservation.workspace_id == access.id)
    if state is not None:
        query = query.where(HostObservation.review_state == state)
    if evidence_id is not None:
        query = query.where(HostObservation.evidence_id == evidence_id)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(
        db.scalars(
            query.order_by(HostObservation.created_at, HostObservation.label)
            .offset(offset)
            .limit(limit)
        )
    )
    return Page(items=_observations_out(db, rows), total=total, offset=offset, limit=limit)


def _identifiers(obs: HostObservation) -> list[tuple[IdentifierKind, str]]:
    return [(IdentifierKind(i["kind"]), i["value"]) for i in obs.data.get("identifiers", [])]


def _apply(
    db: Session,
    access: WorkspaceAccess,
    obs: HostObservation,
    action: str,
    asset_id: uuid.UUID | None = None,
    name: str | None = None,
    asset_type: str | None = None,
) -> str:
    """Record an analyst's review decision. Returns accepted, linked or rejected."""
    if obs.review_state != ReviewState.PENDING:
        raise HTTPException(status.HTTP_409_CONFLICT, "This observation was already reviewed.")
    prior = audit.snapshot(obs)
    now = datetime.now(UTC)
    outcome = "rejected"
    if action == "reject":
        obs.review_state = ReviewState.REJECTED
    else:
        if action == "link":
            if asset_id is None:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose the asset to link to."
                )
            asset = db.get(Asset, asset_id)
            if asset is None or asset.workspace_id != access.id:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown asset.")
            outcome = "linked"
        else:
            reported = obs.data.get("reported_type") or "unknown"
            crit = obs.data.get("reported_criticality") or "unknown"
            asset = Asset(
                workspace_id=access.id,
                name=(name or obs.label)[:300],
                asset_type=(asset_type or reported)[:64],
                description=str(obs.data.get("description", ""))[:20000],
                criticality=Criticality(crit)
                if crit in {c.value for c in Criticality}
                else Criticality.UNKNOWN,
                tags=list(obs.data.get("reported_tags", []))[:50],
                source_kind=obs.source_kind,
                created_by=access.actor.id,
                updated_by=access.actor.id,
            )
            db.add(asset)
            db.flush()
            seg_names = {s.lower() for s in obs.data.get("reported_segments", [])}
            if seg_names:
                segs = db.scalars(select(Segment).where(Segment.workspace_id == access.id))
                inventory.set_segments(
                    db, asset, [s.id for s in segs if s.name.lower() in seg_names]
                )
            _log(db, access, "asset.created", "asset", asset.id, new=audit.snapshot(asset))
            outcome = "accepted"
        created = inventory.add_identifiers(
            db,
            asset,
            _identifiers(obs),
            access.actor.id,
            source_kind=obs.source_kind,
            source_ref=f"evidence:{obs.evidence_id}",
        )
        for ident in created:
            ident.valid_from = obs.observed_at
        db.execute(
            update(ServiceObservation)
            .where(ServiceObservation.host_observation_id == obs.id)
            .values(asset_id=asset.id)
        )
        obs.asset_id = asset.id
        obs.review_state = ReviewState.ACCEPTED
    obs.reviewed_by = access.actor.id
    obs.reviewed_at = now
    _log(db, access, f"observation.{outcome}", "observation", obs.id, prior, audit.snapshot(obs))
    return outcome


def _get_observation(db: Session, workspace_id: uuid.UUID, obs_id: uuid.UUID) -> HostObservation:
    obs = db.get(HostObservation, obs_id)
    if obs is None or obs.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Observation not found.")
    return obs


@router.post(
    "/workspaces/{workspace_id}/observations/{observation_id}/review",
    response_model=HostObservationOut,
)
def review_observation(
    observation_id: uuid.UUID, body: ObservationReview, access: CanEdit, db: Db
) -> HostObservationOut:
    obs = _get_observation(db, access.id, observation_id)
    _apply(db, access, obs, body.action, body.asset_id, body.name, body.asset_type)
    db.commit()
    return _observations_out(db, [obs])[0]


@router.post("/workspaces/{workspace_id}/observations/review", response_model=BulkReviewResult)
def bulk_review(body: BulkReview, access: CanEdit, db: Db) -> BulkReviewResult:
    """accept_suggested links each observation to its suggested asset and skips those with no
    suggestion; accept_new creates an asset for each; reject rejects each."""
    counts = {"accepted": 0, "linked": 0, "rejected": 0, "skipped": 0}
    rows = db.scalars(
        select(HostObservation).where(
            HostObservation.workspace_id == access.id, HostObservation.id.in_(body.ids)
        )
    )
    for obs in rows:
        if obs.review_state != ReviewState.PENDING:
            counts["skipped"] += 1
            continue
        if body.action == "accept_suggested":
            if obs.suggested_asset_id is None:
                counts["skipped"] += 1
                continue
            counts[_apply(db, access, obs, "link", obs.suggested_asset_id)] += 1
        else:
            counts[_apply(db, access, obs, body.action)] += 1
    db.commit()
    return BulkReviewResult(**counts)


@router.get(
    "/workspaces/{workspace_id}/assets/{asset_id}/observations",
    response_model=list[HostObservationOut],
)
def asset_observations(asset_id: uuid.UUID, access: CanRead, db: Db) -> list[HostObservationOut]:
    """Evidence accepted for this asset, newest first, with the services each piece saw."""
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    rows = list(
        db.scalars(
            select(HostObservation)
            .where(HostObservation.asset_id == asset.id)
            .order_by(HostObservation.observed_at.desc().nulls_last())
        )
    )
    return _observations_out(db, rows)
