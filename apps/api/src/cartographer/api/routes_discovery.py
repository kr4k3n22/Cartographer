"""Active discovery (M5): authorized scopes, scan jobs and the result hand-over (ADR 0014).

Workspace administrators decide which ranges may be scanned and who may scan. A permitted
analyst asks for a scan with an authorization reference; the worker runs it through the
operator-built scanner container, and the API stores Nmap's XML as evidence and parses it like
an uploaded scan. Nothing a scan finds changes the inventory until an analyst accepts it.
"""

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.requests import ClientDisconnect

from cartographer.api.deps import CanEdit, CanManage, CanRead, Db, WorkspaceAccess
from cartographer.api.schemas import (
    DiscoveryScopeCreate,
    DiscoveryScopeOut,
    DiscoveryStatus,
    MemberOut,
    MemberScanning,
    ScanJobCreate,
    ScanJobOut,
    ScannerState,
    ScanProfileOut,
)
from cartographer.core import audit, discovery, evidence, ingest, jobs, tokens
from cartographer.core.models import (
    DiscoveryScope,
    EvidenceFormat,
    EvidenceItem,
    HostObservation,
    ImportJob,
    ScanJob,
    User,
    WorkspaceMembership,
    WorkspaceRole,
)
from cartographer.core.permissions import Permission, allows
from cartographer.core.settings import get_settings

router = APIRouter(tags=["discovery"])

MAX_RESULT_BYTES = 64 * 1024**2


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    object_type: str,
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
        object_type=object_type,
        object_id=obj_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _can_scan(db: Session, access: WorkspaceAccess) -> bool:
    if not allows(access.role, Permission.EDIT):
        return False
    m = db.get(WorkspaceMembership, (access.id, access.actor.id))
    return bool(m and m.can_scan)


def _names(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    return {
        u.id: u.display_name or u.username for u in db.scalars(select(User).where(User.id.in_(ids)))
    }


def _scanner() -> tuple[ScannerState, dict[str, Any]]:
    try:
        h = discovery.scanner_health()
    except discovery.ScannerError as exc:
        return ScannerState(reachable=False, error=str(exc)), {}
    state = ScannerState(
        reachable=True,
        nmap_version=str(h.get("nmap", ""))[:64],
        allowed=[str(a)[:50] for a in h.get("allowed", []) if isinstance(a, str)][:256],
        raw=bool(h.get("raw", False)),
        max_addresses=int(h.get("max_addresses", 0) or 0),
        max_rate=int(h.get("max_rate", 0) or 0),
    )
    profiles = h.get("profiles")
    return state, profiles if isinstance(profiles, dict) else {}


@router.get("/workspaces/{workspace_id}/discovery/status", response_model=DiscoveryStatus)
def discovery_status(access: CanRead, db: Db) -> DiscoveryStatus:
    settings = get_settings()
    if settings.discovery_enabled:
        scanner, available = _scanner()
    else:
        scanner, available = ScannerState(reachable=False, error="Discovery is turned off."), {}
    return DiscoveryStatus(
        enabled=settings.discovery_enabled,
        scanner=scanner,
        profiles=[
            ScanProfileOut(
                id=k,
                label=p.label,
                description=p.description,
                ports=p.ports,
                needs_raw=p.raw,
                available=bool(available.get(k, False)),
            )
            for k, p in discovery.PROFILES.items()
        ],
        can_scan=_can_scan(db, access),
        can_manage=allows(access.role, Permission.MANAGE),
        max_addresses=settings.scan_max_addresses,
        max_rate=settings.scan_max_rate,
    )


# --- scopes -----------------------------------------------------------------------------------


def _scope_out(db: Session, scopes: list[DiscoveryScope]) -> list[DiscoveryScopeOut]:
    names = _names(db, {s.created_by for s in scopes})
    return [
        DiscoveryScopeOut(
            id=s.id,
            cidr=s.cidr,
            kind=s.kind,
            label=s.label,
            created_at=s.created_at,
            created_by_name=names.get(s.created_by, ""),
        )
        for s in scopes
    ]


def _scopes(db: Session, workspace_id: uuid.UUID) -> list[DiscoveryScope]:
    return list(
        db.scalars(
            select(DiscoveryScope)
            .where(DiscoveryScope.workspace_id == workspace_id)
            .order_by(DiscoveryScope.kind, DiscoveryScope.cidr)
        )
    )


@router.get("/workspaces/{workspace_id}/discovery/scopes", response_model=list[DiscoveryScopeOut])
def list_scopes(access: CanRead, db: Db) -> list[DiscoveryScopeOut]:
    return _scope_out(db, _scopes(db, access.id))


@router.post(
    "/workspaces/{workspace_id}/discovery/scopes",
    response_model=DiscoveryScopeOut,
    status_code=status.HTTP_201_CREATED,
)
def add_scope(body: DiscoveryScopeCreate, access: CanManage, db: Db) -> DiscoveryScopeOut:
    """Authorize a range for discovery, or mark one that must never be scanned."""
    try:
        net = discovery.parse_network(body.cidr)
    except discovery.ScopeError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    if body.kind == "allow" and net.num_addresses > get_settings().scan_max_addresses * 16:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"{net} is too large to authorize as one range; add the subnets you mean.",
        )
    scope = DiscoveryScope(
        workspace_id=access.id,
        cidr=str(net),
        kind=body.kind,
        label=body.label,
        created_by=access.actor.id,
    )
    db.add(scope)
    try:
        db.flush()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "That range is already listed.") from exc
    _log(
        db, access, "discovery_scope.added", "discovery_scope", scope.id, new=audit.snapshot(scope)
    )
    db.commit()
    return _scope_out(db, [scope])[0]


@router.delete(
    "/workspaces/{workspace_id}/discovery/scopes/{scope_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_scope(scope_id: uuid.UUID, access: CanManage, db: Db) -> None:
    """Remove a range. Jobs already queued keep the targets they were checked against; cancel
    them if they must not run."""
    scope = db.get(DiscoveryScope, scope_id)
    if scope is None or scope.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Range not found.")
    prior = audit.snapshot(scope)
    db.delete(scope)
    _log(db, access, "discovery_scope.removed", "discovery_scope", scope_id, prior=prior)
    db.commit()


# --- who may scan -----------------------------------------------------------------------------


@router.put("/workspaces/{workspace_id}/members/{user_id}/scanning", response_model=MemberOut)
def set_scanning(user_id: uuid.UUID, body: MemberScanning, access: CanManage, db: Db) -> MemberOut:
    m = db.get(WorkspaceMembership, (access.id, user_id))
    user = db.get(User, user_id)
    if m is None or user is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "That user is not a member of this workspace."
        )
    if user.is_service:
        raise HTTPException(status.HTTP_409_CONFLICT, "Live source accounts cannot scan.")
    if body.allowed and m.role == WorkspaceRole.REVIEWER:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Reviewers cannot scan; give them an analyst role first."
        )
    if m.can_scan != body.allowed:
        prior = {"can_scan": m.can_scan}
        m.can_scan = body.allowed
        _log(
            db,
            access,
            "workspace.member_scanning",
            "user",
            user_id,
            prior,
            {"can_scan": m.can_scan},
        )
        db.commit()
    return MemberOut(
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=m.role,
        is_service=user.is_service,
        can_scan=m.can_scan,
    )


# --- scan jobs --------------------------------------------------------------------------------


def _job_out(db: Session, items: list[ScanJob]) -> list[ScanJobOut]:
    names = _names(db, {j.requested_by for j in items})
    import_ids = [j.import_job_id for j in items if j.import_job_id]
    states: dict[uuid.UUID, str] = {}
    counts: dict[uuid.UUID, int] = {}
    if import_ids:
        for ij in db.scalars(select(ImportJob).where(ImportJob.id.in_(import_ids))):
            states[ij.id] = ij.status.value
    ev_ids = [j.evidence_id for j in items if j.evidence_id]
    if ev_ids:
        for ev, n in db.execute(
            select(HostObservation.evidence_id, func.count())
            .where(HostObservation.evidence_id.in_(ev_ids))
            .group_by(HostObservation.evidence_id)
        ).all():
            counts[ev] = n
    out = []
    for j in items:
        out.append(
            ScanJobOut(
                id=j.id,
                profile=j.profile,
                targets=j.targets,
                exclusions=j.exclusions,
                ports=j.ports,
                max_rate=j.max_rate,
                host_timeout=j.host_timeout,
                address_count=j.address_count,
                authorization=j.authorization,
                status=j.status,
                cancel_requested=j.cancel_requested,
                requested_at=j.requested_at,
                requested_by=j.requested_by,
                requested_by_name=names.get(j.requested_by, ""),
                started_at=j.started_at,
                finished_at=j.finished_at,
                error=j.error,
                scanner_version=j.scanner_version,
                evidence_id=j.evidence_id,
                import_job_id=j.import_job_id,
                import_status=states.get(j.import_job_id) if j.import_job_id else None,
                observations=counts.get(j.evidence_id, 0) if j.evidence_id else 0,
            )
        )
    return out


@router.get("/workspaces/{workspace_id}/scan-jobs", response_model=list[ScanJobOut])
def list_jobs(access: CanRead, db: Db) -> list[ScanJobOut]:
    items = list(
        db.scalars(
            select(ScanJob)
            .where(ScanJob.workspace_id == access.id)
            .order_by(ScanJob.requested_at.desc())
            .limit(100)
        )
    )
    return _job_out(db, items)


@router.post(
    "/workspaces/{workspace_id}/scan-jobs",
    response_model=ScanJobOut,
    status_code=status.HTTP_201_CREATED,
)
def create_job(body: ScanJobCreate, access: CanEdit, db: Db) -> ScanJobOut:
    settings = get_settings()
    if not settings.discovery_enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Active discovery is turned off on this server (CARTOGRAPHER_DISCOVERY_ENABLED).",
        )
    if not _can_scan(db, access):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "You have not been granted scanning in this workspace. A workspace administrator "
            "can grant it on the Members page.",
        )
    if not body.acknowledged:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Confirm that you are authorized to scan these targets.",
        )
    scopes = _scopes(db, access.id)
    try:
        plan = discovery.plan(
            targets=body.targets,
            exclusions=body.exclusions,
            profile=body.profile,
            ports=body.ports,
            allow=[s.cidr for s in scopes if s.kind == "allow"],
            exclude=[s.cidr for s in scopes if s.kind == "exclude"],
            max_addresses=settings.scan_max_addresses,
        )
    except discovery.ScopeError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    if body.max_rate > settings.scan_max_rate:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"The rate limit is {settings.scan_max_rate} packets per second.",
        )
    # Check the scanner's own limits now, so a refusal is explained here and not hours later.
    scanner, available = _scanner()
    if not scanner.reachable:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, scanner.error)
    if not available.get(body.profile, False):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "The scanner cannot run this profile (it needs raw sockets, which are off by default).",
        )
    reach = []
    for a in scanner.allowed:
        try:
            reach.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            continue
    for t in plan.targets:
        net = ipaddress.ip_network(t)
        if not any(net.version == r.version and net.subnet_of(r) for r in reach):  # type: ignore[arg-type]
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"{net} is authorized here but outside the ranges the operator let the scanner "
                "reach (CARTOGRAPHER_SCANNER_ALLOWED).",
            )
    if scanner.max_rate and body.max_rate > scanner.max_rate:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"The scanner's rate limit is {scanner.max_rate} packets per second.",
        )
    if scanner.max_addresses and plan.address_count > scanner.max_addresses:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"The scanner takes at most {scanner.max_addresses} addresses per scan.",
        )
    job = ScanJob(
        workspace_id=access.id,
        profile=body.profile,
        targets=plan.targets,
        exclusions=plan.exclusions,
        ports=plan.ports,
        max_rate=body.max_rate,
        host_timeout=body.host_timeout,
        address_count=plan.address_count,
        authorization=body.authorization,
        requested_by=access.actor.id,
    )
    db.add(job)
    db.flush()
    _log(db, access, "scan_job.requested", "scan_job", job.id, new=audit.snapshot(job))
    db.commit()
    db.refresh(job)
    if not jobs.enqueue_scan(job.id, access.actor.id):
        job.status = "failed"
        job.error = "The job queue could not be reached. Nothing was scanned; ask again."
        job.finished_at = datetime.now(UTC)
        db.commit()
    return _job_out(db, [job])[0]


@router.post("/workspaces/{workspace_id}/scan-jobs/{job_id}/cancel", response_model=ScanJobOut)
def cancel_job(job_id: uuid.UUID, access: CanEdit, db: Db) -> ScanJobOut:
    job = db.get(ScanJob, job_id)
    if job is None or job.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found.")
    if job.requested_by != access.actor.id and not (
        allows(access.role, Permission.MANAGE) or _can_scan(db, access)
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only the requester, people who can scan, and workspace administrators can cancel.",
        )
    if job.status in ("queued", "running") and not job.cancel_requested:
        prior = {"status": job.status, "cancel_requested": False}
        job.cancel_requested = True
        job.cancelled_by = access.actor.id
        if job.status == "queued":
            job.status = "cancelled"
            job.finished_at = datetime.now(UTC)
        _log(
            db,
            access,
            "scan_job.cancelled",
            "scan_job",
            job.id,
            prior,
            {"status": job.status, "cancel_requested": True},
        )
        db.commit()
        discovery.scanner_cancel(job.id)
    return _job_out(db, [job])[0]


# --- result hand-over from the worker ---------------------------------------------------------


def _unauthorized() -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Invalid scan result token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.post("/scan-results/{job_id}", status_code=status.HTTP_202_ACCEPTED)
async def receive_result(job_id: uuid.UUID, request: Request, db: Db) -> dict[str, str]:
    """The worker posts Nmap's XML here with the job's one-time token. The XML is stored
    unchanged as evidence and parsed like an uploaded Nmap file."""
    scheme, _, presented = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        raise _unauthorized()
    row = db.execute(
        text("SELECT workspace_id, requested_by FROM scan_job_for_token(:j, :h)"),
        {"j": job_id, "h": tokens.token_hash(presented.strip())},
    ).first()
    db.commit()
    if row is None:
        raise _unauthorized()
    workspace_id, requested_by = row
    db.info["user_id"] = requested_by
    declared = request.headers.get("content-length", "")
    if not declared.isdigit() or not 0 < int(declared) <= MAX_RESULT_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Scan result missing or too large.")
    try:
        stored = await evidence.store_stream(request.stream(), int(declared))
    except (evidence.UploadTooLargeError, evidence.IncompleteUploadError, ClientDisconnect) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The scan result was incomplete.") from exc
    if not stored.head.lstrip().startswith(b"<?xml"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "The result is not Nmap XML.")

    job = db.get(ScanJob, job_id)
    if job is None or job.status != "running":
        raise _unauthorized()
    now = datetime.now(UTC)
    item = db.scalar(
        select(EvidenceItem).where(
            EvidenceItem.workspace_id == workspace_id, EvidenceItem.sha256 == stored.sha256
        )
    )
    import_job: ImportJob | None = None
    if item is None:
        item = EvidenceItem(
            workspace_id=workspace_id,
            filename=f"scan-{job.profile}-{now.strftime('%Y%m%dT%H%M%SZ')}.xml",
            size_bytes=stored.size,
            sha256=stored.sha256,
            detected_format=EvidenceFormat.NMAP_XML,
            description=f"Active discovery: {discovery.PROFILES[job.profile].label} of "
            + ", ".join(job.targets[:5])
            + (f" and {len(job.targets) - 5} more" if len(job.targets) > 5 else ""),
            source_description=f"Scan job {job.id}, authorization: {job.authorization}"[:2000],
            collected_at=now,
            uploaded_by=requested_by,
        )
        db.add(item)
        db.flush()
        import_job = ImportJob(
            workspace_id=workspace_id,
            evidence_id=item.id,
            parser=EvidenceFormat.NMAP_XML,
            parser_version=ingest.parser_version(EvidenceFormat.NMAP_XML),
            created_by=requested_by,
            options={},
        )
        db.add(import_job)
        db.flush()
    prior = {"status": job.status}
    job.status = "succeeded"
    job.finished_at = now
    job.result_token_hash = None
    job.evidence_id = item.id
    job.import_job_id = import_job.id if import_job else None
    job.scanner_version = request.headers.get("x-nmap-version", "")[:64]
    user = db.get(User, requested_by)
    audit.record(
        db,
        action="scan_job.succeeded",
        actor_id=requested_by,
        actor_name=user.username if user else "",
        workspace_id=workspace_id,
        object_type="scan_job",
        object_id=job.id,
        prior=prior,
        new={"status": "succeeded", "evidence_id": str(item.id), "sha256": stored.sha256},
        correlation_id=request.state.correlation_id,
    )
    db.commit()
    if import_job is not None:
        jobs.enqueue_ingest(import_job.id, requested_by)
    return {"evidence_id": str(item.id)}
