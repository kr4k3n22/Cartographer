"""Run a parser over stored evidence and record what it saw as observations for review."""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from cartographer.core import audit, automap, evidence, flows, inventory, review
from cartographer.core.identifiers import IdentifierError, normalize
from cartographer.core.models import (
    EvidenceFormat,
    EvidenceItem,
    HostObservation,
    IdentifierKind,
    IdentityEdge,
    IdentityObject,
    ImportJob,
    JobStatus,
    ServiceObservation,
    SourceKind,
    User,
    Workspace,
    WorkspaceMembership,
)
from cartographer.core.parsers import (
    ParseError,
    ParseResult,
    bloodhound,
    flow_csv,
    inventory_csv,
    nmap_xml,
    sysmon,
    zeek_capture,
    zeek_log,
)
from cartographer.core.permissions import Permission, allows

PARSERS: dict[EvidenceFormat, tuple[str, Callable[[Path], ParseResult] | None, SourceKind]] = {
    # Traffic sources are stored as conversations and events by zeek_capture.ingest; captures
    # are read through the packet analyzer service, logs and CSV exports from the file.
    EvidenceFormat.PCAP: (zeek_capture.VERSION, None, SourceKind.OBSERVATION),
    EvidenceFormat.ZEEK_LOG: (zeek_log.VERSION, None, SourceKind.OBSERVATION),
    EvidenceFormat.FLOW_CSV: (flow_csv.VERSION, None, SourceKind.OBSERVATION),
    EvidenceFormat.SYSMON: (sysmon.VERSION, None, SourceKind.OBSERVATION),
    # Directory collector output is stored as identity objects and potential-access edges.
    EvidenceFormat.BLOODHOUND: (bloodhound.VERSION, None, SourceKind.INVENTORY_IMPORT),
    EvidenceFormat.NMAP_XML: (nmap_xml.VERSION, nmap_xml.parse, SourceKind.OBSERVATION),
    EvidenceFormat.INVENTORY_CSV: (
        inventory_csv.VERSION,
        inventory_csv.parse,
        SourceKind.INVENTORY_IMPORT,
    ),
}


def parser_version(fmt: EvidenceFormat) -> str:
    return PARSERS[fmt][0]


def _suggest(
    db: Session, workspace_id: uuid.UUID, label: str, idents: list[tuple[IdentifierKind, str]]
) -> tuple[uuid.UUID | None, str]:
    """Best existing asset to link to, with the reason. A suggestion only; nothing is merged."""
    matches = inventory.find_duplicates(db, workspace_id, label, idents)
    if not matches:
        return None, ""

    def strength(reason: str) -> int:
        return 0 if "IP" in reason and ";" not in reason else 1

    asset, reason = max(matches, key=lambda m: strength(m[1]))
    if len(matches) > 1:
        reason += f" ({len(matches)} candidate assets)"
    return asset.id, reason[:300]


def _already_proposed(
    db: Session, item: EvidenceItem, idents: list[tuple[IdentifierKind, str]]
) -> bool:
    """A live source sends the same hosts in every batch. A host is proposed again only when
    it brings an identifier that no earlier batch from the same source proposed with it."""
    wanted = [{"kind": k.value, "value": v} for k, v in idents]
    found = db.scalar(
        select(HostObservation.id)
        .join(EvidenceItem, EvidenceItem.id == HostObservation.evidence_id)
        .where(
            EvidenceItem.ingest_source_id == item.ingest_source_id,
            HostObservation.workspace_id == item.workspace_id,
            HostObservation.data.contains({"identifiers": wanted}),
        )
        .limit(1)
    )
    return found is not None


def run_job(db: Session, job_id: uuid.UUID) -> ImportJob:
    """Parse the job's evidence. The session must carry the job creator's user id (RLS)."""
    job = db.get(ImportJob, job_id)
    if job is None:
        raise LookupError(f"Import job {job_id} not found or not visible to this user.")
    if job.status != JobStatus.QUEUED:
        return job
    job.status = JobStatus.RUNNING
    job.started_at = datetime.now(UTC)
    db.commit()
    item = db.get(EvidenceItem, job.evidence_id)
    assert item is not None
    _, parse, source_kind = PARSERS[job.parser]
    try:
        if not evidence.verify_item(item):
            raise ParseError(
                "The file read in place is gone or changed since it was read."
                if item.external_path
                else "Stored file no longer matches its recorded SHA-256."
            )
        if job.parser == EvidenceFormat.PCAP:
            job.stats = {"stage": "Zeek is reconstructing sessions"}
            db.commit()
            result = zeek_capture.ingest(db, job, item)
        elif job.parser == EvidenceFormat.ZEEK_LOG:
            path = evidence.item_path(item)
            result = zeek_capture.ingest(db, job, item, zeek_log.records(path, item.filename))
        elif job.parser == EvidenceFormat.SYSMON:
            path = evidence.item_path(item)
            result = zeek_capture.ingest(db, job, item, sysmon.records(path))
        elif job.parser == EvidenceFormat.BLOODHOUND:
            result = _bloodhound(db, job, item)
        elif job.parser == EvidenceFormat.FLOW_CSV:
            mapping = job.options.get("mapping")
            if not isinstance(mapping, dict):
                raise ParseError("No column mapping was chosen for this CSV.")
            source = flow_csv.records(
                evidence.item_path(item), mapping, str(job.options.get("profile_name", ""))
            )
            result = zeek_capture.ingest(db, job, item, source)
        elif parse is None:
            raise ParseError("No parser for this format.")
        else:
            result = parse(evidence.item_path(item))
    except ParseError as exc:
        return _finish(db, job, JobStatus.FAILED, error=str(exc))
    except Exception as exc:
        return _finish(db, job, JobStatus.FAILED, error=f"Parser error: {type(exc).__name__}.")

    warnings = list(result.warnings)
    stats = dict(result.stats)
    suggested = 0
    already = 0
    for host in result.hosts:
        idents: list[tuple[IdentifierKind, str]] = []
        for kind, raw in host.identifiers:
            try:
                k = IdentifierKind(kind)
                idents.append((k, normalize(k, raw)))
            except (ValueError, IdentifierError) as exc:
                warnings.append(f"{host.label}: dropped identifier ({exc}).")
        if item.ingest_source_id is not None and _already_proposed(db, item, idents):
            already += 1
            continue
        asset_id, reason = _suggest(db, job.workspace_id, host.label, idents)
        suggested += asset_id is not None
        data = dict(host.data)
        data["identifiers"] = [{"kind": k.value, "value": v} for k, v in idents]
        obs = HostObservation(
            workspace_id=job.workspace_id,
            evidence_id=item.id,
            job_id=job.id,
            source_kind=source_kind,
            observed_at=host.observed_at or item.collected_at,
            label=host.label[:300],
            data=data,
            suggested_asset_id=asset_id,
            suggestion_reason=reason,
        )
        db.add(obs)
        db.flush()
        for svc in host.services:
            db.add(
                ServiceObservation(
                    workspace_id=job.workspace_id,
                    host_observation_id=obs.id,
                    evidence_id=item.id,
                    observed_at=obs.observed_at,
                    protocol=svc.protocol,
                    port=svc.port,
                    state=svc.state,
                    service_name=svc.service_name,
                    product=svc.product,
                    version=svc.version,
                    extra_info=svc.extra_info,
                    method=svc.method,
                )
            )
    stats["observations"] = len(result.hosts) - already
    if item.ingest_source_id is not None:
        stats["hosts_already_proposed"] = already
    stats["with_suggested_match"] = suggested
    if job.parser == EvidenceFormat.SYSMON or job.parser in flows.NETWORK:
        db.flush()
        stats["matched_flows"] = flows.match_evidence(db, item, job.parser)
    job = _finish(db, job, JobStatus.SUCCEEDED, stats=stats, warnings=warnings)
    if stats["observations"] or job.parser in flows.NETWORK:
        _auto_build(db, job)
    return job


def _auto_build(db: Session, job: ImportJob) -> None:
    """Put what the import proposed on the workspace's automatically built map (ADR 0032).

    Runs after the import has been committed, in its own transaction, as the user (or live
    source service account) that created the job, and only while that account may still edit
    the workspace. A failure here is recorded on the job and never fails the import.
    """
    row = db.execute(
        select(Workspace.auto_map, WorkspaceMembership.role, User)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(Workspace.id == job.workspace_id, User.id == job.created_by)
    ).first()
    if row is None:
        return
    enabled, role, user = row
    if not enabled or not user.is_active or not allows(role, Permission.EDIT):
        return
    actor = review.Reviewer(job.workspace_id, user.id, user.username)
    try:
        # One build at a time per workspace, so parallel batches don't create the same
        # inferred segment twice.
        db.execute(select(func.pg_advisory_xact_lock(func.hashtext(f"automap:{job.workspace_id}"))))
        result = automap.build(db, actor, evidence_ids=[job.evidence_id])
        summary: dict[str, object] = {
            "map_id": str(result.map_id),
            "accepted": result.accepted,
            "linked": result.linked,
            "left_for_review": result.left_for_review,
            "placed": result.placed,
            "segments_created": result.segments_created,
            "gateways": len(result.gateways),
            "relationships_created": result.relationships_created,
        }
        job.stats = {**job.stats, "auto_map": summary}
        if result.truncated:
            job.warnings = [
                *job.warnings,
                f"Automatic map building handled the first {automap.MAX_OBSERVATIONS} hosts; "
                "use Map it on this evidence to continue.",
            ]
        db.commit()
    except Exception as exc:
        db.rollback()
        fresh = db.get(ImportJob, job.id)
        if fresh is None:
            return
        fresh.warnings = [
            *fresh.warnings,
            f"Automatic map building failed ({type(exc).__name__}); the import itself is "
            "complete. Use Map it to try again.",
        ]
        db.commit()


def _bloodhound(db: Session, job: ImportJob, item: EvidenceItem) -> ParseResult:
    parsed = bloodhound.parse(evidence.item_path(item))
    ref = {"workspace_id": job.workspace_id, "evidence_id": item.id, "job_id": job.id}
    objects = [
        {
            **ref,
            "sid": o.sid,
            "object_type": o.object_type,
            "name": o.name,
            "domain": o.domain,
            "sam": o.sam,
            "enabled": o.enabled,
            "admin_count": o.admin_count,
        }
        for o in parsed.objects
    ]
    edges = [{**ref, "kind": k, "source_sid": s, "target_sid": t} for k, s, t in parsed.edges]
    for start in range(0, len(objects), 5000):
        db.execute(insert(IdentityObject), objects[start : start + 5000])
    for start in range(0, len(edges), 5000):
        db.execute(insert(IdentityEdge), edges[start : start + 5000])
    counts: dict[str, int] = {}
    for k, _s, _t in parsed.edges:
        counts[k] = counts.get(k, 0) + 1
    return ParseResult(
        hosts=[],
        stats={"bloodhound_type": parsed.file_type, "identities": len(objects), **counts},
        warnings=parsed.warnings,
    )


def _finish(
    db: Session,
    job: ImportJob,
    status: JobStatus,
    *,
    error: str = "",
    stats: dict[str, object] | None = None,
    warnings: list[str] | None = None,
) -> ImportJob:
    if status == JobStatus.FAILED:
        db.rollback()
        job = db.get(ImportJob, job.id) or job
    job.status = status
    job.finished_at = datetime.now(UTC)
    job.error = error[:2000]
    job.stats = stats or {}
    job.warnings = [w[:500] for w in (warnings or [])[:200]]
    audit.record(
        db,
        action=f"import.{status.value}",
        actor_id=job.created_by,
        actor_name="worker",
        workspace_id=job.workspace_id,
        object_type="import_job",
        object_id=job.id,
        new={"parser": job.parser.value, "status": status.value, "error": job.error,
             "stats": job.stats},
    )  # fmt: skip
    db.commit()
    return job


def latest_jobs(db: Session, evidence_ids: list[uuid.UUID]) -> dict[uuid.UUID, ImportJob]:
    out: dict[uuid.UUID, ImportJob] = {}
    if evidence_ids:
        rows = db.scalars(
            select(ImportJob)
            .where(ImportJob.evidence_id.in_(evidence_ids))
            .order_by(ImportJob.created_at)
        )
        for job in rows:
            out[job.evidence_id] = job
    return out
