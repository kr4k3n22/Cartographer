"""Worker tasks."""

import uuid
from typing import Any

from cartographer.core import (
    ai,
    baseline,
    device_id,
    discovery,
    folder_sources,
    ingest,
    ip_reference,
    jobs,
    mapai,
    vulns,
)
from cartographer.core.db import new_session
from cartographer.core.models import AiMapRun, ScanJob, User
from cartographer.worker.app import celery_app

INGEST_TASK = "cartographer.ingest_evidence"


@celery_app.task(name="cartographer.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    """Round-trip check used by the worker health probe and integration tests."""
    return "pong"


@celery_app.task(name=INGEST_TASK)  # type: ignore[untyped-decorator]
def ingest_evidence(job_id: str, user_id: str) -> str:
    """Parse one evidence item. Runs with the uploader's identity so row-level security applies."""
    with new_session(uuid.UUID(user_id)) as db:
        job = ingest.run_job(db, uuid.UUID(job_id))
        status, workspace_id = job.status.value, job.workspace_id
    if status == "succeeded":
        jobs.enqueue_device_identification(workspace_id, uuid.UUID(user_id))
        jobs.enqueue_baseline_follow(workspace_id)
    return status


@celery_app.task(name="cartographer.identify_devices")  # type: ignore[untyped-decorator]
def identify_devices(workspace_id: str, user_id: str) -> int:
    """Refresh device identification for a workspace after imports, as the importing user, so
    row-level security applies. Returns how many assets were identified."""
    with new_session(uuid.UUID(user_id)) as db:
        user = db.get(User, uuid.UUID(user_id))
        if user is None:
            return 0
        result = device_id.run(db, uuid.UUID(workspace_id), user.id, user.username,
                               trigger="import")  # fmt: skip
        db.commit()
        return result.identified


@celery_app.task(name="cartographer.compute_baseline")  # type: ignore[untyped-decorator]
def compute_baseline(baseline_id: str, user_id: str) -> str:
    """Compute a baseline as the analyst who asked for it, so row-level security applies."""
    with new_session(uuid.UUID(user_id)) as db:
        return baseline.compute(db, uuid.UUID(baseline_id)).status.value


@celery_app.task(name="cartographer.follow_baselines")  # type: ignore[untyped-decorator]
def follow_baselines(workspace_id: str | None = None) -> int:
    """Read finished imports into the baselines that follow new data, in one workspace or in
    all of them (periodic). Each baseline is updated as the analyst who created it, so row-level
    security applies. Returns how many imports were read."""
    with new_session() as db:
        targets = baseline.following(db, uuid.UUID(workspace_id) if workspace_id else None)
    read = 0
    more = False
    for baseline_id, user_id in targets:
        with new_session(user_id) as db:
            result = baseline.follow(db, baseline_id)
        read += result.imports
        more = more or result.more
    if more and workspace_id:
        follow_baselines.delay(workspace_id)
    return read


@celery_app.task(name="cartographer.load_ip_reference")  # type: ignore[untyped-decorator]
def load_ip_reference(set_id: str, user_id: str) -> str:
    """Load an operator-supplied ASN/country file as the administrator who chose it."""
    with new_session(uuid.UUID(user_id)) as db:
        return ip_reference.load(db, uuid.UUID(set_id)).status


@celery_app.task(name="cartographer.load_vuln_set")  # type: ignore[untyped-decorator]
def load_vuln_set(set_id: str, user_id: str) -> str:
    """Load an operator-supplied NVD feed or KEV catalog as the administrator who chose it."""
    with new_session(uuid.UUID(user_id)) as db:
        return vulns.load(db, uuid.UUID(set_id)).status


@celery_app.task(name="cartographer.run_scan", bind=True, max_retries=240)  # type: ignore[untyped-decorator]
def run_scan(self: Any, job_id: str, user_id: str) -> str:
    """Run an authorized scan as the analyst who asked for it. Waits while the scanner is busy
    with another job (up to two hours), then gives up."""
    with new_session(uuid.UUID(user_id)) as db:
        result = discovery.run(db, uuid.UUID(job_id))
        if result is discovery.RETRY:
            if self.request.retries >= self.max_retries:
                job = db.get(ScanJob, uuid.UUID(job_id))
                if job is not None:
                    discovery.finish(db, job, "failed", "The scanner stayed busy for two hours.")
                return "failed"
            raise self.retry(countdown=30)
        assert isinstance(result, ScanJob)
        return result.status


@celery_app.task(name="cartographer.run_ai_request")  # type: ignore[untyped-decorator]
def run_ai_request(request_id: str, user_id: str) -> str:
    """Send one AI request to the model as the analyst who asked, so row-level security
    applies."""
    with new_session(uuid.UUID(user_id)) as db:
        req = ai.run(db, uuid.UUID(request_id))
        result = req.status
        # Map proposal runs send their parts one at a time (ADR 0034).
        if req.feature == mapai.FEATURE and req.subject_id is not None:
            nxt = mapai.next_queued(db, req.subject_id)
            if nxt is not None and not jobs.enqueue_ai(nxt, uuid.UUID(user_id)):
                run = db.get(AiMapRun, req.subject_id)
                if run is not None:
                    mapai.fail_queued(
                        db,
                        run,
                        "The job queue could not be reached. Nothing was sent to the model.",
                    )
                    db.commit()
        return result


@celery_app.task(name="cartographer.scan_folder_source")  # type: ignore[untyped-decorator]
def scan_folder_source(source_id: str, user_id: str) -> dict[str, int]:
    """Read new log files from one folder source, as its service account."""
    with new_session(uuid.UUID(user_id)) as db:
        r = folder_sources.scan(db, uuid.UUID(source_id))
    return {"read": r.read, "duplicate": r.duplicate, "skipped": r.skipped, "failed": r.failed}


@celery_app.task(name="cartographer.scan_folder_sources")  # type: ignore[untyped-decorator]
def scan_folder_sources() -> int:
    """Periodic: queue a scan of every active folder source."""
    with new_session() as db:
        sources = folder_sources.active_sources(db)
    for source_id, user_id in sources:
        scan_folder_source.delay(str(source_id), str(user_id))
    return len(sources)
