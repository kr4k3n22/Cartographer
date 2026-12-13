"""Worker tasks."""

import uuid

from cartographer.core import baseline, ingest, ip_reference
from cartographer.core.db import new_session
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
        return job.status.value


@celery_app.task(name="cartographer.compute_baseline")  # type: ignore[untyped-decorator]
def compute_baseline(baseline_id: str, user_id: str) -> str:
    """Compute a baseline as the analyst who asked for it, so row-level security applies."""
    with new_session(uuid.UUID(user_id)) as db:
        return baseline.compute(db, uuid.UUID(baseline_id)).status.value


@celery_app.task(name="cartographer.load_ip_reference")  # type: ignore[untyped-decorator]
def load_ip_reference(set_id: str, user_id: str) -> str:
    """Load an operator-supplied ASN/country file as the administrator who chose it."""
    with new_session(uuid.UUID(user_id)) as db:
        return ip_reference.load(db, uuid.UUID(set_id)).status
