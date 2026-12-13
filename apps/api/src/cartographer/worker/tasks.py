"""Worker tasks."""

import uuid

from cartographer.core import ingest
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
