"""Hand import jobs to the worker."""

import logging
import uuid

from cartographer.worker.app import celery_app

log = logging.getLogger(__name__)


def enqueue_ingest(job_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send the job to the queue. Returns False if the queue is unreachable; the job stays
    queued in the database and can be resubmitted with the retry endpoint."""
    try:
        celery_app.send_task(
            "cartographer.ingest_evidence", args=[str(job_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue import job %s", job_id, exc_info=True)
        return False
    return True
