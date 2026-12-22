"""Hand import jobs to the worker."""

import logging
import uuid

import redis

from cartographer.core.settings import get_settings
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


def enqueue_baseline(baseline_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send a baseline to the worker. False if the queue is unreachable; it stays queued."""
    try:
        celery_app.send_task(
            "cartographer.compute_baseline", args=[str(baseline_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue baseline %s", baseline_id, exc_info=True)
        return False
    return True


def enqueue_vuln_set(set_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send an NVD or KEV file to the worker to load. False if the queue is unreachable."""
    try:
        celery_app.send_task(
            "cartographer.load_vuln_set", args=[str(set_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue vulnerability set %s", set_id, exc_info=True)
        return False
    return True


def enqueue_ip_reference(set_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send an ASN/country database to the worker to load. False if the queue is unreachable."""
    try:
        celery_app.send_task(
            "cartographer.load_ip_reference", args=[str(set_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue reference set %s", set_id, exc_info=True)
        return False
    return True


def enqueue_scan(job_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send a scan job to the worker. False if the queue is unreachable."""
    try:
        celery_app.send_task("cartographer.run_scan", args=[str(job_id), str(user_id)], retry=False)
    except Exception:
        log.warning("Could not enqueue scan job %s", job_id, exc_info=True)
        return False
    return True


def enqueue_ai(request_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Send an AI request to the worker. False if the queue is unreachable."""
    try:
        celery_app.send_task(
            "cartographer.run_ai_request", args=[str(request_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue AI request %s", request_id, exc_info=True)
        return False
    return True


def enqueue_folder_scan(source_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Ask the worker to scan one folder source now. False if the queue is unreachable; the
    periodic scan picks it up anyway."""
    try:
        celery_app.send_task(
            "cartographer.scan_folder_source", args=[str(source_id), str(user_id)], retry=False
        )
    except Exception:
        log.warning("Could not enqueue folder scan %s", source_id, exc_info=True)
        return False
    return True


DEVICE_ID_DELAY = 30


def enqueue_device_identification(workspace_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    """Refresh device identification shortly after an import (ADR 0033). Imports that finish
    close together share one run: the first one sets a short-lived key and queues the run with
    a delay; the others see the key and do nothing. False if nothing was queued."""
    try:
        client = redis.Redis.from_url(str(get_settings().queue_url), socket_timeout=2)
        if not client.set(f"cartographer:device-id:{workspace_id}", "1", nx=True,
                          ex=DEVICE_ID_DELAY):  # fmt: skip
            return False
        celery_app.send_task(
            "cartographer.identify_devices",
            args=[str(workspace_id), str(user_id)],
            countdown=DEVICE_ID_DELAY,
            retry=False,
        )
    except Exception:
        log.warning("Could not queue device identification for %s", workspace_id, exc_info=True)
        return False
    return True


BASELINE_FOLLOW_DELAY = 5


def enqueue_baseline_follow(workspace_id: uuid.UUID) -> bool:
    """Let following baselines read an import shortly after it finishes (ADR 0038). Imports
    that finish close together share one run, as with device identification."""
    try:
        client = redis.Redis.from_url(str(get_settings().queue_url), socket_timeout=2)
        if not client.set(f"cartographer:baseline-follow:{workspace_id}", "1", nx=True,
                          ex=BASELINE_FOLLOW_DELAY):  # fmt: skip
            return False
        celery_app.send_task(
            "cartographer.follow_baselines",
            args=[str(workspace_id)],
            countdown=BASELINE_FOLLOW_DELAY,
            retry=False,
        )
    except Exception:
        log.warning("Could not queue a baseline update for %s", workspace_id, exc_info=True)
        return False
    return True
