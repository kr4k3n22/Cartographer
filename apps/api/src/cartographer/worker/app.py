"""Celery application for durable background jobs."""

from celery import Celery

from cartographer.core.settings import get_settings

settings = get_settings()

celery_app = Celery("cartographer", broker=str(settings.queue_url), backend=str(settings.queue_url))
celery_app.conf.update(
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    broker_connection_retry_on_startup=True,
    worker_hijack_root_logger=False,
    # The worker runs the scheduler too (celery worker -B): folder sources are scanned on a
    # timer (ADR 0030). The schedule file lives on the worker's tmpfs.
    beat_schedule={
        "scan-folder-sources": {
            "task": "cartographer.scan_folder_sources",
            "schedule": float(settings.folder_scan_seconds),
        },
        # Following baselines read imports they have not seen yet (ADR 0038).
        "follow-baselines": {
            "task": "cartographer.follow_baselines",
            "schedule": float(settings.baseline_follow_seconds),
        },
    },
    # The worker container has a private tmpfs at /tmp; no other user can write there.
    beat_schedule_filename="/tmp/celerybeat-schedule",  # noqa: S108
)
celery_app.autodiscover_tasks(["cartographer.worker"])
