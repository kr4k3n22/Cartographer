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
)
celery_app.autodiscover_tasks(["cartographer.worker"])
