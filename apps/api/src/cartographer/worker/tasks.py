"""Worker tasks. Ingestion and analysis jobs arrive in later milestones."""

from cartographer.worker.app import celery_app


@celery_app.task(name="cartographer.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    """Round-trip check used by the worker health probe and integration tests."""
    return "pong"
