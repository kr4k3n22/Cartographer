"""Liveness and readiness endpoints used by Compose health checks and operators."""

import logging
from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Response, status
from pydantic import BaseModel

from cartographer import __version__
from cartographer.core.db import check_database
from cartographer.core.evidence import check_evidence_store
from cartographer.core.queue import check_queue

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


class Liveness(BaseModel):
    status: Literal["ok"]
    version: str


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    checks: dict[str, Literal["ok", "unavailable"]]


@router.get("/health", response_model=Liveness)
def health() -> Liveness:
    """The process is running. Does not touch dependencies."""
    return Liveness(status="ok", version=__version__)


CHECKS: dict[str, Callable[[], None]] = {
    "database": check_database,
    "queue": check_queue,
    "evidence_store": check_evidence_store,
}


@router.get("/ready", response_model=Readiness)
def ready(response: Response) -> Readiness:
    """Every dependency the API needs is reachable."""
    results: dict[str, Literal["ok", "unavailable"]] = {}
    for name, check in CHECKS.items():
        try:
            check()
            results[name] = "ok"
        except Exception:
            # Log the cause for operators; the response only says which dependency failed.
            logger.warning("readiness check failed: %s", name, exc_info=True)
            results[name] = "unavailable"
    all_ok = all(v == "ok" for v in results.values())
    if not all_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Readiness(status="ready" if all_ok else "unavailable", checks=results)
