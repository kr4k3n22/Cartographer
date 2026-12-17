"""Workspace overview: counts with documented denominators. Read-only."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import Overview
from cartographer.core import overview as core

router = APIRouter(tags=["overview"])


@router.get("/workspaces/{workspace_id}/overview", response_model=Overview)
def get_overview(
    access: CanRead,
    db: Db,
    days: Annotated[int, Query(ge=1, le=core.MAX_DAYS)] = 7,
    end: datetime | None = None,
) -> Overview:
    """Assets, compromise assessments, communications, findings, detections, imports and
    collection gaps over ``days`` whole UTC days ending with the newest stored record."""
    return Overview.model_validate(core.overview(db, access.id, days, end))
