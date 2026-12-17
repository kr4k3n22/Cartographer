"""Blast radius from a set of assets: an inference from records, each edge cited. Read-only."""

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanRead, Db
from cartographer.api.routes_hunting import window
from cartographer.api.schemas import BlastKind, BlastRadius
from cartographer.core import blast
from cartographer.core.models import Asset

router = APIRouter(tags=["blast radius"])


def radius(
    db: Session, ws: uuid.UUID, seeds: list[uuid.UUID], depth: int, days: int,
    kinds: set[str] | None = None,
) -> BlastRadius:  # fmt: skip
    _, end = window(db, ws, None, None)
    start = end - timedelta(days=days)
    reach = blast.compute(db, ws, seeds, depth, start, end, kinds)
    if not reach.seeds:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset in this workspace.")
    rows = db.execute(
        select(
            Asset.id, Asset.name, Asset.asset_type, Asset.criticality, Asset.assessment_state
        ).where(Asset.workspace_id == ws, Asset.id.in_(list(reach.hops)))
    ).all()
    assets = sorted(
        (
            {"id": r.id, "name": r.name, "asset_type": r.asset_type,
             "criticality": str(r.criticality), "assessment_state": str(r.assessment_state),
             "hop": reach.hops[r.id]}
            for r in rows
        ),
        key=lambda a: (a["hop"], a["name"]),
    )  # fmt: skip
    return BlastRadius.model_validate(
        {
            "seeds": reach.seeds,
            "depth": depth,
            "start": start,
            "end": end,
            "assets": assets,
            "edges": reach.edges,
            "notes": reach.notes,
        }
    )


@router.get("/workspaces/{workspace_id}/blast-radius", response_model=BlastRadius)
def get_radius(
    access: CanRead,
    db: Db,
    asset: Annotated[list[uuid.UUID], Query(min_length=1, max_length=40)],
    depth: Annotated[int, Query(ge=1, le=blast.MAX_DEPTH)] = 2,
    days: Annotated[int, Query(ge=1, le=92)] = 7,
    kind: Annotated[list[BlastKind] | None, Query()] = None,
) -> BlastRadius:
    """Assets reachable within ``depth`` hops over answered admin-protocol connections in the
    last ``days`` days of records, recorded relationships, and accounts seen on more than one
    host. Potential reach, not observed movement."""
    return radius(db, access.id, asset, depth, days, set(kind) if kind else None)
