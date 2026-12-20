"""Build a map from what evidence observed, in one step (ADR 0029, ADR 0032).

The work is done by ``core.automap.build``: review the evidence's host proposals, put every
asset in a segment (inferring /24 or /64 segments where none is recorded), infer gateways from
next-hop MACs where the records carry them, and lay the segments out as boxes on the map. The
same function runs automatically after each import when the workspace has automatic map
building on; this route is the manual "Map it" button.
"""

from fastapi import APIRouter, HTTPException, status

from cartographer.api.deps import CanEdit, Db
from cartographer.api.routes_evidence import _reviewer
from cartographer.api.schemas import GatewayOut, MapFromEvidence, MapFromEvidenceResult
from cartographer.core import automap
from cartographer.core.models import TopologyMap

router = APIRouter(tags=["maps"])


@router.post("/workspaces/{workspace_id}/maps/from-evidence", response_model=MapFromEvidenceResult)
def map_from_evidence(body: MapFromEvidence, access: CanEdit, db: Db) -> MapFromEvidenceResult:
    if not body.evidence_ids and body.source_id is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose evidence or a live source to map."
        )
    if body.map_id is not None and body.map_name is not None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose an existing map or name a new one."
        )
    target: TopologyMap | None = None
    if body.map_id is not None:
        target = db.get(TopologyMap, body.map_id)
        if target is None or target.workspace_id != access.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Map not found.")
    try:
        r = automap.build(
            db,
            _reviewer(access),
            evidence_ids=list(body.evidence_ids),
            source_id=body.source_id,
            target=target,
            map_name=body.map_name,
        )
    except automap.BuildError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    db.commit()
    return MapFromEvidenceResult(
        map_id=r.map_id,
        map_created=r.map_created,
        accepted=r.accepted,
        linked=r.linked,
        left_for_review=r.left_for_review,
        placed=r.placed,
        already_on_map=r.already_on_map,
        groups=r.groups,
        segments_created=r.segments_created,
        relationships_created=r.relationships_created,
        gateways=[
            GatewayOut(
                segment_id=g.segment_id,
                asset_id=g.asset_id,
                address=g.address,
                mac=g.mac,
                hosts=g.hosts,
            )
            for g in r.gateways
        ],
        truncated=r.truncated,
    )
