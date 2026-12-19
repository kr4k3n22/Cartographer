"""Build a map from what evidence observed, in one step.

An analyst picks a capture, a Zeek log, any other evidence with host proposals, or a live
source, and a map. Cartographer then does what the analyst would otherwise do by hand in the
Review queue and on the map:

- a proposal with no matching asset becomes a new asset (as "Accept as new" would),
- a proposal whose suggested asset matched on a MAC, host name or other strong identifier is
  linked to it (as "Accept suggested" would),
- a proposal that matched an existing asset only on an IP address or a name, or matched more
  than one asset, is left in Review, because that does not show it is the same device. The
  suggested asset is still placed when it holds that address now, so its connections show.

Every asset is then placed on the map, grouped by /24 (IPv4) or /64 (IPv6) network. No
relationship is created: connections stay on the observed-traffic layer, read from the records.
"""

import ipaddress
import uuid
from collections import defaultdict
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from cartographer.api.deps import CanEdit, Db
from cartographer.api.routes_evidence import _apply, _log
from cartographer.api.schemas import MapFromEvidence, MapFromEvidenceResult
from cartographer.core import audit
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    EvidenceItem,
    HostObservation,
    IdentifierKind,
    IngestSource,
    MapNode,
    ReviewState,
    TopologyMap,
)

router = APIRouter(tags=["maps"])

# One request handles at most this many proposals; the rest stay in Review and the result says
# so. Large live sources can be mapped again to continue.
MAX_OBSERVATIONS = 5000
# Grid used for new nodes, in map units. Matches the size of an asset node on the map.
CELL_W, CELL_H, COLUMNS, GROUP_GAP = 220.0, 90.0, 4, 140.0


_STRONG = (
    "same MAC address",
    "same FQDN",
    "same hostname",
    "same serial number",
    "same cloud instance ID",
)


def _strong(reason: str) -> bool:
    """A suggestion that rests on an identifier the device carries itself, with one candidate.
    An address or a name alone is not enough: addresses get reassigned, and capture labels come
    from DNS answers, which say what a name resolved to, not what the host calls itself."""
    return any(s in reason for s in _STRONG) and "candidate assets" not in reason


def _network_key(addr: str | None) -> tuple[int, str]:
    if not addr:
        return (2, "")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return (2, "")
    prefix = 24 if ip.version == 4 else 64
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return (0 if ip.version == 4 else 1, str(net))


def _sort_ip(addr: str | None) -> tuple[int, int]:
    try:
        ip = ipaddress.ip_address(addr or "")
    except ValueError:
        return (9, 0)
    return (ip.version, int(ip))


@router.post("/workspaces/{workspace_id}/maps/from-evidence", response_model=MapFromEvidenceResult)
def map_from_evidence(body: MapFromEvidence, access: CanEdit, db: Db) -> MapFromEvidenceResult:
    if not body.evidence_ids and body.source_id is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose evidence or a live source to map."
        )
    if (body.map_id is None) == (body.map_name is None):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose an existing map or name a new one."
        )

    evidence_ids: set[uuid.UUID] = set()
    for eid in body.evidence_ids:
        item = db.get(EvidenceItem, eid)
        if item is None or item.workspace_id != access.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Evidence not found.")
        evidence_ids.add(eid)
    if body.source_id is not None:
        src = db.get(IngestSource, body.source_id)
        if src is None or src.workspace_id != access.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Live source not found.")
        evidence_ids.update(
            db.scalars(select(EvidenceItem.id).where(EvidenceItem.ingest_source_id == src.id))
        )

    created = False
    if body.map_id is not None:
        m = db.get(TopologyMap, body.map_id)
        if m is None or m.workspace_id != access.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Map not found.")
    else:
        assert body.map_name is not None
        m = TopologyMap(
            workspace_id=access.id,
            name=body.map_name,
            description="Built from evidence. Connections are on the observed-traffic layer.",
            created_by=access.actor.id,
        )
        db.add(m)
        db.flush()
        _log(db, access, "map.created", "map", m.id, new=audit.snapshot(m))
        created = True

    counts = {"accepted": 0, "linked": 0, "left_for_review": 0}
    # Asset id -> an address to group and sort it by.
    to_place: dict[uuid.UUID, str | None] = {}

    def first_ip(obs: HostObservation) -> str | None:
        for ident in obs.data.get("identifiers", []):
            if ident.get("kind") in (IdentifierKind.IPV4.value, IdentifierKind.IPV6.value):
                return str(ident.get("value"))
        return None

    truncated = False
    if evidence_ids:
        rows = list(
            db.scalars(
                select(HostObservation)
                .where(
                    HostObservation.workspace_id == access.id,
                    HostObservation.evidence_id.in_(evidence_ids),
                    HostObservation.review_state != ReviewState.REJECTED,
                )
                .order_by(HostObservation.created_at)
                .limit(MAX_OBSERVATIONS + 1)
            )
        )
        truncated = len(rows) > MAX_OBSERVATIONS
        for obs in rows[:MAX_OBSERVATIONS]:
            ip = first_ip(obs)
            if obs.review_state == ReviewState.ACCEPTED:
                if obs.asset_id is not None:
                    to_place.setdefault(obs.asset_id, ip)
                continue
            if obs.suggested_asset_id is not None and not _strong(obs.suggestion_reason):
                counts["left_for_review"] += 1
                # The traffic layer draws connections by current address, so an asset that
                # holds the address is placed; one that only shares a name is not.
                if "address" in obs.suggestion_reason and "candidate assets" not in (
                    obs.suggestion_reason
                ):
                    to_place.setdefault(obs.suggested_asset_id, ip)
                continue
            if obs.suggested_asset_id is not None:
                counts[_apply(db, access, obs, "link", obs.suggested_asset_id)] += 1
            else:
                counts[_apply(db, access, obs, "accept_new")] += 1
            if obs.asset_id is not None:
                to_place.setdefault(obs.asset_id, ip)

    # Assets may have been merged or deleted since; keep only those that still exist here.
    live = (
        set(
            db.scalars(
                select(Asset.id).where(Asset.workspace_id == access.id, Asset.id.in_(to_place))
            )
        )
        if to_place
        else set()
    )
    # Group by the asset's own current IP when the observation carried none.
    missing = [a for a in live if not to_place.get(a)]
    if missing:
        for aid, value in db.execute(
            select(AssetIdentifier.asset_id, AssetIdentifier.value).where(
                AssetIdentifier.asset_id.in_(missing),
                AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
                AssetIdentifier.valid_to.is_(None),
            )
        ):
            to_place[aid] = to_place.get(aid) or str(value)

    nodes = list(db.scalars(select(MapNode).where(MapNode.map_id == m.id)))
    on_map = {n.asset_id for n in nodes if n.asset_id}
    new_assets = [a for a in live if a not in on_map]
    groups: dict[tuple[int, str], list[uuid.UUID]] = defaultdict(list)
    for aid in new_assets:
        groups[_network_key(to_place.get(aid))].append(aid)

    x0 = max((n.x + (n.width or CELL_W) for n in nodes), default=-GROUP_GAP) + GROUP_GAP
    y0 = min((n.y for n in nodes), default=0.0)
    x = x0
    for key in sorted(groups):
        members = sorted(groups[key], key=lambda a: _sort_ip(to_place.get(a)))
        for i, aid in enumerate(members):
            db.add(
                MapNode(
                    map_id=m.id,
                    workspace_id=access.id,
                    asset_id=aid,
                    x=x + (i % COLUMNS) * CELL_W,
                    y=y0 + (i // COLUMNS) * CELL_H,
                )
            )
        x += min(len(members), COLUMNS) * CELL_W + GROUP_GAP

    m.updated_at = datetime.now(UTC)
    result = MapFromEvidenceResult(
        map_id=m.id,
        map_created=created,
        placed=len(new_assets),
        already_on_map=len(live) - len(new_assets),
        groups=len(groups),
        truncated=truncated,
        **counts,
    )
    _log(
        db,
        access,
        "map.built_from_evidence",
        "map",
        m.id,
        new={
            "evidence_ids": sorted(str(e) for e in evidence_ids),
            "source_id": str(body.source_id) if body.source_id else None,
            **result.model_dump(mode="json"),
        },
    )
    db.commit()
    return result
