"""Topology maps. A map stores positions only; assets and relationships live in their tables."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import delete, select

from cartographer.api.deps import CanEdit, CanRead, Db, check_version
from cartographer.api.routes_inventory import _summaries
from cartographer.api.schemas import (
    LayoutUpdate,
    MapCreate,
    MapDetail,
    MapNodeOut,
    MapOut,
    MapUpdate,
    RelationshipOut,
    SegmentOut,
)
from cartographer.core import audit
from cartographer.core.models import Asset, MapNode, Relationship, Segment, TopologyMap

router = APIRouter(tags=["maps"])


def _get_map(db: Db, workspace_id: uuid.UUID, map_id: uuid.UUID) -> TopologyMap:
    m = db.get(TopologyMap, map_id)
    if m is None or m.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Map not found.")
    return m


@router.get("/workspaces/{workspace_id}/maps", response_model=list[MapOut])
def list_maps(access: CanRead, db: Db) -> list[TopologyMap]:
    return list(
        db.scalars(
            select(TopologyMap)
            .where(TopologyMap.workspace_id == access.id)
            .order_by(TopologyMap.name)
        )
    )


@router.post(
    "/workspaces/{workspace_id}/maps", response_model=MapOut, status_code=status.HTTP_201_CREATED
)
def create_map(body: MapCreate, access: CanEdit, db: Db) -> TopologyMap:
    m = TopologyMap(**body.model_dump(), workspace_id=access.id, created_by=access.actor.id)
    db.add(m)
    db.flush()
    audit.record(
        db,
        action="map.created",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="map",
        object_id=m.id,
        new=audit.snapshot(m),
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return m


@router.patch("/workspaces/{workspace_id}/maps/{map_id}", response_model=MapOut)
def update_map(map_id: uuid.UUID, body: MapUpdate, access: CanEdit, db: Db) -> TopologyMap:
    m = _get_map(db, access.id, map_id)
    check_version(m.version, body.version)
    prior = audit.snapshot(m)
    for field, value in body.model_dump(exclude_unset=True, exclude={"version"}).items():
        setattr(m, field, value)
    m.version += 1
    m.updated_at = datetime.now(UTC)
    audit.record(
        db,
        action="map.updated",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="map",
        object_id=m.id,
        prior=prior,
        new=audit.snapshot(m),
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return m


@router.delete("/workspaces/{workspace_id}/maps/{map_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_map(map_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    m = _get_map(db, access.id, map_id)
    audit.record(
        db,
        action="map.deleted",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="map",
        object_id=m.id,
        prior=audit.snapshot(m),
        correlation_id=access.actor.correlation_id,
    )
    db.delete(m)
    db.commit()


@router.get("/workspaces/{workspace_id}/maps/{map_id}", response_model=MapDetail)
def get_map(map_id: uuid.UUID, access: CanRead, db: Db) -> MapDetail:
    m = _get_map(db, access.id, map_id)
    nodes = list(db.scalars(select(MapNode).where(MapNode.map_id == m.id)))
    asset_ids = [n.asset_id for n in nodes if n.asset_id]
    segment_ids = [n.segment_id for n in nodes if n.segment_id]
    assets = list(db.scalars(select(Asset).where(Asset.id.in_(asset_ids)))) if asset_ids else []
    segments = (
        list(db.scalars(select(Segment).where(Segment.id.in_(segment_ids)))) if segment_ids else []
    )
    rels = (
        list(
            db.scalars(
                select(Relationship).where(
                    Relationship.workspace_id == access.id,
                    Relationship.source_asset_id.in_(asset_ids),
                    Relationship.target_asset_id.in_(asset_ids),
                )
            )
        )
        if asset_ids
        else []
    )
    return MapDetail(
        map=MapOut.model_validate(m),
        nodes=[MapNodeOut.model_validate(n) for n in nodes],
        assets=_summaries(db, assets),
        segments=[SegmentOut.model_validate(s) for s in segments],
        relationships=[RelationshipOut.model_validate(r) for r in rels],
    )


@router.put("/workspaces/{workspace_id}/maps/{map_id}/layout", response_model=list[MapNodeOut])
def update_layout(map_id: uuid.UUID, body: LayoutUpdate, access: CanEdit, db: Db) -> list[MapNode]:
    """Add, move or remove nodes on one map. Removing a node never deletes the asset."""
    m = _get_map(db, access.id, map_id)
    existing_assets = {
        n.asset_id: n
        for n in db.scalars(
            select(MapNode).where(MapNode.map_id == m.id, MapNode.asset_id.is_not(None))
        )
    }
    existing_segments = {
        n.segment_id: n
        for n in db.scalars(
            select(MapNode).where(MapNode.map_id == m.id, MapNode.segment_id.is_not(None))
        )
    }
    for item in body.upsert:
        if (item.asset_id is None) == (item.segment_id is None):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "Each node needs exactly one of asset_id or segment_id.",
            )
        if item.asset_id is not None:
            asset = db.get(Asset, item.asset_id)
            if asset is None or asset.workspace_id != access.id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
            node = existing_assets.get(item.asset_id)
        else:
            seg = db.get(Segment, item.segment_id)
            if seg is None or seg.workspace_id != access.id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Segment not found.")
            node = existing_segments.get(item.segment_id)
        if node is None:
            node = MapNode(
                map_id=m.id,
                workspace_id=access.id,
                asset_id=item.asset_id,
                segment_id=item.segment_id,
                x=item.x,
                y=item.y,
            )
            db.add(node)
            if item.asset_id:
                existing_assets[item.asset_id] = node
            else:
                existing_segments[item.segment_id] = node
        node.x, node.y = item.x, item.y
        node.width, node.height = item.width, item.height
    if body.remove_asset_ids:
        db.execute(
            delete(MapNode).where(
                MapNode.map_id == m.id, MapNode.asset_id.in_(body.remove_asset_ids)
            )
        )
    if body.remove_segment_ids:
        db.execute(
            delete(MapNode).where(
                MapNode.map_id == m.id, MapNode.segment_id.in_(body.remove_segment_ids)
            )
        )
    m.updated_at = datetime.now(UTC)
    # Layout moves are frequent; record a compact audit entry rather than every coordinate.
    audit.record(
        db,
        action="map.layout_changed",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="map",
        object_id=m.id,
        new={
            "upserted": len(body.upsert),
            "removed_assets": [str(x) for x in body.remove_asset_ids],
            "removed_segments": [str(x) for x in body.remove_segment_ids],
        },
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return list(db.scalars(select(MapNode).where(MapNode.map_id == m.id)))
