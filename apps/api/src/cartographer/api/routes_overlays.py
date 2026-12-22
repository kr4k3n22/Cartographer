"""Map overlays: analyst drawings, adversary paths, and observed activity over time.

Drawings and paths are analyst assertions. They are stored apart from assets, relationships and
observations, returned with their author, and every change is audited. Activity is computed from
stored connection records and is labelled as observed: it shows only what was collected.
"""

import ipaddress
import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import (
    ActivityBucket,
    ActivityEdge,
    ActivityNode,
    AnnotationCreate,
    AnnotationOut,
    AnnotationUpdate,
    HopCreate,
    HopOut,
    HopUpdate,
    MapActivity,
    PathCreate,
    PathOut,
    PathUpdate,
    check_geometry,
)
from cartographer.core import audit
from cartographer.core.models import (
    AdversaryPath,
    AdversaryPathHop,
    Asset,
    AssetIdentifier,
    Conversation,
    EvidenceItem,
    IdentifierKind,
    MapAnnotation,
    MapNode,
    TopologyMap,
    User,
    Verification,
    WorkspaceRole,
)

router = APIRouter(tags=["overlays"])

# Besides its author, these roles may change or delete anyone's drawing.
MODERATORS = {WorkspaceRole.WORKSPACE_ADMIN, WorkspaceRole.LEAD_ANALYST}
MAX_ANNOTATIONS_PER_MAP = 2000
MAX_HOPS_PER_PATH = 200


def _log(
    db: Session,
    access: WorkspaceAccess,
    action: str,
    object_type: str,
    object_id: uuid.UUID,
    prior: dict[str, Any] | None = None,
    new: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type=object_type,
        object_id=object_id,
        prior=prior,
        new=new,
        correlation_id=access.actor.correlation_id,
    )


def _names(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    return {
        r[0]: r[1] for r in db.execute(select(User.id, User.display_name).where(User.id.in_(ids)))
    }


def _map(db: Session, workspace_id: uuid.UUID, map_id: uuid.UUID) -> TopologyMap:
    m = db.get(TopologyMap, map_id)
    if m is None or m.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Map not found.")
    return m


# --- drawings ---------------------------------------------------------------------------------


def _can_edit_annotation(access: WorkspaceAccess, a: MapAnnotation) -> bool:
    if access.role == WorkspaceRole.REVIEWER:
        return False
    return a.created_by == access.actor.id or access.role in MODERATORS


def _annotation_out(
    db: Session, access: WorkspaceAccess, items: list[MapAnnotation]
) -> list[AnnotationOut]:
    names = _names(db, {a.created_by for a in items})
    return [
        AnnotationOut(
            id=a.id,
            map_id=a.map_id,
            layer=a.layer,
            kind=a.kind,
            geometry=a.geometry,
            color=a.color,
            body=a.body,
            created_at=a.created_at,
            created_by=a.created_by,
            created_by_name=names.get(a.created_by, ""),
            updated_at=a.updated_at,
            version=a.version,
            can_edit=_can_edit_annotation(access, a),
        )
        for a in items
    ]


def _annotation(db: Session, access: WorkspaceAccess, annotation_id: uuid.UUID) -> MapAnnotation:
    a = db.get(MapAnnotation, annotation_id)
    if a is None or a.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Drawing not found.")
    return a


@router.get(
    "/workspaces/{workspace_id}/maps/{map_id}/annotations", response_model=list[AnnotationOut]
)
def list_annotations(map_id: uuid.UUID, access: CanRead, db: Db) -> list[AnnotationOut]:
    _map(db, access.id, map_id)
    items = list(
        db.scalars(
            select(MapAnnotation)
            .where(MapAnnotation.map_id == map_id, MapAnnotation.workspace_id == access.id)
            .order_by(MapAnnotation.created_at, MapAnnotation.id)
        )
    )
    return _annotation_out(db, access, items)


@router.post(
    "/workspaces/{workspace_id}/maps/{map_id}/annotations",
    response_model=AnnotationOut,
    status_code=status.HTTP_201_CREATED,
)
def create_annotation(
    map_id: uuid.UUID, body: AnnotationCreate, access: CanEdit, db: Db
) -> AnnotationOut:
    _map(db, access.id, map_id)
    count = db.scalar(
        select(func.count()).select_from(MapAnnotation).where(MapAnnotation.map_id == map_id)
    )
    if (count or 0) >= MAX_ANNOTATIONS_PER_MAP:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This map already has {MAX_ANNOTATIONS_PER_MAP} drawings. Remove some first.",
        )
    a = MapAnnotation(
        workspace_id=access.id,
        map_id=map_id,
        layer=body.layer,
        kind=body.kind,
        geometry=body.geometry.model_dump(mode="json", exclude_none=True),
        color=body.color,
        body=body.body,
        created_by=access.actor.id,
    )
    db.add(a)
    db.flush()
    _log(db, access, "annotation.created", "map_annotation", a.id, new=audit.snapshot(a))
    db.commit()
    return _annotation_out(db, access, [a])[0]


@router.patch(
    "/workspaces/{workspace_id}/annotations/{annotation_id}", response_model=AnnotationOut
)
def update_annotation(
    annotation_id: uuid.UUID, body: AnnotationUpdate, access: CanEdit, db: Db
) -> AnnotationOut:
    a = _annotation(db, access, annotation_id)
    if not _can_edit_annotation(access, a):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only its author or a lead analyst can change this drawing."
        )
    check_version(a.version, body.version)
    prior = audit.snapshot(a)
    if body.geometry is not None:
        try:
            check_geometry(a.kind, body.geometry)
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
        a.geometry = body.geometry.model_dump(mode="json", exclude_none=True)
    if body.layer is not None:
        a.layer = body.layer
    if body.color is not None:
        a.color = body.color
    if body.body is not None:
        a.body = body.body
    a.updated_at = datetime.now(UTC)
    a.updated_by = access.actor.id
    a.version += 1
    db.flush()
    _log(db, access, "annotation.updated", "map_annotation", a.id, prior, audit.snapshot(a))
    db.commit()
    return _annotation_out(db, access, [a])[0]


@router.delete(
    "/workspaces/{workspace_id}/annotations/{annotation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_annotation(annotation_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    a = _annotation(db, access, annotation_id)
    if not _can_edit_annotation(access, a):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only its author or a lead analyst can delete this drawing."
        )
    prior = audit.snapshot(a)
    db.delete(a)
    db.flush()
    _log(db, access, "annotation.deleted", "map_annotation", annotation_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- adversary paths --------------------------------------------------------------------------


def _paths_out(db: Session, paths: list[AdversaryPath]) -> list[PathOut]:
    ids = [p.id for p in paths]
    hops: dict[uuid.UUID, list[AdversaryPathHop]] = defaultdict(list)
    if ids:
        for h in db.scalars(
            select(AdversaryPathHop)
            .where(AdversaryPathHop.path_id.in_(ids))
            .order_by(AdversaryPathHop.seq)
        ):
            hops[h.path_id].append(h)
    asset_ids = {
        a for hs in hops.values() for h in hs for a in (h.source_asset_id, h.target_asset_id)
    }
    asset_names: dict[uuid.UUID, str] = {}
    if asset_ids:
        asset_names = {
            r[0]: r[1]
            for r in db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(asset_ids)))
        }
    users = _names(
        db, {p.created_by for p in paths} | {h.created_by for hs in hops.values() for h in hs}
    )
    return [
        PathOut(
            id=p.id,
            name=p.name,
            description=p.description,
            status=p.status,
            confidence=p.confidence,
            color=p.color,
            created_at=p.created_at,
            created_by=p.created_by,
            created_by_name=users.get(p.created_by, ""),
            updated_at=p.updated_at,
            version=p.version,
            hops=[
                HopOut(
                    id=h.id,
                    seq=h.seq,
                    source_asset_id=h.source_asset_id,
                    target_asset_id=h.target_asset_id,
                    source_name=asset_names.get(h.source_asset_id, ""),
                    target_name=asset_names.get(h.target_asset_id, ""),
                    technique=h.technique,
                    occurred_at=h.occurred_at,
                    verification=h.verification.value,
                    note=h.note,
                    evidence_ids=[uuid.UUID(e) for e in h.evidence_ids],
                    created_by_name=users.get(h.created_by, ""),
                    version=h.version,
                )
                for h in hops[p.id]
            ],
        )
        for p in paths
    ]


def _path(db: Session, workspace_id: uuid.UUID, path_id: uuid.UUID) -> AdversaryPath:
    p = db.get(AdversaryPath, path_id)
    if p is None or p.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Path not found.")
    return p


def _hop(db: Session, workspace_id: uuid.UUID, hop_id: uuid.UUID) -> AdversaryPathHop:
    h = db.get(AdversaryPathHop, hop_id)
    if h is None or h.workspace_id != workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hop not found.")
    return h


def _touch_path(p: AdversaryPath, access: WorkspaceAccess) -> None:
    p.updated_at = datetime.now(UTC)
    p.updated_by = access.actor.id
    p.version += 1


def _check_evidence(db: Session, workspace_id: uuid.UUID, ids: list[uuid.UUID]) -> list[str]:
    if not ids:
        return []
    found = set(
        db.scalars(
            select(EvidenceItem.id).where(
                EvidenceItem.id.in_(ids), EvidenceItem.workspace_id == workspace_id
            )
        )
    )
    missing = [str(i) for i in ids if i not in found]
    if missing:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown evidence: {missing[0]}"
        )
    return [str(i) for i in dict.fromkeys(ids)]


@router.get("/workspaces/{workspace_id}/paths", response_model=list[PathOut])
def list_paths(access: CanRead, db: Db) -> list[PathOut]:
    paths = list(
        db.scalars(
            select(AdversaryPath)
            .where(AdversaryPath.workspace_id == access.id)
            .order_by(AdversaryPath.created_at, AdversaryPath.id)
        )
    )
    return _paths_out(db, paths)


@router.post(
    "/workspaces/{workspace_id}/paths", response_model=PathOut, status_code=status.HTTP_201_CREATED
)
def create_path(body: PathCreate, access: CanEdit, db: Db) -> PathOut:
    p = AdversaryPath(workspace_id=access.id, created_by=access.actor.id, **body.model_dump())
    db.add(p)
    db.flush()
    _log(db, access, "adversary_path.created", "adversary_path", p.id, new=audit.snapshot(p))
    db.commit()
    return _paths_out(db, [p])[0]


@router.patch("/workspaces/{workspace_id}/paths/{path_id}", response_model=PathOut)
def update_path(path_id: uuid.UUID, body: PathUpdate, access: CanEdit, db: Db) -> PathOut:
    p = _path(db, access.id, path_id)
    check_version(p.version, body.version)
    prior = audit.snapshot(p)
    for field, value in body.model_dump(exclude={"version"}, exclude_none=True).items():
        setattr(p, field, value)
    _touch_path(p, access)
    db.flush()
    _log(db, access, "adversary_path.updated", "adversary_path", p.id, prior, audit.snapshot(p))
    db.commit()
    return _paths_out(db, [p])[0]


@router.delete("/workspaces/{workspace_id}/paths/{path_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_path(path_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    p = _path(db, access.id, path_id)
    prior = audit.snapshot(p)
    prior["hops"] = [
        audit.snapshot(h)
        for h in db.scalars(select(AdversaryPathHop).where(AdversaryPathHop.path_id == p.id))
    ]
    db.delete(p)
    db.flush()
    _log(db, access, "adversary_path.deleted", "adversary_path", path_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/workspaces/{workspace_id}/paths/{path_id}/hops",
    response_model=PathOut,
    status_code=status.HTTP_201_CREATED,
)
def add_hop(path_id: uuid.UUID, body: HopCreate, access: CanEdit, db: Db) -> PathOut:
    p = _path(db, access.id, path_id)
    if body.source_asset_id == body.target_asset_id:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "A hop goes from one asset to another."
        )
    for asset_id in (body.source_asset_id, body.target_asset_id):
        a = db.get(Asset, asset_id)
        if a is None or a.workspace_id != access.id:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, "That asset is not in this workspace."
            )
    last = db.scalar(select(func.max(AdversaryPathHop.seq)).where(AdversaryPathHop.path_id == p.id))
    if (last or 0) >= MAX_HOPS_PER_PATH:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"A path holds at most {MAX_HOPS_PER_PATH} hops."
        )
    h = AdversaryPathHop(
        workspace_id=access.id,
        path_id=p.id,
        seq=(last or 0) + 1,
        source_asset_id=body.source_asset_id,
        target_asset_id=body.target_asset_id,
        technique=body.technique,
        occurred_at=body.occurred_at,
        verification=Verification(body.verification),
        note=body.note,
        evidence_ids=_check_evidence(db, access.id, body.evidence_ids),
        created_by=access.actor.id,
    )
    db.add(h)
    _touch_path(p, access)
    db.flush()
    _log(db, access, "adversary_path.hop_added", "adversary_path", p.id, new=audit.snapshot(h))
    db.commit()
    return _paths_out(db, [p])[0]


@router.patch("/workspaces/{workspace_id}/hops/{hop_id}", response_model=PathOut)
def update_hop(hop_id: uuid.UUID, body: HopUpdate, access: CanEdit, db: Db) -> PathOut:
    h = _hop(db, access.id, hop_id)
    check_version(h.version, body.version)
    prior = audit.snapshot(h)
    if body.technique is not None:
        h.technique = body.technique
    if body.clear_occurred_at:
        h.occurred_at = None
    elif body.occurred_at is not None:
        h.occurred_at = body.occurred_at
    if body.verification is not None:
        h.verification = Verification(body.verification)
    if body.note is not None:
        h.note = body.note
    if body.evidence_ids is not None:
        h.evidence_ids = _check_evidence(db, access.id, body.evidence_ids)
    h.updated_at = datetime.now(UTC)
    h.updated_by = access.actor.id
    h.version += 1
    p = _path(db, access.id, h.path_id)
    _touch_path(p, access)
    db.flush()
    _log(db, access, "adversary_path.hop_updated", "adversary_path", p.id, prior, audit.snapshot(h))
    db.commit()
    return _paths_out(db, [p])[0]


@router.delete("/workspaces/{workspace_id}/hops/{hop_id}", response_model=PathOut)
def delete_hop(hop_id: uuid.UUID, access: CanEdit, db: Db) -> PathOut:
    h = _hop(db, access.id, hop_id)
    p = _path(db, access.id, h.path_id)
    prior = audit.snapshot(h)
    db.delete(h)
    db.flush()
    # Keep the sequence numbers dense.
    for i, rest in enumerate(
        db.scalars(
            select(AdversaryPathHop)
            .where(AdversaryPathHop.path_id == p.id)
            .order_by(AdversaryPathHop.seq)
        ),
        start=1,
    ):
        rest.seq = i
    _touch_path(p, access)
    db.flush()
    _log(db, access, "adversary_path.hop_removed", "adversary_path", p.id, prior=prior)
    db.commit()
    return _paths_out(db, [p])[0]


# --- observed activity ------------------------------------------------------------------------


def _map_addresses(
    db: Session, workspace_id: uuid.UUID, map_id: uuid.UUID
) -> tuple[dict[str, uuid.UUID], list[str]]:
    """Current IP addresses of the assets on a map. An address held by two assets on the map is
    left out and reported, so a connection is never drawn on the wrong asset."""
    on_map = select(MapNode.asset_id).where(MapNode.map_id == map_id, MapNode.asset_id.is_not(None))
    rows = db.execute(
        select(AssetIdentifier.value, AssetIdentifier.asset_id).where(
            AssetIdentifier.workspace_id == workspace_id,
            AssetIdentifier.asset_id.in_(on_map),
            AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
            AssetIdentifier.valid_to.is_(None),
        )
    ).all()
    owners: dict[str, set[uuid.UUID]] = defaultdict(set)
    for value, asset_id in rows:
        try:
            owners[str(ipaddress.ip_address(value))].add(asset_id)
        except ValueError:
            continue
    single = {ip: next(iter(a)) for ip, a in owners.items() if len(a) == 1}
    ambiguous = sorted(ip for ip, a in owners.items() if len(a) > 1)
    return single, ambiguous


@router.get("/workspaces/{workspace_id}/maps/{map_id}/activity", response_model=MapActivity)
def map_activity(
    map_id: uuid.UUID,
    access: CanRead,
    db: Db,
    start: datetime | None = None,
    end: datetime | None = None,
    buckets: Annotated[int, Query(ge=10, le=240)] = 96,
    last_minutes: Annotated[int | None, Query(ge=1, le=1440)] = None,
) -> MapActivity:
    """Connection records between the assets on a map. The histogram covers every stored record
    that touches a map asset; edges and node counts cover the [start, end) window. With
    ``last_minutes`` (the live view) the window is the newest stretch of that length, ending at
    the newest record, and start and end are ignored."""
    _map(db, access.id, map_id)
    if start is not None and end is not None and start >= end:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The start time must be before the end time."
        )
    addresses, ambiguous = _map_addresses(db, access.id, map_id)
    empty = MapActivity(
        range_start=None,
        range_end=None,
        window_start=None,
        window_end=None,
        buckets=[],
        edges=[],
        nodes=[],
        ambiguous_addresses=ambiguous,
        records_read=0,
    )
    if not addresses:
        return empty
    ips = list(addresses)
    # A connection both Sysmon and the sensor recorded counts once (ADR 0031).
    touches = (
        (Conversation.workspace_id == access.id)
        & Conversation.matched_conversation_id.is_(None)
        & (Conversation.orig_h.in_(ips) | Conversation.resp_h.in_(ips))
    )
    seen_end = func.coalesce(Conversation.last_ts, Conversation.ts)
    lo, hi = db.execute(select(func.min(Conversation.ts), func.max(seen_end)).where(touches)).one()
    if lo is None or hi is None:
        return empty
    if hi <= lo:
        hi = lo + timedelta(seconds=1)

    # Histogram over the full range, bucketed in the database.
    span = (hi - lo).total_seconds()
    width = span / buckets
    epoch = func.extract("epoch", Conversation.ts - lo)
    idx = func.least(func.floor(epoch / width), buckets - 1).label("idx")
    counts: dict[int, int] = dict(
        db.execute(
            select(idx, func.sum(Conversation.record_count)).where(touches).group_by(idx)
        ).all()
    )
    hist = [
        ActivityBucket(
            start=lo + timedelta(seconds=i * width),
            end=lo + timedelta(seconds=(i + 1) * width),
            connections=int(counts.get(i, 0) or 0),
        )
        for i in range(buckets)
    ]

    w_start = start or lo
    w_end = end or (hi + timedelta(microseconds=1))
    if last_minutes is not None:
        w_end = hi + timedelta(microseconds=1)
        w_start = max(lo, w_end - timedelta(minutes=last_minutes))
    in_window = touches & (Conversation.ts < w_end) & (seen_end >= w_start)
    rows = db.execute(
        select(
            Conversation.orig_h,
            Conversation.resp_h,
            Conversation.proto,
            Conversation.resp_p,
            Conversation.service,
            func.sum(Conversation.record_count),
            func.sum(
                func.coalesce(Conversation.orig_bytes, 0)
                + func.coalesce(Conversation.resp_bytes, 0)
            ),
            func.min(Conversation.ts),
            func.max(seen_end),
        )
        .where(in_window)
        .group_by(
            Conversation.orig_h,
            Conversation.resp_h,
            Conversation.proto,
            Conversation.resp_p,
            Conversation.service,
        )
    ).all()

    edges: dict[tuple[uuid.UUID, uuid.UUID], dict[str, Any]] = {}
    node_conns: dict[uuid.UUID, int] = defaultdict(int)
    node_peers: dict[uuid.UUID, set[str]] = defaultdict(set)
    read = 0
    for orig, resp, proto, port, service, n, nbytes, first, last in rows:
        n = int(n or 0)
        read += n
        o, r = addresses.get(_norm(orig)), addresses.get(_norm(resp))
        if o is not None:
            node_conns[o] += n
            if r is None:
                node_peers[o].add(resp)
        if r is not None:
            node_conns[r] += n
            if o is None:
                node_peers[r].add(orig)
        if o is None or r is None or o == r:
            continue
        e = edges.setdefault(
            (o, r),
            {
                "connections": 0,
                "bytes": 0,
                "first": first,
                "last": last,
                "services": defaultdict(int),
            },
        )
        e["connections"] += n
        e["bytes"] += int(nbytes or 0)
        e["first"] = min(e["first"], first)
        e["last"] = max(e["last"], last)
        e["services"][f"{service} {port}/{proto}" if service else f"{port}/{proto}"] += n

    return MapActivity(
        range_start=lo,
        range_end=hi,
        window_start=w_start,
        window_end=w_end,
        buckets=hist,
        edges=[
            ActivityEdge(
                source_asset_id=o,
                target_asset_id=r,
                connections=e["connections"],
                bytes=e["bytes"],
                first_seen=e["first"],
                last_seen=e["last"],
                services=[s for s, _ in sorted(e["services"].items(), key=lambda kv: -kv[1])[:5]],
            )
            for (o, r), e in sorted(edges.items(), key=lambda kv: -kv[1]["connections"])
        ],
        nodes=[
            ActivityNode(asset_id=a, connections=c, peers_off_map=len(node_peers[a]))
            for a, c in sorted(node_conns.items(), key=lambda kv: -kv[1])
        ],
        ambiguous_addresses=ambiguous,
        records_read=read,
    )


def _norm(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value
