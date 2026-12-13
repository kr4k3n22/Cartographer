"""Asset and identifier operations shared by the API and importers."""

import ipaddress
import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.core.identifiers import normalize
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    AssetSegment,
    IdentifierKind,
    Segment,
    SourceKind,
)

# Identifiers strong enough to warn about a likely duplicate. IPs are reported, but an IP
# match alone is never treated as the same asset (addresses are reassigned and shared).
_WARN_KINDS = {
    IdentifierKind.MAC: "same MAC address",
    IdentifierKind.FQDN: "same FQDN",
    IdentifierKind.HOSTNAME: "same hostname",
    IdentifierKind.SERIAL: "same serial number",
    IdentifierKind.CLOUD_ID: "same cloud instance ID",
    IdentifierKind.IPV4: "same IPv4 address (addresses can be reassigned; check before merging)",
    IdentifierKind.IPV6: "same IPv6 address (addresses can be reassigned; check before merging)",
}


def find_duplicates(
    db: Session,
    workspace_id: uuid.UUID,
    name: str,
    identifiers: Iterable[tuple[IdentifierKind, str]],
    exclude_asset_id: uuid.UUID | None = None,
) -> list[tuple[Asset, str]]:
    """Existing assets that share a name or an identifier. Warnings only; nothing is merged."""
    found: dict[uuid.UUID, tuple[Asset, list[str]]] = {}
    pairs = [(k, v) for k, v in identifiers if k in _WARN_KINDS]
    for kind, value in pairs:
        rows = db.execute(
            select(Asset)
            .join(AssetIdentifier, AssetIdentifier.asset_id == Asset.id)
            .where(
                Asset.workspace_id == workspace_id,
                AssetIdentifier.kind == kind,
                AssetIdentifier.value == value,
                AssetIdentifier.valid_to.is_(None),
            )
        ).scalars()
        for asset in rows:
            if asset.id != exclude_asset_id:
                found.setdefault(asset.id, (asset, []))[1].append(_WARN_KINDS[kind])
    same_name = db.scalars(
        select(Asset).where(Asset.workspace_id == workspace_id, Asset.name.ilike(name))
    )
    for asset in same_name:
        if asset.id != exclude_asset_id and asset.name.lower() == name.lower():
            found.setdefault(asset.id, (asset, []))[1].append("same name")
    return [(asset, "; ".join(dict.fromkeys(reasons))) for asset, reasons in found.values()]


def add_identifiers(
    db: Session,
    asset: Asset,
    identifiers: Iterable[tuple[IdentifierKind, str]],
    actor_id: uuid.UUID,
    source_kind: SourceKind = SourceKind.ANALYST_ASSERTION,
    source_ref: str = "",
) -> list[AssetIdentifier]:
    created = []
    existing = {
        (i.kind, i.value)
        for i in db.scalars(select(AssetIdentifier).where(AssetIdentifier.asset_id == asset.id))
    }
    for kind, raw in identifiers:
        value = normalize(kind, raw)
        if (kind, value) in existing:
            continue
        existing.add((kind, value))
        ident = AssetIdentifier(
            workspace_id=asset.workspace_id,
            asset_id=asset.id,
            kind=kind,
            value=value,
            source_kind=source_kind,
            source_ref=source_ref,
            created_by=actor_id,
        )
        db.add(ident)
        created.append(ident)
    return created


def set_segments(db: Session, asset: Asset, segment_ids: Sequence[uuid.UUID]) -> None:
    wanted = set(segment_ids)
    if wanted:
        valid = set(
            db.scalars(
                select(Segment.id).where(
                    Segment.workspace_id == asset.workspace_id, Segment.id.in_(wanted)
                )
            )
        )
        if missing := wanted - valid:
            raise LookupError(f"Unknown segment: {sorted(map(str, missing))[0]}")
    current = {
        row.segment_id: row
        for row in db.scalars(select(AssetSegment).where(AssetSegment.asset_id == asset.id))
    }
    for seg_id, row in current.items():
        if seg_id not in wanted:
            db.delete(row)
    for seg_id in wanted - current.keys():
        db.add(AssetSegment(asset_id=asset.id, segment_id=seg_id, workspace_id=asset.workspace_id))


def segment_ids_for(
    db: Session, asset_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    out: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    if asset_ids:
        for row in db.scalars(select(AssetSegment).where(AssetSegment.asset_id.in_(asset_ids))):
            out[row.asset_id].append(row.segment_id)
    return out


def primary_ips(db: Session, asset_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, str]:
    """First current IPv4 (else IPv6) per asset, for display only."""
    out: dict[uuid.UUID, tuple[int, str]] = {}
    if not asset_ids:
        return {}
    rows = db.scalars(
        select(AssetIdentifier)
        .where(
            AssetIdentifier.asset_id.in_(asset_ids),
            AssetIdentifier.kind.in_([IdentifierKind.IPV4, IdentifierKind.IPV6]),
            AssetIdentifier.valid_to.is_(None),
        )
        .order_by(AssetIdentifier.created_at)
    )
    for ident in rows:
        rank = 0 if ident.kind == IdentifierKind.IPV4 else 1
        if ident.asset_id not in out or rank < out[ident.asset_id][0]:
            out[ident.asset_id] = (rank, ident.value)
    return {k: v for k, (_, v) in out.items()}


def segments_containing(db: Session, workspace_id: uuid.UUID, ip: str) -> list[Segment]:
    """Subnets whose CIDR contains the address; used to suggest segment membership."""
    addr = ipaddress.ip_address(ip)
    segments = db.scalars(
        select(Segment).where(Segment.workspace_id == workspace_id, Segment.cidr.is_not(None))
    )
    return [s for s in segments if s.cidr and addr in ipaddress.ip_network(str(s.cidr))]
