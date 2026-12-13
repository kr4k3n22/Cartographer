"""Workspace search and CSV inventory import/export."""

import csv
import io
from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import Response
from sqlalchemy import or_, select

from cartographer.api.deps import CanEdit, CanRead, Db
from cartographer.api.schemas import CsvImportRequest, CsvImportResult, CsvRowResult, SearchHit
from cartographer.core import audit, inventory
from cartographer.core.identifiers import IdentifierError, detect_ip_kind, normalize
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    AssetSegment,
    Criticality,
    IdentifierKind,
    Segment,
    SourceKind,
)

router = APIRouter(tags=["search", "import"])

CSV_COLUMNS = [
    "name",
    "type",
    "ip",
    "mac",
    "hostname",
    "fqdn",
    "segment",
    "criticality",
    "tags",
    "description",
]
MAX_ROWS = 10_000


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("/workspaces/{workspace_id}/search", response_model=list[SearchHit])
def search(
    access: CanRead, db: Db, q: Annotated[str, Query(min_length=1, max_length=200)]
) -> list[SearchHit]:
    pattern = _like(q.strip())
    hits: list[SearchHit] = []
    for a in db.scalars(
        select(Asset).where(Asset.workspace_id == access.id, Asset.name.ilike(pattern)).limit(25)
    ):
        hits.append(SearchHit(kind="asset", id=a.id, label=a.name, detail=a.asset_type))
    rows = db.execute(
        select(AssetIdentifier, Asset.name)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(AssetIdentifier.workspace_id == access.id, AssetIdentifier.value.ilike(pattern))
        .limit(25)
    ).all()
    for ident, name in rows:
        hits.append(
            SearchHit(
                kind="asset",
                id=ident.asset_id,
                label=name,
                detail=f"{ident.kind.value}: {ident.value}",
            )
        )
    for s in db.scalars(
        select(Segment)
        .where(
            Segment.workspace_id == access.id,
            or_(Segment.name.ilike(pattern), Segment.description.ilike(pattern)),
        )
        .limit(25)
    ):
        hits.append(
            SearchHit(
                kind="segment",
                id=s.id,
                label=s.name,
                detail=f"{s.kind.value} {s.cidr or ''}".strip(),
            )
        )
    return hits


@router.get("/workspaces/{workspace_id}/assets.csv")
def export_assets(access: CanRead, db: Db) -> Response:
    assets = list(
        db.scalars(select(Asset).where(Asset.workspace_id == access.id).order_by(Asset.name))
    )
    idents: dict[object, dict[IdentifierKind, list[str]]] = {}
    for i in db.scalars(
        select(AssetIdentifier).where(
            AssetIdentifier.workspace_id == access.id, AssetIdentifier.valid_to.is_(None)
        )
    ):
        idents.setdefault(i.asset_id, {}).setdefault(i.kind, []).append(i.value)
    seg_names = {
        s.id: s.name for s in db.scalars(select(Segment).where(Segment.workspace_id == access.id))
    }
    memberships: dict[object, list[str]] = {}
    for m in db.scalars(select(AssetSegment).where(AssetSegment.workspace_id == access.id)):
        memberships.setdefault(m.asset_id, []).append(seg_names[m.segment_id])
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for a in assets:
        ids = idents.get(a.id, {})
        ips = ids.get(IdentifierKind.IPV4, []) + ids.get(IdentifierKind.IPV6, [])
        row = [
            a.name,
            a.asset_type,
            ";".join(ips),
            ";".join(ids.get(IdentifierKind.MAC, [])),
            ";".join(ids.get(IdentifierKind.HOSTNAME, [])),
            ";".join(ids.get(IdentifierKind.FQDN, [])),
            ";".join(sorted(memberships.get(a.id, []))),
            a.criticality.value,
            ";".join(a.tags),
            a.description,
        ]
        # Neutralize spreadsheet formula injection in exported cells.
        writer.writerow(["'" + c if c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in row])
    audit.record(
        db,
        action="asset.exported",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="workspace",
        object_id=access.id,
        new={"count": len(assets), "format": "csv"},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="assets.csv"'},
    )


def _split(cell: str) -> list[str]:
    return [p.strip() for p in cell.replace(",", ";").split(";") if p.strip()]


@router.post("/workspaces/{workspace_id}/assets/import", response_model=CsvImportResult)
def import_assets(body: CsvImportRequest, access: CanEdit, db: Db) -> CsvImportResult:
    """Import an inventory CSV. With dry_run (the default) nothing is written.

    Columns (header row required, any order, case-insensitive): name, type, ip, mac, hostname,
    fqdn, segment, criticality, tags, description. Multiple values are separated by ';'.
    Rows that match an existing asset are imported as new assets with a warning; nothing is
    merged automatically.
    """
    reader = csv.DictReader(io.StringIO(body.csv_text.lstrip("﻿")))
    header = [h.strip().lower() for h in (reader.fieldnames or [])]
    results: list[CsvRowResult] = []
    if "name" not in header:
        return CsvImportResult(
            dry_run=body.dry_run,
            created=0,
            errors=1,
            warnings=0,
            rows=[
                CsvRowResult(
                    row=1,
                    status="error",
                    name="",
                    messages=["Header row must include a 'name' column."],
                )
            ],
        )
    unknown = [h for h in header if h not in CSV_COLUMNS]
    segments = {
        s.name.lower(): s
        for s in db.scalars(select(Segment).where(Segment.workspace_id == access.id))
    }
    created = 0
    seen_names: set[str] = set()
    for index, raw in enumerate(reader, start=2):
        if index - 1 > MAX_ROWS:
            results.append(
                CsvRowResult(
                    row=index, status="error", name="", messages=[f"Stopped after {MAX_ROWS} rows."]
                )
            )
            break
        row = {
            (k or "").strip().lower(): (v or "").strip()
            for k, v in raw.items()
            if isinstance(v, str)
        }
        name = row.get("name", "")
        messages: list[str] = []
        errors: list[str] = []
        if index == 2 and unknown:
            messages.append(f"Ignored unknown columns: {', '.join(unknown)}")
        if not name:
            errors.append("Missing name.")
        idents: list[tuple[IdentifierKind, str]] = []
        try:
            for ip in _split(row.get("ip", "")):
                kind = detect_ip_kind(ip)
                idents.append((kind, normalize(kind, ip)))
            for column, kind in (
                ("mac", IdentifierKind.MAC),
                ("hostname", IdentifierKind.HOSTNAME),
                ("fqdn", IdentifierKind.FQDN),
            ):
                idents.extend((kind, normalize(kind, v)) for v in _split(row.get(column, "")))
        except IdentifierError as exc:
            errors.append(str(exc))
        crit_raw = row.get("criticality", "").lower() or "unknown"
        if crit_raw not in {c.value for c in Criticality}:
            errors.append(f"Unknown criticality '{crit_raw}'.")
        seg_ids = []
        for seg_name in _split(row.get("segment", "")):
            seg = segments.get(seg_name.lower())
            if seg is None:
                errors.append(f"Unknown segment '{seg_name}'. Create it first.")
            else:
                seg_ids.append(seg.id)
        asset_type = (row.get("type", "") or "unknown").lower().replace(" ", "_")[:64]
        if errors:
            results.append(
                CsvRowResult(row=index, status="error", name=name, messages=messages + errors)
            )
            continue
        for dup, reason in inventory.find_duplicates(db, access.id, name, idents):
            messages.append(f"Possible duplicate of '{dup.name}': {reason}.")
        if name.lower() in seen_names:
            messages.append("Same name as an earlier row in this file.")
        seen_names.add(name.lower())
        asset_id = None
        if not body.dry_run:
            asset = Asset(
                workspace_id=access.id,
                name=name[:300],
                asset_type=asset_type,
                description=row.get("description", "")[:20000],
                criticality=Criticality(crit_raw),
                tags=[t[:64] for t in _split(row.get("tags", ""))][:50],
                source_kind=SourceKind.INVENTORY_IMPORT,
                created_by=access.actor.id,
                updated_by=access.actor.id,
            )
            db.add(asset)
            db.flush()
            inventory.add_identifiers(
                db,
                asset,
                idents,
                access.actor.id,
                source_kind=SourceKind.INVENTORY_IMPORT,
                source_ref=f"csv row {index}",
            )
            inventory.set_segments(db, asset, seg_ids)
            asset_id = asset.id
            created += 1
        results.append(
            CsvRowResult(
                row=index,
                status="warning" if messages else "ok",
                name=name,
                messages=messages,
                asset_id=asset_id,
            )
        )
    n_errors = sum(r.status == "error" for r in results)
    n_warnings = sum(r.status == "warning" for r in results)
    if not body.dry_run:
        audit.record(
            db,
            action="asset.imported",
            actor_id=access.actor.id,
            actor_name=access.actor.name,
            workspace_id=access.id,
            object_type="workspace",
            object_id=access.id,
            new={"format": "csv", "created": created, "rejected_rows": n_errors},
            correlation_id=access.actor.correlation_id,
        )
        db.commit()
    else:
        db.rollback()
    return CsvImportResult(
        dry_run=body.dry_run, rows=results, created=created, errors=n_errors, warnings=n_warnings
    )
