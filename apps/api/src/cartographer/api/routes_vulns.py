"""Known vulnerabilities by version (ADR 0035): operator-loaded NVD and KEV data, and the
CVEs whose criteria list a version recorded for an asset."""

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from cartographer.api.deps import CanRead, Db, SystemAdmin
from cartographer.api.schemas import (
    AssetVulnsOut,
    SoftwareOut,
    VulnDataOverview,
    VulnFileOut,
    VulnMatchOut,
    VulnSetLoad,
    VulnSetOut,
    VulnStatus,
    WorkspaceVulnRow,
    WorkspaceVulnsOut,
)
from cartographer.core import audit, ip_reference, jobs, vulns
from cartographer.core.models import Asset, VulnSet

router = APIRouter(tags=["vulnerabilities"])
MAX_ASSETS = 5_000


@router.get("/admin/vuln-data", response_model=VulnDataOverview)
def overview(actor: SystemAdmin, db: Db) -> VulnDataOverview:
    files = []
    for f in ip_reference.list_files():
        if not f.name.lower().endswith((".json", ".json.gz")):
            continue
        kind = vulns.kind_of(ip_reference.reference_dir() / f.name)
        files.append(
            VulnFileOut(
                name=f.name,
                size=f.size,
                kind=kind,
                kind_label=vulns.KINDS.get(kind or "", "not NVD or KEV data"),
            )
        )
    sets = db.scalars(select(VulnSet).order_by(VulnSet.loaded_at.desc())).all()
    return VulnDataOverview(
        folder=str(ip_reference.reference_dir()),
        files=files,
        sets=[VulnSetOut.model_validate(s) for s in sets],
        notice=vulns.NVD_NOTICE,
    )


@router.post("/admin/vuln-data", response_model=VulnSetOut, status_code=status.HTTP_202_ACCEPTED)
def load(body: VulnSetLoad, actor: SystemAdmin, db: Db) -> VulnSet:
    """Load an NVD feed or the KEV catalog from the reference folder. The worker copies it
    into the database; nothing is downloaded."""
    try:
        path = ip_reference.resolve(body.filename)
    except ip_reference.ReferenceError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    kind = vulns.kind_of(path)
    if kind is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "Not an NVD CVE JSON 2.0 feed or the CISA KEV catalog JSON (.json or .json.gz).",
        )
    ref = VulnSet(
        kind=kind,
        filename=body.filename,
        sha256=vulns.sha256(path),
        size=path.stat().st_size,
        loaded_by=actor.id,
    )
    db.add(ref)
    db.flush()
    audit.record(
        db,
        action="vuln_set.loaded",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="vuln_set",
        object_id=ref.id,
        new=audit.snapshot(ref),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    jobs.enqueue_vuln_set(ref.id, actor.id)
    db.refresh(ref)
    return ref


@router.delete("/admin/vuln-data/{set_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete(set_id: uuid.UUID, actor: SystemAdmin, db: Db) -> None:
    ref = db.get(VulnSet, set_id)
    if ref is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vulnerability data set not found.")
    if ref.status == "loading":
        raise HTTPException(status.HTTP_409_CONFLICT, "Wait for the load to finish.")
    audit.record(
        db,
        action="vuln_set.deleted",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="vuln_set",
        object_id=ref.id,
        prior=audit.snapshot(ref),
        correlation_id=actor.correlation_id,
    )
    db.delete(ref)
    db.commit()


def _software(items: list[vulns.Software]) -> list[SoftwareOut]:
    return [
        SoftwareOut(
            part=s.part, vendor=s.vendor, product=s.product, version=s.version,
            sources=s.sources,
            backport_possible=s.backport_possible, inferred=s.inferred,
        )
        for s in items
    ]  # fmt: skip


@router.get(
    "/workspaces/{workspace_id}/assets/{asset_id}/vulnerabilities", response_model=AssetVulnsOut
)
def asset_vulns(asset_id: uuid.UUID, access: CanRead, db: Db) -> AssetVulnsOut:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found.")
    software = vulns.inventory(db, access.id, [asset])
    matches = vulns.match(db, software)
    return AssetVulnsOut(
        asset_id=asset.id,
        status=VulnStatus(**vulns.status(db)),
        software=_software(software.get(asset.id, [])),
        matches=[VulnMatchOut.model_validate(m) for m in matches.get(asset.id, [])],
    )


@router.get("/workspaces/{workspace_id}/vulnerabilities", response_model=WorkspaceVulnsOut)
def workspace_vulns(access: CanRead, db: Db) -> WorkspaceVulnsOut:
    assets = list(
        db.scalars(
            select(Asset).where(Asset.workspace_id == access.id).order_by(Asset.name)
            .limit(MAX_ASSETS)
        )
    )  # fmt: skip
    software = vulns.inventory(db, access.id, assets)
    matches = vulns.match(db, software)
    rows = []
    for a in assets:
        found = matches.get(a.id, [])
        if not software.get(a.id):
            continue
        scores = [m["cvss_score"] for m in found if m["cvss_score"] is not None]
        rows.append(
            WorkspaceVulnRow(
                asset_id=a.id, asset_name=a.name, asset_type=a.asset_type,
                software=len(software[a.id]), matches=len(found),
                kev=sum(1 for m in found if m["kev"]),
                top_score=max(scores) if scores else None,
                top=[VulnMatchOut.model_validate(m) for m in found[:5]],
            )
        )  # fmt: skip
    rows.sort(key=lambda r: (-r.kev, -(r.top_score or 0), -r.matches, r.asset_name))
    return WorkspaceVulnsOut(
        status=VulnStatus(**vulns.status(db)), assets_checked=len(assets), rows=rows
    )
