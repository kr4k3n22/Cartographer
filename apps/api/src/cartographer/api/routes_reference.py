"""Operator-loaded ASN and country databases (system administrators only)."""

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from cartographer.api.deps import Db, SystemAdmin
from cartographer.api.schemas import (
    IpReferenceLoad,
    IpReferenceOverview,
    IpReferenceSetOut,
    IpReferenceUpdate,
    ReferenceFileOut,
)
from cartographer.core import audit, ip_reference, jobs, vulns
from cartographer.core.models import IpReferenceSet

router = APIRouter(tags=["reference data"])


def _get(db: Db, set_id: uuid.UUID) -> IpReferenceSet:
    ref = db.get(IpReferenceSet, set_id)
    if ref is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Reference set not found.")
    return ref


def _other_label(name: str) -> str:
    if not name.lower().endswith((".json", ".json.gz")):
        return "not a supported format"
    kind = vulns.kind_of(ip_reference.reference_dir() / name)
    if kind:
        return vulns.KINDS[kind] + ", see vulnerability data"
    if name.lower().startswith(("ja4", "oui", "mam")):
        return "device fingerprint data, read automatically"
    return "ATT&CK bundle, see ATT&CK data"


@router.get("/admin/ip-reference", response_model=IpReferenceOverview)
def overview(actor: SystemAdmin, db: Db) -> IpReferenceOverview:
    files = [
        ReferenceFileOut(
            name=f.name,
            size=f.size,
            file_format=f.file_format,
            format_label=ip_reference.FORMATS.get(f.file_format or "", _other_label(f.name)),
        )
        for f in ip_reference.list_files()
    ]
    sets = db.scalars(select(IpReferenceSet).order_by(IpReferenceSet.loaded_at.desc())).all()
    return IpReferenceOverview(
        folder=str(ip_reference.reference_dir()),
        files=files,
        sets=[IpReferenceSetOut.model_validate(s) for s in sets],
    )


@router.post(
    "/admin/ip-reference",
    response_model=IpReferenceSetOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def load(body: IpReferenceLoad, actor: SystemAdmin, db: Db) -> IpReferenceSet:
    """Load a file from the reference folder. The worker copies its networks into the database;
    nothing is downloaded."""
    try:
        path = ip_reference.resolve(body.filename)
        fmt = ip_reference.file_format(path)
        digest = ip_reference.sha256(path)
    except ip_reference.ReferenceError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    ref = IpReferenceSet(
        filename=body.filename,
        file_format=fmt,
        sha256=digest,
        size=path.stat().st_size,
        attribution=body.attribution.strip(),
        loaded_by=actor.id,
    )
    db.add(ref)
    db.flush()
    audit.record(
        db,
        action="ip_reference.loaded",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="ip_reference_set",
        object_id=ref.id,
        new=audit.snapshot(ref),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    jobs.enqueue_ip_reference(ref.id, actor.id)
    db.refresh(ref)
    return ref


@router.patch("/admin/ip-reference/{set_id}", response_model=IpReferenceSetOut)
def update(
    set_id: uuid.UUID, body: IpReferenceUpdate, actor: SystemAdmin, db: Db
) -> IpReferenceSet:
    ref = _get(db, set_id)
    if body.active and ref.status != "ready":
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Only a reference set that loaded can be used."
        )
    prior = audit.snapshot(ref)
    ref.active = body.active
    audit.record(
        db,
        action="ip_reference.updated",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="ip_reference_set",
        object_id=ref.id,
        prior=prior,
        new=audit.snapshot(ref),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    return ref


@router.delete("/admin/ip-reference/{set_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete(set_id: uuid.UUID, actor: SystemAdmin, db: Db) -> None:
    ref = _get(db, set_id)
    if ref.status == "loading":
        raise HTTPException(status.HTTP_409_CONFLICT, "Wait for the load to finish.")
    audit.record(
        db,
        action="ip_reference.deleted",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="ip_reference_set",
        object_id=ref.id,
        prior=audit.snapshot(ref),
        correlation_id=actor.correlation_id,
    )
    db.delete(ref)
    db.commit()
