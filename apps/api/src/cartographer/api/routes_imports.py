"""Flow CSV mapping profiles, export templates, and CSV column previews."""

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from cartographer.api.deps import CanEdit, CanRead, Db
from cartographer.api.routes_evidence import _get_evidence, _log
from cartographer.api.schemas import (
    CsvColumns,
    ImportProfileCreate,
    ImportProfileOut,
    ImportTemplate,
)
from cartographer.core import imports, templates
from cartographer.core.models import ImportProfile
from cartographer.core.parsers import flow_csv

router = APIRouter(tags=["imports"])


def _builtin() -> list[ImportProfileOut]:
    return [
        ImportProfileOut(
            id=p.id,
            name=p.name,
            description=p.description,
            builtin=True,
            mapping={k: list(v) for k, v in p.columns.items()},
        )
        for p in flow_csv.BUILTIN.values()
    ]


def _saved_out(p: ImportProfile) -> ImportProfileOut:
    return ImportProfileOut(
        id=str(p.id),
        name=p.name,
        description=p.description,
        builtin=False,
        mapping={k: [str(v)] for k, v in p.mapping.items()},
    )


@router.get("/workspaces/{workspace_id}/import-profiles", response_model=list[ImportProfileOut])
def list_profiles(access: CanRead, db: Db) -> list[ImportProfileOut]:
    saved = db.scalars(
        select(ImportProfile)
        .where(ImportProfile.workspace_id == access.id)
        .order_by(ImportProfile.name)
    )
    return _builtin() + [_saved_out(p) for p in saved]


@router.post(
    "/workspaces/{workspace_id}/import-profiles",
    response_model=ImportProfileOut,
    status_code=status.HTTP_201_CREATED,
)
def create_profile(body: ImportProfileCreate, access: CanEdit, db: Db) -> ImportProfileOut:
    unknown = sorted(set(body.mapping) - set(flow_csv.FIELDS))
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown fields: {', '.join(unknown)}."
        )
    missing = [f for f in flow_csv.REQUIRED if f not in body.mapping]
    if missing:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "A profile must map: " + ", ".join(flow_csv.FIELDS[f] for f in missing) + ".",
        )
    profile = ImportProfile(
        workspace_id=access.id,
        name=body.name,
        description=body.description,
        mapping=dict(body.mapping),
        created_by=access.actor.id,
    )
    db.add(profile)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A profile with that name already exists."
        ) from exc
    _log(
        db,
        access,
        "import_profile.created",
        "import_profile",
        profile.id,
        new={"name": profile.name, "mapping": profile.mapping},
    )
    db.commit()
    return _saved_out(profile)


@router.delete(
    "/workspaces/{workspace_id}/import-profiles/{profile_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_profile(profile_id: uuid.UUID, access: CanEdit, db: Db) -> None:
    """Past imports keep the mapping they used; it was copied into each job."""
    profile = db.get(ImportProfile, profile_id)
    if profile is None or profile.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Profile not found.")
    _log(
        db,
        access,
        "import_profile.deleted",
        "import_profile",
        profile.id,
        prior={"name": profile.name, "mapping": profile.mapping},
    )
    db.delete(profile)
    db.commit()


@router.get("/workspaces/{workspace_id}/import-templates", response_model=list[ImportTemplate])
def list_templates(access: CanRead) -> list[ImportTemplate]:
    return [ImportTemplate(**t) for t in templates.as_dicts()]


@router.get("/workspaces/{workspace_id}/evidence/{evidence_id}/columns", response_model=CsvColumns)
def csv_columns(evidence_id: uuid.UUID, access: CanRead, db: Db) -> CsvColumns:
    """The header row of a CSV, for building a mapping. Values are returned as text only."""
    item = _get_evidence(db, access.id, evidence_id)
    if item.detected_format not in imports.CSV_LIKE:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This file is not a CSV.")
    try:
        columns = imports.header(item)
    except imports.ImportChoiceError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return CsvColumns(
        columns=columns,
        detected_profile=flow_csv.detect(columns),
        fields=dict(flow_csv.FIELDS),
        required=list(flow_csv.REQUIRED),
    )
