"""Choices around historical imports: flow CSV mapping profiles and evidence lineage."""

import uuid
from typing import Any

from sqlalchemy.orm import Session

from cartographer.core import evidence
from cartographer.core.models import EvidenceFormat, EvidenceItem, ImportProfile
from cartographer.core.parsers import ParseError, flow_csv

CSV_LIKE = (EvidenceFormat.UNKNOWN, EvidenceFormat.INVENTORY_CSV, EvidenceFormat.FLOW_CSV)
MAX_LINEAGE_DEPTH = 50


class ImportChoiceError(ValueError):
    """The requested profile or lineage cannot be used. The message is shown to the analyst."""


def _unprocessable(message: str) -> ImportChoiceError:
    return ImportChoiceError(message)


def header(item: EvidenceItem) -> list[str]:
    with evidence.path_for(item.sha256).open("rb") as f:
        head = f.read(64 * 1024)
    if b"\x00" in head:
        raise ImportChoiceError("This file is not text, so it cannot be read as a CSV.")
    columns = [c[:200] for c in flow_csv.header_of(head)][:500]
    if len(columns) < 2:
        raise ImportChoiceError("The first line of this file is not a CSV header row.")
    return columns


def default_flow_options(item: EvidenceItem) -> dict[str, Any]:
    """Options for a flow CSV queued on upload: the built-in profile that matched its header."""
    try:
        columns = header(item)
    except ImportChoiceError:
        columns = []
    profile_id = flow_csv.detect(columns) or "generic_flow"
    profile = flow_csv.BUILTIN[profile_id]
    return {
        "profile": profile.id,
        "profile_name": profile.name,
        "mapping": {k: list(v) for k, v in profile.columns.items()},
    }


def flow_options(
    db: Session, workspace_id: uuid.UUID, item: EvidenceItem, profile: str | None
) -> dict[str, Any]:
    """Resolve a profile choice to a mapping snapshot, and check it fits the file. The mapping
    is copied into the job so later edits to a saved profile do not change past imports."""
    if not profile:
        detected = flow_csv.detect(header(item))
        if detected is None:
            raise _unprocessable("No built-in profile fits this file's columns; choose a mapping.")
        profile = detected
    if profile in flow_csv.BUILTIN:
        p = flow_csv.BUILTIN[profile]
        options: dict[str, Any] = {
            "profile": p.id,
            "profile_name": p.name,
            "mapping": {k: list(v) for k, v in p.columns.items()},
        }
    else:
        try:
            pid = uuid.UUID(profile)
        except ValueError as exc:
            raise _unprocessable("Unknown import profile.") from exc
        saved = db.get(ImportProfile, pid)
        if saved is None or saved.workspace_id != workspace_id:
            raise _unprocessable("Unknown import profile.")
        options = {
            "profile": str(saved.id),
            "profile_name": saved.name,
            "mapping": dict(saved.mapping),
        }
    try:
        flow_csv.resolve(header(item), options["mapping"])
    except ParseError as exc:
        raise _unprocessable(str(exc)) from exc
    return options


def check_parent(db: Session, item: EvidenceItem, parent_id: uuid.UUID) -> None:
    """A parent must be other evidence in the same workspace, and lineage must not loop."""
    if parent_id == item.id:
        raise _unprocessable("Evidence cannot be derived from itself.")
    seen = {item.id}
    current: uuid.UUID | None = parent_id
    for _ in range(MAX_LINEAGE_DEPTH):
        if current is None:
            return
        parent = db.get(EvidenceItem, current)
        if parent is None or parent.workspace_id != item.workspace_id:
            raise _unprocessable("The parent must be evidence in this workspace.")
        if parent.id in seen:
            raise _unprocessable("That would make the evidence its own ancestor.")
        seen.add(parent.id)
        current = parent.derived_from_id
    raise _unprocessable("Lineage is too deep.")
