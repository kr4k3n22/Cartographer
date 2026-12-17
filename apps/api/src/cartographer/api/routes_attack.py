"""ATT&CK reference data (system administrators load it) and the workspace matrix (read-only).

The matrix joins three things per technique: whether a detection rule or hunting view looks for
it and the data it needs is present, rule matches in the window, and where analysts cited it
(findings, hypotheses, hunts, adversary path hops). Coverage means a rule or view looks for the
technique, not that it would catch it.
"""

import hashlib
import json
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanRead, Db, SystemAdmin
from cartographer.api.routes_hunting import compute, window
from cartographer.api.schemas import (
    AttackDomain,
    AttackFileOut,
    AttackLoad,
    AttackMatrix,
    AttackOverview,
    AttackSetOut,
    AttackSetUpdate,
)
from cartographer.core import attack, audit, hunting
from cartographer.core.ip_reference import ReferenceError, reference_dir
from cartographer.core.models import (
    AdversaryPath,
    AdversaryPathHop,
    AttackSet,
    Finding,
    Hunt,
    Hypothesis,
)

router = APIRouter(tags=["attack"])

BUILTIN_NOTE = (
    "No ATT&CK bundle is loaded, so only the techniques Cartographer's rules and views refer to "
    "are shown. A system administrator can load MITRE's bundle from the reference folder."
)
REFS_PER_KIND = 25


# --- reference data (system administrators) ----------------------------------------------------


def _get(db: Session, set_id: uuid.UUID) -> AttackSet:
    s = db.get(AttackSet, set_id)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "ATT&CK set not found.")
    return s


def _deactivate(db: Session, actor: Any, domain: str) -> None:
    """Switch off the active set of a domain, with an audit event, before another goes on."""
    for prev in db.scalars(
        select(AttackSet).where(AttackSet.domain == domain, AttackSet.active)
    ).all():
        old = audit.snapshot(prev, exclude={"matrix"})
        prev.active = False
        audit.record(
            db,
            action="attack.updated",
            actor_id=actor.id,
            actor_name=actor.name,
            object_type="attack_set",
            object_id=prev.id,
            prior=old,
            new=audit.snapshot(prev, exclude={"matrix"}),
            correlation_id=actor.correlation_id,
        )
    db.flush()


@router.get("/admin/attack", response_model=AttackOverview)
def overview(actor: SystemAdmin, db: Db) -> AttackOverview:
    sets = db.scalars(select(AttackSet).order_by(AttackSet.loaded_at.desc())).all()
    return AttackOverview(
        folder=str(reference_dir()),
        files=[AttackFileOut(name=n, size=s) for n, s in attack.list_bundles()],
        sets=[AttackSetOut.model_validate(s) for s in sets],
        attribution=attack.ATTRIBUTION,
    )


@router.post("/admin/attack", response_model=AttackSetOut, status_code=status.HTTP_201_CREATED)
def load(body: AttackLoad, actor: SystemAdmin, db: Db) -> AttackSet:
    """Read a bundle from the reference folder and make it the active set for its domain."""
    try:
        path = attack.resolve_bundle(body.filename)
        data = path.read_bytes()
        bundle = attack.parse(data)
    except ReferenceError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    _deactivate(db, actor, bundle.domain)
    s = AttackSet(
        domain=bundle.domain,
        filename=body.filename,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        name=bundle.name,
        version=bundle.version,
        modified=bundle.modified,
        tactic_count=len(bundle.tactics),
        technique_count=len(bundle.techniques),
        matrix={"tactics": bundle.tactics, "techniques": bundle.techniques},
        active=True,
        loaded_by=actor.id,
    )
    db.add(s)
    db.flush()
    audit.record(
        db,
        action="attack.loaded",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="attack_set",
        object_id=s.id,
        new=audit.snapshot(s, exclude={"matrix"}),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    db.refresh(s)
    return s


@router.patch("/admin/attack/{set_id}", response_model=AttackSetOut)
def set_active(set_id: uuid.UUID, body: AttackSetUpdate, actor: SystemAdmin, db: Db) -> AttackSet:
    s = _get(db, set_id)
    old = audit.snapshot(s, exclude={"matrix"})
    if body.active and not s.active:
        _deactivate(db, actor, s.domain)
    s.active = body.active
    db.flush()
    audit.record(
        db,
        action="attack.updated",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="attack_set",
        object_id=s.id,
        prior=old,
        new=audit.snapshot(s, exclude={"matrix"}),
        correlation_id=actor.correlation_id,
    )
    db.commit()
    db.refresh(s)
    return s


@router.delete("/admin/attack/{set_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete(set_id: uuid.UUID, actor: SystemAdmin, db: Db) -> None:
    s = _get(db, set_id)
    audit.record(
        db,
        action="attack.deleted",
        actor_id=actor.id,
        actor_name=actor.name,
        object_type="attack_set",
        object_id=s.id,
        prior=audit.snapshot(s, exclude={"matrix"}),
        correlation_id=actor.correlation_id,
    )
    db.delete(s)
    db.commit()


# --- workspace matrix ---------------------------------------------------------------------------


def _shortname(tactic: str) -> str:
    return tactic.lower().replace(" ", "-")


def _builtin() -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    tactics = [{"id": "", "name": t, "shortname": _shortname(t)} for t in hunting.TACTIC_ORDER]
    techniques = [
        {
            "id": tid,
            "name": name,
            "tactics": [_shortname(tactic)],
            "parent": tid.split(".")[0] if "." in tid else None,
            "platforms": [],
        }
        for tid, (name, tactic) in sorted(hunting.TECHNIQUES.items())
    ]
    return tactics, techniques


def _citations(db: Session, ws: uuid.UUID) -> dict[str, dict[str, list[dict[str, str]]]]:
    """Where analysts cited each technique in this workspace."""
    out: dict[str, dict[str, list[dict[str, str]]]] = {}

    def add(tid: str, kind: str, ref: dict[str, str]) -> None:
        tid = tid.strip().upper()
        if not tid:
            return
        lst = out.setdefault(tid, {}).setdefault(kind, [])
        if len(lst) < REFS_PER_KIND:
            lst.append(ref)

    for f in db.execute(
        select(Finding.id, Finding.title, Finding.verification, Finding.techniques).where(
            Finding.workspace_id == ws
        )
    ):
        for tid in f.techniques or []:
            add(tid, "findings", {"id": str(f.id), "title": f.title, "state": f.verification})
    for h in db.execute(
        select(Hypothesis.id, Hypothesis.statement, Hypothesis.status, Hypothesis.techniques).where(
            Hypothesis.workspace_id == ws
        )
    ):
        for tid in h.techniques or []:
            add(tid, "hypotheses", {"id": str(h.id), "title": h.statement[:200], "state": h.status})
    for hunt in db.execute(
        select(Hunt.id, Hunt.title, Hunt.status, Hunt.techniques).where(Hunt.workspace_id == ws)
    ):
        for tid in hunt.techniques or []:
            add(tid, "hunts", {"id": str(hunt.id), "title": hunt.title, "state": hunt.status})
    for hop in db.execute(
        select(
            AdversaryPathHop.technique,
            AdversaryPathHop.seq,
            AdversaryPathHop.verification,
            AdversaryPath.id,
            AdversaryPath.name,
        )
        .join(AdversaryPath, AdversaryPath.id == AdversaryPathHop.path_id)
        .where(AdversaryPathHop.workspace_id == ws, AdversaryPathHop.technique != "")
    ):
        add(
            hop.technique,
            "hops",
            {
                "id": str(hop.id),
                "title": f"{hop.name}, hop {hop.seq}",
                "state": str(getattr(hop.verification, "value", hop.verification)),
            },
        )
    return out


def build_matrix(
    db: Session, ws: uuid.UUID, domain: str, start: datetime, end: datetime
) -> dict[str, Any]:
    active = db.scalars(select(AttackSet).where(AttackSet.active)).all()
    available = sorted({s.domain for s in active} | {"enterprise"})
    loaded = next((s for s in active if s.domain == domain), None)
    if loaded is not None:
        tactics, techniques = loaded.matrix["tactics"], loaded.matrix["techniques"]
        source, set_name, version = "loaded", loaded.name, loaded.version
    elif domain == "enterprise":
        tactics, techniques = _builtin()
        source, set_name, version = "builtin", "Built-in list", ""
    else:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No ATT&CK set is loaded for this domain.")

    known = {t["id"] for t in techniques}
    by_tactic: dict[str, list[str]] = {t["shortname"]: [] for t in tactics}
    for t in techniques:
        if t["parent"] is None:
            for s in t["tactics"]:
                if s in by_tactic:
                    by_tactic[s].append(t["id"])

    coverage = (
        {r["technique"]: r for r in compute(db, ws, "coverage", start, end)["techniques"]}
        if domain == "enterprise"
        else {}
    )
    cited = _citations(db, ws)
    cells = []
    for tid in sorted(set(coverage) | set(cited)):
        cov = coverage.get(tid, {})
        refs = cited.get(tid, {})
        cells.append(
            {
                "technique": tid,
                "coverage": cov.get("state"),
                "rules": cov.get("rules", []),
                "views": cov.get("views", []),
                "hits": sum(r["hits"] for r in cov.get("rules", [])),
                "findings": refs.get("findings", []),
                "hypotheses": refs.get("hypotheses", []),
                "hunts": refs.get("hunts", []),
                "hops": refs.get("hops", []),
            }
        )
    return {
        "domain": domain,
        "source": source,
        "set_name": set_name,
        "version": version,
        "available_domains": available,
        "start": start,
        "end": end,
        "tactics": [
            {**t, "techniques": sorted(by_tactic.get(t["shortname"], []))} for t in tactics
        ],
        "techniques": techniques,
        "cells": [c for c in cells if c["technique"] in known],
        "unmatched": sorted(c["technique"] for c in cells if c["technique"] not in known),
        "attribution": attack.ATTRIBUTION if source == "loaded" else BUILTIN_NOTE,
    }


Days = Annotated[int | None, Query(ge=1, le=92)]


def _window(
    db: Session, ws: uuid.UUID, start: datetime | None, end: datetime | None, days: int | None
) -> tuple[datetime, datetime]:
    """The hunting window; ``days`` without a start counts back from the end."""
    start, end = window(db, ws, start, end)
    if days is not None:
        start = end - timedelta(days=days)
    return start, end


@router.get("/workspaces/{workspace_id}/attack/matrix", response_model=AttackMatrix)
def matrix(
    access: CanRead,
    db: Db,
    domain: AttackDomain = "enterprise",
    start: datetime | None = None,
    end: datetime | None = None,
    days: Days = None,
) -> AttackMatrix:
    start, end = _window(db, access.id, start, end, days)
    return AttackMatrix.model_validate(build_matrix(db, access.id, domain, start, end))


NAVIGATOR_COLORS = {
    "rule_with_data": "#4f9d69",
    "view_with_data": "#9cc8a8",
    "no_data": "#e0b354",
}


@router.get("/workspaces/{workspace_id}/attack/navigator")
def navigator(
    access: CanRead,
    db: Db,
    layer: Literal["coverage", "activity"] = Query("coverage"),
    domain: AttackDomain = "enterprise",
    start: datetime | None = None,
    end: datetime | None = None,
    days: Days = None,
) -> Response:
    """The matrix as an ATT&CK Navigator layer file, for use in a local copy of Navigator."""
    start, end = _window(db, access.id, start, end, days)
    m = build_matrix(db, access.id, domain, start, end)
    scores: dict[str, tuple[int, str]] = {}
    colors: dict[str, str] = {}
    if layer == "coverage":
        rank = {"rule_with_data": 3, "view_with_data": 2, "no_data": 1}
        for c in m["cells"]:
            if c["coverage"]:
                names = [r["title"] for r in c["rules"]] + [v["title"] for v in c["views"]]
                scores[c["technique"]] = (rank[c["coverage"]], "; ".join(names))
                colors[c["technique"]] = NAVIGATOR_COLORS[c["coverage"]]
        legend = [
            ("Rule, data present", NAVIGATOR_COLORS["rule_with_data"]),
            ("Hunting view, data present", NAVIGATOR_COLORS["view_with_data"]),
            ("Looked for, data missing", NAVIGATOR_COLORS["no_data"]),
        ]
        description = (
            "Techniques Cartographer's rules and hunting views look for, and whether this "
            "workspace holds the records they need. Coverage is not detection."
        )
    else:
        for c in m["cells"]:
            parts = {
                "rule matches": c["hits"],
                "findings": len(c["findings"]),
                "hypotheses": len(c["hypotheses"]),
                "hunts": len(c["hunts"]),
                "path hops": len(c["hops"]),
            }
            total = sum(parts.values())
            if total:
                comment = ", ".join(f"{n} {k}" for k, n in parts.items() if n)
                scores[c["technique"]] = (total, comment)
        legend = []
        description = (
            f"Rule matches from {start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC plus "
            "findings, hypotheses, hunts and adversary path hops that cite each technique. "
            "Matches are leads, not confirmed activity."
        )
    body = attack.navigator_layer(
        name=f"Cartographer {layer}",
        description=description,
        domain=domain,
        attack_version=m["version"],
        scores=scores,
        legend=legend,
        colors=colors or None,
    )
    return Response(
        content=json.dumps(body, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="cartographer-{layer}-layer.json"'},
    )
