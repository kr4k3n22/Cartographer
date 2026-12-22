"""Blast radius from a set of assets: an inference from records, each edge cited. Read-only."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess
from cartographer.api.routes_hunting import window
from cartographer.api.schemas import (
    BlastAssessmentCreate,
    BlastAssessmentOut,
    BlastAssessmentSummary,
    BlastKind,
    BlastPath,
    BlastPathAccept,
    BlastPathReject,
    BlastPaths,
    BlastRadius,
)
from cartographer.core import ai, audit, blast, blast_paths
from cartographer.core.models import (
    AdversaryPath,
    AdversaryPathHop,
    AiRequest,
    Asset,
    BlastAssessment,
    BlastPathReview,
    Confidence,
    EvidenceItem,
    PathStatus,
    User,
    Verification,
)

router = APIRouter(tags=["blast radius"])


def radius(
    db: Session, ws: uuid.UUID, seeds: list[uuid.UUID], depth: int, days: int,
    kinds: set[str] | None = None,
) -> BlastRadius:  # fmt: skip
    _, end = window(db, ws, None, None)
    start = end - timedelta(days=days)
    reach = blast.compute(db, ws, seeds, depth, start, end, kinds)
    if not reach.seeds:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset in this workspace.")
    rows = db.execute(
        select(
            Asset.id, Asset.name, Asset.asset_type, Asset.criticality, Asset.assessment_state
        ).where(Asset.workspace_id == ws, Asset.id.in_(list(reach.hops)))
    ).all()
    assets = sorted(
        (
            {"id": r.id, "name": r.name, "asset_type": r.asset_type,
             "criticality": str(r.criticality), "assessment_state": str(r.assessment_state),
             "hop": reach.hops[r.id]}
            for r in rows
        ),
        key=lambda a: (a["hop"], a["name"]),
    )  # fmt: skip
    return BlastRadius.model_validate(
        {
            "seeds": reach.seeds,
            "depth": depth,
            "start": start,
            "end": end,
            "assets": assets,
            "edges": reach.edges,
            "notes": reach.notes,
        }
    )


@router.get("/workspaces/{workspace_id}/blast-radius", response_model=BlastRadius)
def get_radius(
    access: CanRead,
    db: Db,
    asset: Annotated[list[uuid.UUID], Query(min_length=1, max_length=40)],
    depth: Annotated[int, Query(ge=1, le=blast.MAX_DEPTH)] = 2,
    days: Annotated[int, Query(ge=1, le=92)] = 7,
    kind: Annotated[list[BlastKind] | None, Query()] = None,
) -> BlastRadius:
    """Assets reachable within ``depth`` hops over answered admin-protocol connections in the
    last ``days`` days of records, recorded relationships, and accounts seen on more than one
    host. Potential reach, not observed movement."""
    return radius(db, access.id, asset, depth, days, set(kind) if kind else None)


# --- lateral movement paths (ADR 0036) --------------------------------------------------------


def _paths(
    db: Session, ws: uuid.UUID, seeds: list[uuid.UUID], depth: int, days: int,
    kinds: set[str] | None,
) -> tuple[BlastRadius, list[dict[str, Any]], list[str]]:  # fmt: skip
    r = radius(db, ws, seeds, depth, days, kinds)
    reach = blast.Reach(
        seeds=r.seeds,
        hops={a.id: a.hop for a in r.assets},
        edges=[e.model_dump() for e in r.edges],
    )
    assets = {a.id: a.model_dump() for a in r.assets}
    found, notes = blast_paths.build(db, ws, reach, assets, r.start, r.end)
    out = [
        BlastPath.model_validate(blast_paths.path_out(p, assets)).model_dump(mode="json")
        for p in found
    ]
    return r, out, notes


@router.get("/workspaces/{workspace_id}/blast-radius/paths", response_model=BlastPaths)
def get_paths(
    access: CanRead,
    db: Db,
    asset: Annotated[list[uuid.UUID], Query(min_length=1, max_length=40)],
    depth: Annotated[int, Query(ge=1, le=blast.MAX_DEPTH)] = 2,
    days: Annotated[int, Query(ge=1, le=92)] = 7,
    kind: Annotated[list[BlastKind] | None, Query()] = None,
) -> BlastPaths:
    """The strongest path to each reached asset, with ATT&CK techniques from a fixed playbook,
    the records behind each step and a rule-based confidence. Potential reach, not observed
    movement. Read-only; nothing is stored."""
    r, found, notes = _paths(db, access.id, asset, depth, days, set(kind) if kind else None)
    return BlastPaths.model_validate(
        {"seeds": r.seeds, "depth": r.depth, "start": r.start, "end": r.end,
         "assets": r.assets, "paths": found, "notes": r.notes + notes}
    )  # fmt: skip


def _usernames(db: Session, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.username).where(User.id.in_(ids))).all())


def _assessment(db: Session, ws: uuid.UUID, assessment_id: uuid.UUID) -> BlastAssessment:
    a = db.get(BlastAssessment, assessment_id)
    if a is None or a.workspace_id != ws:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such assessment in this workspace.")
    return a


def _assessment_out(db: Session, a: BlastAssessment) -> BlastAssessmentOut:
    reviews = list(
        db.scalars(
            select(BlastPathReview)
            .where(BlastPathReview.assessment_id == a.id)
            .order_by(BlastPathReview.path_key)
        )
    )
    names = _usernames(db, {a.created_by} | {r.reviewed_by for r in reviews})
    from cartographer.api import routes_ai  # routes_ai imports this module

    req = db.get(AiRequest, a.request_id) if a.request_id else None
    request = routes_ai._out(db, [req])[0] if req is not None else None
    return BlastAssessmentOut.model_validate(
        {
            "id": a.id, "seeds": a.seeds, "depth": a.depth, "days": a.days, "kinds": a.kinds,
            "start": a.window_start, "end": a.window_end,
            "assets": sorted(a.assets.values(), key=lambda x: (x["hop"], x["name"])),
            "paths": a.paths, "notes": a.notes, "facts": a.facts, "request": request,
            "ai": a.ai_result if a.ai_result else None,
            "reviews": [
                {"path_key": r.path_key, "state": r.state,
                 "adversary_path_id": r.adversary_path_id, "note": r.note,
                 "reviewed_by_name": names.get(r.reviewed_by, ""), "reviewed_at": r.reviewed_at}
                for r in reviews
            ],
            "created_by_name": names.get(a.created_by, ""), "created_at": a.created_at,
        }
    )  # fmt: skip


def _ask_ai(db: Session, access: WorkspaceAccess, a: BlastAssessment) -> None:
    """Queue the model's second opinion on the assessment's paths."""
    from cartographer.api import routes_ai  # routes_ai imports this module

    cfg = ai.load_settings(db)
    state = ai.availability(cfg, access.workspace)
    if not state.available:
        raise HTTPException(status.HTTP_409_CONFLICT, state.reason)
    if not a.paths:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "There are no paths to assess.")
    current = db.get(AiRequest, a.request_id) if a.request_id else None
    if current is not None and current.status in ("queued", "running"):
        raise HTTPException(status.HTTP_409_CONFLICT, "The model is still working on this.")
    assets = {str(k): v for k, v in a.assets.items()}
    a.facts = blast_paths.facts(a.paths, assets)
    a.ai_result = {}
    req = ai.new_request(
        db,
        cfg,
        workspace_id=access.id,
        user_id=access.actor.id,
        feature=blast_paths.FEATURE,
        subject_type="blast_assessment",
        subject_id=a.id,
        input_text=blast_paths.user_input(a.paths, a.facts),
    )
    a.request_id = req.id
    db.flush()
    routes_ai._start(db, access, req)


@router.post(
    "/workspaces/{workspace_id}/blast-assessments",
    response_model=BlastAssessmentOut,
    status_code=status.HTTP_201_CREATED,
)
def create_assessment(body: BlastAssessmentCreate, access: CanEdit, db: Db) -> BlastAssessmentOut:
    """Work out and keep the lateral movement paths from a set of assets, optionally asking the
    model for a second opinion. Nothing on the map changes; paths are reviewed one by one."""
    kinds = sorted(set(body.kinds)) if body.kinds else list(blast.KINDS)
    if body.ask_ai:
        state = ai.availability(ai.load_settings(db), access.workspace)
        if not state.available:
            raise HTTPException(status.HTTP_409_CONFLICT, state.reason)
    r, found, notes = _paths(db, access.id, body.asset_ids, body.depth, body.days, set(kinds))
    a = BlastAssessment(
        workspace_id=access.id,
        seeds=r.seeds,
        depth=body.depth,
        days=body.days,
        kinds=kinds,
        window_start=r.start,
        window_end=r.end,
        assets={str(x.id): x.model_dump(mode="json") for x in r.assets},
        paths=found,
        notes=r.notes + notes,
        facts=[],
        created_by=access.actor.id,
    )
    db.add(a)
    db.flush()
    audit.record(
        db,
        action="blast.assessed",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="blast_assessment",
        object_id=a.id,
        new={"seeds": [str(s) for s in a.seeds], "depth": a.depth, "days": a.days,
             "kinds": kinds, "paths": len(found), "ask_ai": body.ask_ai},
        correlation_id=access.actor.correlation_id,
    )  # fmt: skip
    if body.ask_ai and found:
        _ask_ai(db, access, a)
    db.commit()
    db.refresh(a)
    return _assessment_out(db, a)


@router.get(
    "/workspaces/{workspace_id}/blast-assessments", response_model=list[BlastAssessmentSummary]
)
def list_assessments(
    access: CanRead,
    db: Db,
    asset: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[BlastAssessmentSummary]:
    """Earlier assessments, newest first; with ``asset``, those that started from it."""
    q = select(BlastAssessment).where(BlastAssessment.workspace_id == access.id)
    if asset is not None:
        q = q.where(BlastAssessment.seeds.contains([asset]))
    rows = list(db.scalars(q.order_by(BlastAssessment.created_at.desc()).limit(limit)))
    names = _usernames(db, {r.created_by for r in rows})
    counts: dict[tuple[uuid.UUID, str], int] = {}
    if rows:
        for aid, state, n in db.execute(
            select(BlastPathReview.assessment_id, BlastPathReview.state, func.count())
            .where(BlastPathReview.assessment_id.in_([r.id for r in rows]))
            .group_by(BlastPathReview.assessment_id, BlastPathReview.state)
        ):
            counts[(aid, state)] = int(n)
    statuses = (
        dict(
            db.execute(
                select(AiRequest.id, AiRequest.status).where(
                    AiRequest.id.in_([r.request_id for r in rows if r.request_id])
                )
            ).all()
        )
        if rows
        else {}
    )
    return [
        BlastAssessmentSummary(
            id=r.id,
            seeds=r.seeds,
            seed_names=[str(r.assets.get(str(s), {}).get("name", "")) for s in r.seeds],
            depth=r.depth,
            days=r.days,
            path_count=len(r.paths),
            ai_status=statuses.get(r.request_id, "") if r.request_id else "",
            accepted=counts.get((r.id, "accepted"), 0),
            rejected=counts.get((r.id, "rejected"), 0),
            created_by_name=names.get(r.created_by, ""),
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get(
    "/workspaces/{workspace_id}/blast-assessments/{assessment_id}",
    response_model=BlastAssessmentOut,
)
def get_assessment(assessment_id: uuid.UUID, access: CanRead, db: Db) -> BlastAssessmentOut:
    return _assessment_out(db, _assessment(db, access.id, assessment_id))


@router.post(
    "/workspaces/{workspace_id}/blast-assessments/{assessment_id}/ai",
    response_model=BlastAssessmentOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def ask_ai(assessment_id: uuid.UUID, access: CanEdit, db: Db) -> BlastAssessmentOut:
    """Ask the model for its assessment of the stored paths, replacing an earlier one."""
    a = _assessment(db, access.id, assessment_id)
    _ask_ai(db, access, a)
    db.commit()
    db.refresh(a)
    return _assessment_out(db, a)


def _review(
    db: Session, a: BlastAssessment, key: str
) -> tuple[dict[str, Any], BlastPathReview | None]:
    path = next((p for p in a.paths if p["key"] == key), None)
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such path in this assessment.")
    existing = db.scalar(
        select(BlastPathReview).where(
            BlastPathReview.assessment_id == a.id, BlastPathReview.path_key == key
        )
    )
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"This path was already {existing.state}.")
    return path, existing


def _existing_evidence(db: Session, ws: uuid.UUID, ids: list[str]) -> list[str]:
    wanted = [uuid.UUID(i) for i in dict.fromkeys(ids)]
    if not wanted:
        return []
    found = set(
        db.scalars(
            select(EvidenceItem.id).where(
                EvidenceItem.workspace_id == ws, EvidenceItem.id.in_(wanted)
            )
        )
    )
    return [str(i) for i in wanted if i in found][:10]


@router.post(
    "/workspaces/{workspace_id}/blast-assessments/{assessment_id}/paths/{key}/accept",
    response_model=BlastAssessmentOut,
)
def accept_path(
    assessment_id: uuid.UUID, key: str, body: BlastPathAccept, access: CanEdit, db: Db
) -> BlastAssessmentOut:
    """Save a path as an adversary path with status "hypothesis" and inferred hops, citing the
    assessment, the rules and (when used) the checked AI answer. The analyst's decision."""
    a = _assessment(db, access.id, assessment_id)
    path, _ = _review(db, a, key)
    ai_path = (a.ai_result.get("paths") or {}).get(key) if body.use_ai and a.ai_result else None
    req = db.get(AiRequest, a.request_id) if ai_path and a.request_id else None
    seed_names = ", ".join(str(a.assets.get(str(s), {}).get("name", "?")) for s in a.seeds)
    lines = [
        f"Worked out from the blast radius of {seed_names} over {a.depth} hops and "
        f"{a.days} days of records ending {a.window_end:%Y-%m-%d}. Potential path from records, "
        "not observed movement.",
        f"Rule confidence: {path['confidence']}. " + " ".join(path["reasons"]),
    ]
    if ai_path:
        model = f"{req.model} ({req.location})" if req else "a language model"
        lines.append(
            f"AI assessment by {model}, checked against facts {', '.join(ai_path['facts'])}: "
            f"likelihood {ai_path['likelihood']}. {ai_path['reason']}"
        )
        if ai_path["checks"]:
            lines.append("Suggested checks: " + " ".join(ai_path["checks"]))
    lines.append(f"Accepted by {access.actor.name} on {datetime.now(UTC):%Y-%m-%d}.")
    confidence = ai_path["likelihood"] if ai_path else path["confidence"]
    p = AdversaryPath(
        workspace_id=access.id,
        name=body.name or f"Possible path to {path['target_name']}"[:200],
        description="\n".join(lines)[:20000],
        status=PathStatus.HYPOTHESIS,
        confidence=Confidence(confidence),
        created_by=access.actor.id,
    )
    db.add(p)
    db.flush()
    for n, step in enumerate(path["steps"], 1):
        chosen = ""
        if ai_path:
            chosen = next((t["technique"] for t in ai_path["techniques"] if t["step"] == n), "")
        if not chosen:
            chosen = next((t["id"] for t in step["techniques"] if t["role"] == "primary"), "")
        ev = [str(i) for e in step["edges"] for i in e["evidence_ids"]]
        ev += [str(i) for s in step["signs"] for i in s["evidence_ids"]]
        ev += [str(i) for d in step["detections"] for i in d["evidence_ids"]]
        note = "; ".join(e["detail"] for e in step["edges"]) + ". " + " ".join(step["reasons"])
        db.add(
            AdversaryPathHop(
                workspace_id=access.id,
                path_id=p.id,
                seq=n,
                source_asset_id=uuid.UUID(str(step["source"])),
                target_asset_id=uuid.UUID(str(step["target"])),
                technique=chosen,
                verification=Verification.INFERRED,
                note=note[:5000],
                evidence_ids=_existing_evidence(db, access.id, ev),
                created_by=access.actor.id,
            )
        )
    review = BlastPathReview(
        workspace_id=access.id,
        assessment_id=a.id,
        path_key=key,
        state="accepted",
        adversary_path_id=p.id,
        reviewed_by=access.actor.id,
    )
    db.add(review)
    db.flush()
    for action, otype, oid, new in (
        ("adversary_path.created", "adversary_path", p.id, audit.snapshot(p)),
        ("blast_path.accepted", "blast_assessment", a.id,
         {"path_key": key, "adversary_path_id": str(p.id), "used_ai": bool(ai_path),
          "request_id": str(a.request_id) if ai_path and a.request_id else None}),
    ):  # fmt: skip
        audit.record(
            db,
            action=action,
            actor_id=access.actor.id,
            actor_name=access.actor.name,
            workspace_id=access.id,
            object_type=otype,
            object_id=oid,
            new=new,
            correlation_id=access.actor.correlation_id,
        )
    db.commit()
    return _assessment_out(db, a)


@router.post(
    "/workspaces/{workspace_id}/blast-assessments/{assessment_id}/paths/{key}/reject",
    response_model=BlastAssessmentOut,
)
def reject_path(
    assessment_id: uuid.UUID, key: str, body: BlastPathReject, access: CanEdit, db: Db
) -> BlastAssessmentOut:
    """Mark a path as not worth following, with an optional note."""
    a = _assessment(db, access.id, assessment_id)
    _review(db, a, key)
    db.add(
        BlastPathReview(
            workspace_id=access.id,
            assessment_id=a.id,
            path_key=key,
            state="rejected",
            note=body.note,
            reviewed_by=access.actor.id,
        )
    )
    audit.record(
        db,
        action="blast_path.rejected",
        actor_id=access.actor.id,
        actor_name=access.actor.name,
        workspace_id=access.id,
        object_type="blast_assessment",
        object_id=a.id,
        new={"path_key": key, "note": body.note},
        correlation_id=access.actor.correlation_id,
    )
    db.commit()
    return _assessment_out(db, a)
