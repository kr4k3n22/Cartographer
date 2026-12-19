"""Investigation core: findings, hypotheses, indicators and the links between them.

Findings, hypotheses and indicators are analyst records. Severity, confidence and verification
are separate fields. A finding becomes confirmed only after review by someone other than its
author, and only with supporting evidence linked or a written exception. A hypothesis is never a
finding until a lead analyst converts it. Indicator matches are leads, not compromise.
"""

import csv
import io
import uuid
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cartographer.api.deps import CanEdit, CanRead, Db, WorkspaceAccess, check_version
from cartographer.api.schemas import (
    FindingCreate,
    FindingOut,
    FindingReview,
    FindingUpdate,
    HypothesisCreate,
    HypothesisOut,
    HypothesisUpdate,
    IndicatorCreate,
    IndicatorImport,
    IndicatorImportResult,
    IndicatorImportRow,
    IndicatorMatch,
    IndicatorMatches,
    IndicatorOut,
    IndicatorSweepRow,
    IndicatorUpdate,
    LinkCreate,
    LinkOut,
)
from cartographer.core import audit
from cartographer.core import indicators as ind
from cartographer.core.models import (
    INDICATOR_TYPES,
    AdversaryPath,
    Asset,
    EvidenceItem,
    Finding,
    Hypothesis,
    Indicator,
    InvestigationLink,
    Relationship,
    User,
    WorkspaceMembership,
    WorkspaceRole,
)

router = APIRouter(tags=["investigation"])

MODERATORS = {WorkspaceRole.WORKSPACE_ADMIN, WorkspaceRole.LEAD_ANALYST}
CONTENT_FIELDS = {"title", "summary", "description", "severity", "techniques", "impact"}
MAX_LIST = 500
MAX_SWEEP = 500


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


def _names(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {
        r[0]: r[1]
        for r in db.execute(select(User.id, User.display_name).where(User.id.in_(wanted)))
    }


def _now() -> datetime:
    return datetime.now(UTC)


# --- links ------------------------------------------------------------------------------------

TARGET_MODELS: dict[str, Any] = {
    "asset": Asset,
    "evidence": EvidenceItem,
    "indicator": Indicator,
    "path": AdversaryPath,
    "hypothesis": Hypothesis,
    "finding": Finding,
    "relationship": Relationship,
}


def _describe(db: Session, kind: str, ids: set[uuid.UUID]) -> dict[uuid.UUID, tuple[str, str]]:
    """A label and a short detail for each linked record that still exists."""
    if not ids:
        return {}
    rows: Any
    if kind == "asset":
        rows = db.execute(select(Asset.id, Asset.name, Asset.asset_type).where(Asset.id.in_(ids)))
        return {r[0]: (r[1], r[2].replace("_", " ")) for r in rows}
    if kind == "evidence":
        rows = db.execute(
            select(EvidenceItem.id, EvidenceItem.filename, EvidenceItem.sha256).where(
                EvidenceItem.id.in_(ids)
            )
        )
        return {r[0]: (r[1], f"sha256 {r[2][:12]}…") for r in rows}
    if kind == "indicator":
        rows = db.execute(
            select(Indicator.id, Indicator.value, Indicator.type, Indicator.disposition).where(
                Indicator.id.in_(ids)
            )
        )
        return {r[0]: (r[1], f"{r[2]}, {r[3]}") for r in rows}
    if kind == "path":
        rows = db.execute(
            select(AdversaryPath.id, AdversaryPath.name, AdversaryPath.status).where(
                AdversaryPath.id.in_(ids)
            )
        )
        return {r[0]: (r[1], f"adversary path, {r[2].value}") for r in rows}
    if kind == "hypothesis":
        rows = db.execute(
            select(Hypothesis.id, Hypothesis.statement, Hypothesis.status).where(
                Hypothesis.id.in_(ids)
            )
        )
        return {r[0]: (r[1][:160], f"hypothesis, {r[2]}") for r in rows}
    if kind == "finding":
        rows = db.execute(
            select(Finding.id, Finding.title, Finding.severity, Finding.verification).where(
                Finding.id.in_(ids)
            )
        )
        return {r[0]: (r[1], f"{r[2]} severity, {r[3]}") for r in rows}
    if kind == "relationship":
        rels = list(db.scalars(select(Relationship).where(Relationship.id.in_(ids))))
        names = {
            r[0]: r[1]
            for r in db.execute(
                select(Asset.id, Asset.name).where(
                    Asset.id.in_(
                        {a for rel in rels for a in (rel.source_asset_id, rel.target_asset_id)}
                    )
                )
            )
        }
        return {
            rel.id: (
                f"{names.get(rel.source_asset_id, '?')} to {names.get(rel.target_asset_id, '?')}",
                f"{rel.rel_type.replace('_', ' ')}, {rel.verification.value}",
            )
            for rel in rels
        }
    return {}


def _links_out(db: Session, links: list[InvestigationLink]) -> list[LinkOut]:
    by_kind: dict[str, set[uuid.UUID]] = defaultdict(set)
    for link in links:
        by_kind[link.target_type].add(link.target_id)
    described = {k: _describe(db, k, ids) for k, ids in by_kind.items()}
    users = _names(db, {link.created_by for link in links})
    out = []
    for link in links:
        found = described.get(link.target_type, {}).get(link.target_id)
        out.append(
            LinkOut(
                id=link.id,
                target_type=link.target_type,
                target_id=link.target_id,
                role=link.role,
                note=link.note,
                label=found[0] if found else "(no longer exists)",
                detail=found[1] if found else "",
                exists=found is not None,
                created_by_name=users.get(link.created_by, ""),
                created_at=link.created_at,
            )
        )
    return out


def _links_of(db: Session, source_type: str, source_id: uuid.UUID) -> list[InvestigationLink]:
    return list(
        db.scalars(
            select(InvestigationLink)
            .where(
                InvestigationLink.source_type == source_type,
                InvestigationLink.source_id == source_id,
            )
            .order_by(InvestigationLink.created_at)
        )
    )


def _counts(db: Session, source_type: str, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, int]]:
    out: dict[uuid.UUID, dict[str, int]] = defaultdict(dict)
    if not ids:
        return out
    for sid, ttype, role, n in db.execute(
        select(
            InvestigationLink.source_id,
            InvestigationLink.target_type,
            InvestigationLink.role,
            func.count(),
        )
        .where(InvestigationLink.source_type == source_type, InvestigationLink.source_id.in_(ids))
        .group_by(
            InvestigationLink.source_id, InvestigationLink.target_type, InvestigationLink.role
        )
    ):
        key = f"{role}_{ttype}"
        out[sid][key] = int(n)
    return out


def _target_exists(db: Session, workspace_id: uuid.UUID, kind: str, target_id: uuid.UUID) -> bool:
    model = TARGET_MODELS[kind]
    return (
        db.scalar(
            select(func.count())
            .select_from(model)
            .where(model.id == target_id, model.workspace_id == workspace_id)
        )
        or 0
    ) > 0


def _has_supporting_evidence(db: Session, finding_id: uuid.UUID) -> bool:
    return (
        db.scalar(
            select(func.count())
            .select_from(InvestigationLink)
            .where(
                InvestigationLink.source_type == "finding",
                InvestigationLink.source_id == finding_id,
                InvestigationLink.target_type == "evidence",
                InvestigationLink.role == "supporting",
            )
        )
        or 0
    ) > 0


@router.post(
    "/workspaces/{workspace_id}/links", response_model=LinkOut, status_code=status.HTTP_201_CREATED
)
def create_link(body: LinkCreate, access: CanEdit, db: Db) -> LinkOut:
    source = (
        _finding(db, access, body.source_id)
        if body.source_type == "finding"
        else _hypothesis(db, access, body.source_id)
    )
    if body.source_type == body.target_type and body.source_id == body.target_id:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "A record cannot link to itself."
        )
    if not _target_exists(db, access.id, body.target_type, body.target_id):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Unknown {body.target_type}.")
    link = InvestigationLink(
        workspace_id=access.id, created_by=access.actor.id, **body.model_dump()
    )
    db.add(link)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "That link already exists.") from e
    _log(db, access, "link.created", body.source_type, source.id, new=audit.snapshot(link))
    db.commit()
    return _links_out(db, [link])[0]


@router.delete("/workspaces/{workspace_id}/links/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_link(link_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    link = db.get(InvestigationLink, link_id)
    if link is None or link.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Link not found.")
    if (
        link.source_type == "finding"
        and link.target_type == "evidence"
        and link.role == "supporting"
    ):
        f = db.get(Finding, link.source_id)
        if f is not None and f.verification == "confirmed" and not f.evidence_exception:
            remaining = (
                db.scalar(
                    select(func.count())
                    .select_from(InvestigationLink)
                    .where(
                        InvestigationLink.source_type == "finding",
                        InvestigationLink.source_id == f.id,
                        InvestigationLink.target_type == "evidence",
                        InvestigationLink.role == "supporting",
                        InvestigationLink.id != link.id,
                    )
                )
                or 0
            )
            if remaining == 0:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "This is the only supporting evidence of a confirmed finding. Change the "
                    "finding's verification first, or record an exception.",
                )
    prior = audit.snapshot(link)
    db.delete(link)
    db.flush()
    _log(db, access, "link.deleted", link.source_type, link.source_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/workspaces/{workspace_id}/links", response_model=list[dict[str, Any]])
def links_to(
    access: CanRead,
    db: Db,
    target_type: Annotated[str, Query(max_length=16)],
    target_id: uuid.UUID,
) -> list[dict[str, Any]]:
    """Findings and hypotheses that link to a record, for 'referenced by' panels."""
    links = list(
        db.scalars(
            select(InvestigationLink).where(
                InvestigationLink.workspace_id == access.id,
                InvestigationLink.target_type == target_type,
                InvestigationLink.target_id == target_id,
            )
        )
    )
    findings = _describe(
        db, "finding", {lk.source_id for lk in links if lk.source_type == "finding"}
    )
    hyps = _describe(
        db, "hypothesis", {lk.source_id for lk in links if lk.source_type == "hypothesis"}
    )
    out = []
    for lk in links:
        src = (findings if lk.source_type == "finding" else hyps).get(lk.source_id)
        if src:
            out.append(
                {
                    "source_type": lk.source_type,
                    "source_id": str(lk.source_id),
                    "role": lk.role,
                    "label": src[0],
                    "detail": src[1],
                }
            )
    return out


def _delete_links(db: Session, kind: str, record_id: uuid.UUID) -> None:
    db.execute(
        delete(InvestigationLink).where(
            or_(
                (InvestigationLink.source_type == kind)
                & (InvestigationLink.source_id == record_id),
                (InvestigationLink.target_type == kind)
                & (InvestigationLink.target_id == record_id),
            )
        )
    )


# --- findings ---------------------------------------------------------------------------------


def _finding(db: Session, access: WorkspaceAccess, finding_id: uuid.UUID) -> Finding:
    f = db.get(Finding, finding_id)
    if f is None or f.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found.")
    return f


def _findings_out(db: Session, items: list[Finding], with_links: bool = False) -> list[FindingOut]:
    users = _names(db, [u for f in items for u in (f.created_by, f.assigned_to, f.reviewed_by)])
    counts = _counts(db, "finding", [f.id for f in items])
    out = []
    for f in items:
        out.append(
            FindingOut(
                id=f.id,
                title=f.title,
                summary=f.summary,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                verification=f.verification,
                review_status=f.review_status,
                techniques=f.techniques,
                impact=f.impact,
                remediation=f.remediation,
                evidence_exception=f.evidence_exception,
                assigned_to=f.assigned_to,
                assigned_to_name=users.get(f.assigned_to, "") if f.assigned_to else "",
                reviewed_by_name=users.get(f.reviewed_by, "") if f.reviewed_by else "",
                reviewed_at=f.reviewed_at,
                review_note=f.review_note,
                created_at=f.created_at,
                created_by=f.created_by,
                created_by_name=users.get(f.created_by, ""),
                updated_at=f.updated_at,
                version=f.version,
                counts=counts.get(f.id, {}),
                links=_links_out(db, _links_of(db, "finding", f.id)) if with_links else [],
            )
        )
    return out


def _check_assignee(db: Session, workspace_id: uuid.UUID, user_id: uuid.UUID) -> None:
    member = db.scalar(
        select(func.count())
        .select_from(WorkspaceMembership)
        .where(
            WorkspaceMembership.workspace_id == workspace_id, WorkspaceMembership.user_id == user_id
        )
    )
    if not member:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The assignee is not a member of this workspace."
        )


@router.get("/workspaces/{workspace_id}/findings", response_model=list[FindingOut])
def list_findings(
    access: CanRead,
    db: Db,
    q: Annotated[str, Query(max_length=200)] = "",
    severity: Annotated[str, Query(max_length=16)] = "",
    verification: Annotated[str, Query(max_length=16)] = "",
    review_status: Annotated[str, Query(max_length=20)] = "",
) -> list[FindingOut]:
    query = select(Finding).where(Finding.workspace_id == access.id)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(or_(Finding.title.ilike(pattern), Finding.summary.ilike(pattern)))
    if severity:
        query = query.where(Finding.severity == severity)
    if verification:
        query = query.where(Finding.verification == verification)
    if review_status:
        query = query.where(Finding.review_status == review_status)
    items = list(db.scalars(query.order_by(Finding.created_at.desc()).limit(MAX_LIST)))
    return _findings_out(db, items)


@router.post(
    "/workspaces/{workspace_id}/findings",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
)
def create_finding(body: FindingCreate, access: CanEdit, db: Db) -> FindingOut:
    if body.assigned_to:
        _check_assignee(db, access.id, body.assigned_to)
    data = body.model_dump()
    data["techniques"] = list(dict.fromkeys(t for t in body.techniques if t))
    f = Finding(workspace_id=access.id, created_by=access.actor.id, **data)
    db.add(f)
    db.flush()
    _log(db, access, "finding.created", "finding", f.id, new=audit.snapshot(f))
    db.commit()
    return _findings_out(db, [f], with_links=True)[0]


@router.get("/workspaces/{workspace_id}/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, access: CanRead, db: Db) -> FindingOut:
    return _findings_out(db, [_finding(db, access, finding_id)], with_links=True)[0]


@router.patch("/workspaces/{workspace_id}/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingUpdate, access: CanEdit, db: Db
) -> FindingOut:
    f = _finding(db, access, finding_id)
    check_version(f.version, body.version)
    prior = audit.snapshot(f)
    changes = body.model_dump(exclude={"version", "unassign"}, exclude_none=True)
    if "techniques" in changes:
        changes["techniques"] = list(dict.fromkeys(t for t in changes["techniques"] if t))
    content = {k for k, v in changes.items() if k in CONTENT_FIELDS and getattr(f, k) != v}
    if (
        content
        and f.verification == "confirmed"
        and changes.get("verification", "confirmed") == "confirmed"
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A confirmed finding cannot be edited. Change its verification first; it will need "
            "review again.",
        )
    if body.assigned_to:
        _check_assignee(db, access.id, body.assigned_to)
    target = changes.get("verification", f.verification)
    if target == "confirmed" and f.verification != "confirmed":
        if f.review_status != "approved":
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "A finding can be confirmed only after review. Submit it for review first.",
            )
        exception = changes.get("evidence_exception", f.evidence_exception).strip()
        if not _has_supporting_evidence(db, f.id) and not exception:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "Link supporting evidence, or record why there is none, before confirming.",
            )
    for k, v in changes.items():
        setattr(f, k, v)
    if body.unassign:
        f.assigned_to = None
    # Changing what a finding says sends it back for review; leaving 'confirmed' does too.
    if (content and f.review_status == "approved") or (
        prior["verification"] == "confirmed" and f.verification != "confirmed"
    ):
        f.review_status = "in_review"
    f.updated_at = _now()
    f.updated_by = access.actor.id
    f.version += 1
    db.flush()
    _log(db, access, "finding.updated", "finding", f.id, prior, audit.snapshot(f))
    db.commit()
    return _findings_out(db, [f], with_links=True)[0]


@router.post("/workspaces/{workspace_id}/findings/{finding_id}/review", response_model=FindingOut)
def review_finding(
    finding_id: uuid.UUID, body: FindingReview, access: CanEdit, db: Db
) -> FindingOut:
    f = _finding(db, access, finding_id)
    check_version(f.version, body.version)
    prior = audit.snapshot(f)
    if body.decision == "submit":
        if f.review_status not in ("draft", "changes_requested"):
            raise HTTPException(status.HTTP_409_CONFLICT, "This finding is already under review.")
        f.review_status = "in_review"
    else:
        if access.role not in MODERATORS:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Only a lead analyst or a workspace admin can review."
            )
        if f.created_by == access.actor.id:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Someone other than the author must review a finding."
            )
        if body.decision == "approve":
            if f.review_status != "in_review":
                raise HTTPException(
                    status.HTTP_409_CONFLICT, "Submit the finding for review first."
                )
            f.review_status = "approved"
        else:
            if f.verification == "confirmed":
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "Change the verification of a confirmed finding before requesting changes.",
                )
            f.review_status = "changes_requested"
        f.reviewed_by = access.actor.id
        f.reviewed_at = _now()
        f.review_note = body.note
    f.version += 1
    f.updated_at = _now()
    f.updated_by = access.actor.id
    db.flush()
    _log(db, access, f"finding.review.{body.decision}", "finding", f.id, prior, audit.snapshot(f))
    db.commit()
    return _findings_out(db, [f], with_links=True)[0]


@router.delete(
    "/workspaces/{workspace_id}/findings/{finding_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_finding(finding_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    f = _finding(db, access, finding_id)
    if f.created_by != access.actor.id and access.role not in MODERATORS:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only its author or a lead analyst can delete a finding."
        )
    if f.verification == "confirmed":
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A confirmed finding cannot be deleted. Change it first."
        )
    prior = audit.snapshot(f)
    prior["links"] = [audit.snapshot(lk) for lk in _links_of(db, "finding", f.id)]
    _delete_links(db, "finding", f.id)
    db.delete(f)
    db.flush()
    _log(db, access, "finding.deleted", "finding", finding_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- hypotheses -------------------------------------------------------------------------------


def _hypothesis(db: Session, access: WorkspaceAccess, hypothesis_id: uuid.UUID) -> Hypothesis:
    h = db.get(Hypothesis, hypothesis_id)
    if h is None or h.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hypothesis not found.")
    return h


def _hypotheses_out(
    db: Session, items: list[Hypothesis], with_links: bool = False
) -> list[HypothesisOut]:
    users = _names(db, [h.created_by for h in items])
    counts = _counts(db, "hypothesis", [h.id for h in items])
    return [
        HypothesisOut(
            id=h.id,
            statement=h.statement,
            status=h.status,
            confidence=h.confidence,
            techniques=h.techniques,
            needed_collection=h.needed_collection,
            conclusion=h.conclusion,
            converted_finding_id=h.converted_finding_id,
            created_at=h.created_at,
            created_by_name=users.get(h.created_by, ""),
            updated_at=h.updated_at,
            version=h.version,
            counts=counts.get(h.id, {}),
            links=_links_out(db, _links_of(db, "hypothesis", h.id)) if with_links else [],
        )
        for h in items
    ]


@router.get("/workspaces/{workspace_id}/hypotheses", response_model=list[HypothesisOut])
def list_hypotheses(access: CanRead, db: Db) -> list[HypothesisOut]:
    items = list(
        db.scalars(
            select(Hypothesis)
            .where(Hypothesis.workspace_id == access.id)
            .order_by(Hypothesis.created_at.desc())
            .limit(MAX_LIST)
        )
    )
    return _hypotheses_out(db, items)


@router.post(
    "/workspaces/{workspace_id}/hypotheses",
    response_model=HypothesisOut,
    status_code=status.HTTP_201_CREATED,
)
def create_hypothesis(body: HypothesisCreate, access: CanEdit, db: Db) -> HypothesisOut:
    data = body.model_dump()
    data["techniques"] = list(dict.fromkeys(t for t in body.techniques if t))
    h = Hypothesis(workspace_id=access.id, created_by=access.actor.id, **data)
    db.add(h)
    db.flush()
    _log(db, access, "hypothesis.created", "hypothesis", h.id, new=audit.snapshot(h))
    db.commit()
    return _hypotheses_out(db, [h], with_links=True)[0]


@router.get("/workspaces/{workspace_id}/hypotheses/{hypothesis_id}", response_model=HypothesisOut)
def get_hypothesis(hypothesis_id: uuid.UUID, access: CanRead, db: Db) -> HypothesisOut:
    return _hypotheses_out(db, [_hypothesis(db, access, hypothesis_id)], with_links=True)[0]


@router.patch("/workspaces/{workspace_id}/hypotheses/{hypothesis_id}", response_model=HypothesisOut)
def update_hypothesis(
    hypothesis_id: uuid.UUID, body: HypothesisUpdate, access: CanEdit, db: Db
) -> HypothesisOut:
    h = _hypothesis(db, access, hypothesis_id)
    check_version(h.version, body.version)
    if h.status == "converted":
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This hypothesis became a finding; edit the finding instead."
        )
    prior = audit.snapshot(h)
    changes = body.model_dump(exclude={"version"}, exclude_none=True)
    if "techniques" in changes:
        changes["techniques"] = list(dict.fromkeys(t for t in changes["techniques"] if t))
    for k, v in changes.items():
        setattr(h, k, v)
    h.updated_at = _now()
    h.updated_by = access.actor.id
    h.version += 1
    db.flush()
    _log(db, access, "hypothesis.updated", "hypothesis", h.id, prior, audit.snapshot(h))
    db.commit()
    return _hypotheses_out(db, [h], with_links=True)[0]


@router.post(
    "/workspaces/{workspace_id}/hypotheses/{hypothesis_id}/convert", response_model=FindingOut
)
def convert_hypothesis(hypothesis_id: uuid.UUID, access: CanEdit, db: Db) -> FindingOut:
    """Turn a hypothesis into a draft finding. The finding starts unreviewed and inferred."""
    if access.role not in MODERATORS:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a lead analyst or a workspace admin can turn a hypothesis into a finding.",
        )
    h = _hypothesis(db, access, hypothesis_id)
    if h.status == "converted":
        raise HTTPException(status.HTTP_409_CONFLICT, "This hypothesis is already a finding.")
    prior = audit.snapshot(h)
    f = Finding(
        workspace_id=access.id,
        title=h.statement[:300],
        summary=h.conclusion,
        description=h.statement,
        severity="medium",
        confidence=h.confidence,
        verification="inferred",
        techniques=h.techniques,
        created_by=access.actor.id,
    )
    db.add(f)
    db.flush()
    for link in _links_of(db, "hypothesis", h.id):
        role = "affected" if link.target_type == "asset" else link.role
        db.add(
            InvestigationLink(
                workspace_id=access.id,
                source_type="finding",
                source_id=f.id,
                target_type=link.target_type,
                target_id=link.target_id,
                role=role,
                note=link.note,
                created_by=access.actor.id,
            )
        )
    db.add(
        InvestigationLink(
            workspace_id=access.id,
            source_type="finding",
            source_id=f.id,
            target_type="hypothesis",
            target_id=h.id,
            role="related",
            note="Converted from this hypothesis.",
            created_by=access.actor.id,
        )
    )
    h.status = "converted"
    h.converted_finding_id = f.id
    h.version += 1
    h.updated_at = _now()
    h.updated_by = access.actor.id
    db.flush()
    _log(db, access, "finding.created", "finding", f.id, new=audit.snapshot(f))
    _log(db, access, "hypothesis.converted", "hypothesis", h.id, prior, audit.snapshot(h))
    db.commit()
    return _findings_out(db, [f], with_links=True)[0]


@router.delete(
    "/workspaces/{workspace_id}/hypotheses/{hypothesis_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_hypothesis(hypothesis_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    h = _hypothesis(db, access, hypothesis_id)
    if h.created_by != access.actor.id and access.role not in MODERATORS:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only its author or a lead analyst can delete a hypothesis."
        )
    prior = audit.snapshot(h)
    prior["links"] = [audit.snapshot(lk) for lk in _links_of(db, "hypothesis", h.id)]
    _delete_links(db, "hypothesis", h.id)
    db.delete(h)
    db.flush()
    _log(db, access, "hypothesis.deleted", "hypothesis", hypothesis_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- indicators -------------------------------------------------------------------------------


def _indicators_out(db: Session, items: list[Indicator]) -> list[IndicatorOut]:
    users = _names(db, [i.created_by for i in items])
    now = _now()
    return [
        IndicatorOut(
            id=i.id,
            type=i.type,
            value=i.value,
            description=i.description,
            disposition=i.disposition,
            confidence=i.confidence,
            severity=i.severity,
            source=i.source,
            tags=i.tags,
            expires_at=i.expires_at,
            expired=i.expires_at is not None and i.expires_at <= now,
            matchable=i.type in ind.MATCHABLE,
            created_at=i.created_at,
            created_by_name=users.get(i.created_by, ""),
            version=i.version,
        )
        for i in items
    ]


def _indicator(db: Session, access: WorkspaceAccess, indicator_id: uuid.UUID) -> Indicator:
    i = db.get(Indicator, indicator_id)
    if i is None or i.workspace_id != access.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Indicator not found.")
    return i


@router.get("/workspaces/{workspace_id}/indicators", response_model=list[IndicatorOut])
def list_indicators(
    access: CanRead,
    db: Db,
    q: Annotated[str, Query(max_length=200)] = "",
    type: Annotated[str, Query(max_length=20)] = "",
    disposition: Annotated[str, Query(max_length=16)] = "",
) -> list[IndicatorOut]:
    query = select(Indicator).where(Indicator.workspace_id == access.id)
    if q:
        pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        query = query.where(
            or_(Indicator.value.ilike(pattern), Indicator.description.ilike(pattern))
        )
    if type:
        query = query.where(Indicator.type == type)
    if disposition:
        query = query.where(Indicator.disposition == disposition)
    items = list(db.scalars(query.order_by(Indicator.created_at.desc()).limit(MAX_LIST)))
    return _indicators_out(db, items)


@router.post(
    "/workspaces/{workspace_id}/indicators",
    response_model=IndicatorOut,
    status_code=status.HTTP_201_CREATED,
)
def create_indicator(body: IndicatorCreate, access: CanEdit, db: Db) -> IndicatorOut:
    try:
        value = ind.normalize(body.type, body.value)
    except ind.IndicatorError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    exists = db.scalar(
        select(Indicator.id).where(
            Indicator.workspace_id == access.id,
            Indicator.type == body.type,
            Indicator.value == value,
        )
    )
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "This indicator is already recorded.")
    i = Indicator(
        workspace_id=access.id,
        created_by=access.actor.id,
        **{**body.model_dump(), "value": value},
    )
    db.add(i)
    db.flush()
    _log(db, access, "indicator.created", "indicator", i.id, new=audit.snapshot(i))
    db.commit()
    return _indicators_out(db, [i])[0]


@router.patch("/workspaces/{workspace_id}/indicators/{indicator_id}", response_model=IndicatorOut)
def update_indicator(
    indicator_id: uuid.UUID, body: IndicatorUpdate, access: CanEdit, db: Db
) -> IndicatorOut:
    i = _indicator(db, access, indicator_id)
    check_version(i.version, body.version)
    prior = audit.snapshot(i)
    for k, v in body.model_dump(exclude={"version", "clear_expiry"}, exclude_none=True).items():
        setattr(i, k, v)
    if body.clear_expiry:
        i.expires_at = None
    i.updated_at = _now()
    i.updated_by = access.actor.id
    i.version += 1
    db.flush()
    _log(db, access, "indicator.updated", "indicator", i.id, prior, audit.snapshot(i))
    db.commit()
    return _indicators_out(db, [i])[0]


@router.delete(
    "/workspaces/{workspace_id}/indicators/{indicator_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_indicator(indicator_id: uuid.UUID, access: CanEdit, db: Db) -> Response:
    i = _indicator(db, access, indicator_id)
    prior = audit.snapshot(i)
    _delete_links(db, "indicator", i.id)
    db.delete(i)
    db.flush()
    _log(db, access, "indicator.deleted", "indicator", indicator_id, prior=prior)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/workspaces/{workspace_id}/indicators/import", response_model=IndicatorImportResult)
def import_indicators(body: IndicatorImport, access: CanEdit, db: Db) -> IndicatorImportResult:
    """Bulk add from CSV text. Rows that already exist are skipped, never changed."""
    rows: list[IndicatorImportRow] = []
    seen: set[tuple[str, str]] = set()
    to_add: list[Indicator] = []
    reader = csv.reader(io.StringIO(body.text))
    for n, raw in enumerate(reader, start=1):
        if not raw or not "".join(raw).strip() or raw[0].strip().startswith("#"):
            continue
        cells = [c.strip() for c in raw]
        kind = cells[0].lower()
        if n == 1 and kind == "type":
            continue
        value = cells[1] if len(cells) > 1 else ""
        if len(rows) >= 10_000:
            rows.append(
                IndicatorImportRow(
                    line=n,
                    type=kind,
                    value="",
                    status="error",
                    message="More than 10,000 rows; the rest were not read.",
                )
            )
            break
        if kind not in INDICATOR_TYPES:
            rows.append(
                IndicatorImportRow(
                    line=n,
                    type=kind,
                    value=value[:200],
                    status="error",
                    message=f"Unknown type '{kind[:30]}'.",
                )
            )
            continue
        try:
            norm = ind.normalize(kind, value)
        except ind.IndicatorError as e:
            rows.append(
                IndicatorImportRow(
                    line=n, type=kind, value=value[:200], status="error", message=str(e)
                )
            )
            continue
        disposition = cells[2].lower() if len(cells) > 2 and cells[2] else "unknown"
        if disposition not in ("unknown", "benign", "suspicious", "malicious"):
            rows.append(
                IndicatorImportRow(
                    line=n,
                    type=kind,
                    value=norm,
                    status="error",
                    message=f"Unknown disposition '{disposition[:30]}'.",
                )
            )
            continue
        if (kind, norm) in seen or db.scalar(
            select(Indicator.id).where(
                Indicator.workspace_id == access.id, Indicator.type == kind, Indicator.value == norm
            )
        ):
            rows.append(IndicatorImportRow(line=n, type=kind, value=norm, status="exists"))
            continue
        seen.add((kind, norm))
        rows.append(IndicatorImportRow(line=n, type=kind, value=norm, status="new"))
        to_add.append(
            Indicator(
                workspace_id=access.id,
                type=kind,
                value=norm,
                disposition=disposition,
                description=(cells[3] if len(cells) > 3 else "")[:5000],
                source=body.source,
                created_by=access.actor.id,
            )
        )
    result = IndicatorImportResult(
        dry_run=body.dry_run,
        created=0 if body.dry_run else len(to_add),
        existing=sum(1 for r in rows if r.status == "exists"),
        errors=sum(1 for r in rows if r.status == "error"),
        rows=rows,
    )
    if not body.dry_run and to_add:
        db.add_all(to_add)
        db.flush()
        audit.record(
            db,
            action="indicator.imported",
            actor_id=access.actor.id,
            actor_name=access.actor.name,
            workspace_id=access.id,
            object_type="indicator",
            new={"count": len(to_add), "source": body.source, "ids": [str(i.id) for i in to_add]},
            correlation_id=access.actor.correlation_id,
        )
        db.commit()
    return result


@router.get("/workspaces/{workspace_id}/indicators.csv")
def export_indicators(access: CanRead, db: Db) -> Response:
    items = list(
        db.scalars(
            select(Indicator)
            .where(Indicator.workspace_id == access.id)
            .order_by(Indicator.type, Indicator.value)
        )
    )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(
        [
            "type",
            "value",
            "disposition",
            "description",
            "confidence",
            "severity",
            "source",
            "expires_at",
        ]
    )
    for i in items:
        # Cells that a spreadsheet would run as a formula are prefixed so they stay text.
        row = [
            i.type,
            i.value,
            i.disposition,
            i.description,
            i.confidence.value,
            i.severity,
            i.source,
            i.expires_at.isoformat() if i.expires_at else "",
        ]
        w.writerow(["'" + c if c[:1] in ("=", "+", "-", "@") else c for c in row])
    return Response(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="indicators.csv"'},
    )


@router.get(
    "/workspaces/{workspace_id}/indicators/{indicator_id}/matches", response_model=IndicatorMatches
)
def indicator_matches(
    indicator_id: uuid.UUID,
    access: CanRead,
    db: Db,
    limit: Annotated[int, Query(ge=1, le=ind.MAX_MATCHES)] = 100,
) -> IndicatorMatches:
    i = _indicator(db, access, indicator_id)
    found, total = ind.matches(db, access.id, i.type, i.value, limit)
    return IndicatorMatches(
        indicator_id=i.id,
        total=total,
        items=[IndicatorMatch(**o.__dict__) for o in found],
    )


@router.get("/workspaces/{workspace_id}/indicator-sweep", response_model=list[IndicatorSweepRow])
def indicator_sweep(access: CanRead, db: Db) -> list[IndicatorSweepRow]:
    """How many stored records each matchable indicator appears in."""
    items = list(
        db.scalars(
            select(Indicator)
            .where(Indicator.workspace_id == access.id, Indicator.type.in_(ind.MATCHABLE))
            .order_by(Indicator.created_at.desc())
            .limit(MAX_SWEEP)
        )
    )
    out = []
    for i in items:
        _, total = ind.matches(db, access.id, i.type, i.value, limit=1)
        out.append(IndicatorSweepRow(indicator_id=i.id, total=total))
    return out
