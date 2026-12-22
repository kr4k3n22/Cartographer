"""Review decisions on host observations: accept as a new asset, link to an asset, or reject.

Used by the Review page, by Map it, and by automatic map building after an import (ADR 0032).
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from cartographer.core import audit, inventory
from cartographer.core.models import (
    Asset,
    Criticality,
    HostObservation,
    IdentifierKind,
    ReviewState,
    Segment,
    ServiceObservation,
)


class ReviewConflictError(Exception):
    pass


class ReviewInvalidError(Exception):
    pass


@dataclass(frozen=True)
class Reviewer:
    """Who is deciding, for the audit trail and the created-by columns."""

    workspace_id: uuid.UUID
    user_id: uuid.UUID
    name: str
    correlation_id: str = ""

    def log(
        self,
        db: Session,
        action: str,
        obj_type: str,
        obj_id: uuid.UUID,
        prior: dict[str, Any] | None = None,
        new: dict[str, Any] | None = None,
    ) -> None:
        audit.record(
            db,
            action=action,
            actor_id=self.user_id,
            actor_name=self.name,
            workspace_id=self.workspace_id,
            object_type=obj_type,
            object_id=obj_id,
            prior=prior,
            new=new,
            correlation_id=self.correlation_id,
        )


def identifiers(obs: HostObservation) -> list[tuple[IdentifierKind, str]]:
    return [(IdentifierKind(i["kind"]), i["value"]) for i in obs.data.get("identifiers", [])]


def apply(
    db: Session,
    actor: Reviewer,
    obs: HostObservation,
    action: str,
    asset_id: uuid.UUID | None = None,
    name: str | None = None,
    asset_type: str | None = None,
) -> str:
    """Record a review decision. Returns accepted, linked or rejected."""
    if obs.review_state != ReviewState.PENDING:
        raise ReviewConflictError("This observation was already reviewed.")
    prior = audit.snapshot(obs)
    now = datetime.now(UTC)
    outcome = "rejected"
    if action == "reject":
        obs.review_state = ReviewState.REJECTED
    else:
        if action == "link":
            if asset_id is None:
                raise ReviewInvalidError("Choose the asset to link to.")
            asset = db.get(Asset, asset_id)
            if asset is None or asset.workspace_id != actor.workspace_id:
                raise ReviewInvalidError("That asset is not in this workspace.")
            outcome = "linked"
        else:
            reported = obs.data.get("reported_type") or "unknown"
            crit = obs.data.get("reported_criticality") or "unknown"
            asset = Asset(
                workspace_id=actor.workspace_id,
                name=(name or obs.label)[:300],
                asset_type=(asset_type or reported)[:64],
                description=str(obs.data.get("description", ""))[:20000],
                criticality=Criticality(crit)
                if crit in {c.value for c in Criticality}
                else Criticality.UNKNOWN,
                tags=list(obs.data.get("reported_tags", []))[:50],
                source_kind=obs.source_kind,
                created_by=actor.user_id,
                updated_by=actor.user_id,
            )
            db.add(asset)
            db.flush()
            seg_names = {s.lower() for s in obs.data.get("reported_segments", [])}
            if seg_names:
                segs = db.scalars(select(Segment).where(Segment.workspace_id == actor.workspace_id))
                inventory.set_segments(
                    db, asset, [s.id for s in segs if s.name.lower() in seg_names]
                )
            actor.log(db, "asset.created", "asset", asset.id, new=audit.snapshot(asset))
            outcome = "accepted"
        created = inventory.add_identifiers(
            db,
            asset,
            identifiers(obs),
            actor.user_id,
            source_kind=obs.source_kind,
            source_ref=f"evidence:{obs.evidence_id}",
        )
        for ident in created:
            ident.valid_from = obs.observed_at
        db.execute(
            update(ServiceObservation)
            .where(ServiceObservation.host_observation_id == obs.id)
            .values(asset_id=asset.id)
        )
        obs.asset_id = asset.id
        obs.review_state = ReviewState.ACCEPTED
    obs.reviewed_by = actor.user_id
    obs.reviewed_at = now
    actor.log(db, f"observation.{outcome}", "observation", obs.id, prior, audit.snapshot(obs))
    return outcome
