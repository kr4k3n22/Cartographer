"""Identity view (ADR 0026): accounts, the hosts they used, and the hosts they could use."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from cartographer.api.deps import CanRead, Db
from cartographer.api.schemas import IdentityView
from cartographer.core import identity
from cartographer.core.models import EndpointEvent, ProtocolEvent

router = APIRouter(tags=["identity"])


@router.get("/workspaces/{workspace_id}/identities", response_model=IdentityView)
def identities(
    access: CanRead, db: Db, days: Annotated[int, Query(ge=1, le=92)] = 30
) -> IdentityView:
    """Observed access is counted over whole days ending with the newest Sysmon or Kerberos
    record; potential access from directory files is not windowed."""
    newest = [
        db.scalar(
            select(func.max(EndpointEvent.ts)).where(EndpointEvent.workspace_id == access.id)
        ),
        db.scalar(
            select(func.max(ProtocolEvent.ts)).where(
                ProtocolEvent.workspace_id == access.id, ProtocolEvent.protocol == "kerberos"
            )
        ),
    ]
    latest = max((t for t in newest if t is not None), default=datetime.now(UTC))
    end = latest + timedelta(seconds=1)
    return IdentityView.model_validate(
        identity.compute(db, access.id, end - timedelta(days=days), end)
    )
