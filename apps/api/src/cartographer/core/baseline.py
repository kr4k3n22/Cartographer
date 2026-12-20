"""Baselines: what normal looked like in a training window, and what differs from it later.

A baseline is computed from stored records (sessions, protocol events and endpoint events) and
kept as rows of (facet, subject, value, count, first seen, last seen). A fixed baseline is never
changed after that. A following baseline also reads every import that finishes later, one at a
time, into the same rows (ADR 0035). Deviations are worked out on request by comparing another
window with those rows. A deviation is a fact about the
records (this value was not seen for this subject in the training window); the attention level
and the peer-group context attached to it are heuristics and are labelled as such.
"""

import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    ColumnElement,
    Integer,
    Select,
    String,
    Table,
    and_,
    bindparam,
    cast,
    delete,
    exists,
    extract,
    func,
    insert,
    literal,
    literal_column,
    not_,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, aliased

from cartographer.core import ip_reference
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    Baseline,
    BaselineEntry,
    BaselineStatus,
    BaselineSuppression,
    BaselineUpdate,
    Conversation,
    EndpointEvent,
    EvidenceItem,
    IdentifierKind,
    ImportJob,
    JobStatus,
    ProtocolEvent,
    User,
    WorkspaceMembership,
)
from cartographer.core.permissions import Permission, allows

# Facets, with the words the UI uses for them. "Subject" is whose behaviour it is.
FACETS: dict[str, tuple[str, str]] = {
    "peer_out": ("address", "talked to"),
    "port_out": ("address", "used outbound port"),
    "service_in": ("address", "answered on port"),
    "hour": ("address", "was active at hour of week (UTC)"),
    "dns": ("address", "looked up"),
    "tls_sni": ("address", "opened TLS to server name"),
    "tls_version": ("address", "used TLS version"),
    "tls_ja3": ("address", "sent TLS client fingerprint (JA3)"),
    "tls_ja4": ("address", "sent TLS client fingerprint (JA4)"),
    "tls_ja3s": ("address", "answered TLS with server fingerprint (JA3S)"),
    "asn_out": ("address", "talked to network"),
    "country_out": ("address", "talked to address space registered in"),
    "kerberos": ("account", "requested Kerberos tickets for"),
    "account_host": ("account", "ran processes on"),
    "process_port": ("computer", "had a process connect out"),
    "port_out_group": ("peer group", "used outbound port"),
    "service_in_group": ("peer group", "answered on port"),
}
HOST_FACETS = (
    "peer_out", "port_out", "service_in", "hour", "dns", "tls_sni", "tls_version",
    "tls_ja3", "tls_ja4", "tls_ja3s", "asn_out", "country_out",
)  # fmt: skip
# Facets that need an operator-loaded ASN or country database (core/ip_reference.py).
REFERENCE_FACETS = {"asn_out": "asn", "country_out": "country"}
GROUP_OF = {"port_out": "port_out_group", "service_in": "service_in_group"}

# Facets read from connection records, where a Sysmon record paired with the sensor's record of
# the same connection (ADR 0031) is left out so the connection counts once.
CONVERSATION_FACETS = ("peer_out", "port_out", "service_in", "hour", "asn_out", "country_out")
MAX_ENTRIES_PER_FACET = 200_000
# How many finished imports one update of a following baseline reads before handing over.
MAX_JOBS_PER_UPDATE = 200
# The open end of a following baseline's training window.
FAR_FUTURE = datetime(9999, 1, 1, tzinfo=UTC)
MAX_DEVIATIONS_PER_FACET = 5_000
# Hour-of-week deviations need enough history to mean anything.
MIN_HOUR_TRAINING = timedelta(days=7)
MIN_HOUR_BASIS = 20
ANSWERED_STATES_EXCLUDED = ("S0", "REJ", "RSTOS0", "SH", "SHR", "OTH")

LEVEL = {"low": 0, "medium": 1, "high": 2}
LEVEL_NAME = {v: k for k, v in LEVEL.items()}
BASE_LEVEL = {
    "new_host": "medium",
    "peer_out": "low",
    "port_out": "medium",
    "service_in": "high",
    "hour": "medium",
    "dns": "low",
    "tls_sni": "low",
    "tls_version": "medium",
    "tls_ja3": "medium",
    "tls_ja4": "medium",
    "tls_ja3s": "medium",
    "asn_out": "low",
    "country_out": "medium",
    "kerberos": "medium",
    "account_host": "medium",
    "process_port": "medium",
}


@dataclass
class Window:
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Records:
    """Which stored records a facet query reads, besides its time window. The default is every
    record in the workspace, with Sysmon connection records that were paired with the sensor's
    record of the same connection left out."""

    # Only records written by this import job.
    job_id: uuid.UUID | None = None
    # Only records written by these import jobs (a subquery of job ids).
    jobs: Select[Any] | None = None
    # Instead of the default: the Sysmon connection records paired with a sensor record written
    # by this job. A following baseline that read them before the pairing takes them back out.
    paired_into_job: uuid.UUID | None = None


ALL_RECORDS = Records()
ENTRIES: Table = BaselineEntry.__table__  # type: ignore[assignment]


@dataclass
class Deviation:
    facet: str
    subject: str
    value: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_ids: list[uuid.UUID]
    level: str
    reason: str
    peer_group: str = ""
    group_hosts: int = 0
    suppressed_by: uuid.UUID | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# --- facet queries ------------------------------------------------------------------------------


def _derived(workspace_id: uuid.UUID) -> Select[uuid.UUID]:
    """Evidence derived from a parent that is itself imported as traffic, left out so the same
    traffic is not counted twice (as on the Traffic tab)."""
    child, parent = aliased(EvidenceItem), aliased(EvidenceItem)
    return (
        select(child.id)
        .join(parent, parent.id == child.derived_from_id)
        .where(
            child.workspace_id == workspace_id,
            or_(
                exists(select(Conversation.id).where(Conversation.evidence_id == parent.id)),
                exists(select(ProtocolEvent.id).where(ProtocolEvent.evidence_id == parent.id)),
            ),
        )
    )


def _port(port: Any, proto: Any) -> ColumnElement[str]:
    return func.concat(cast(port, String), literal("/"), proto)


def _facet_query(
    facet: str, ws: uuid.UUID, window: Window, records: Records = ALL_RECORDS
) -> Select[Any] | None:
    """(subject, value, count, first_seen, last_seen, evidence ids) for one facet."""
    conv_extra: list[ColumnElement[bool]] = []
    ev_extra: list[ColumnElement[bool]] = []
    end_extra: list[ColumnElement[bool]] = []
    if records.paired_into_job is not None:
        if facet not in CONVERSATION_FACETS:
            return None
        sensor = aliased(Conversation)
        conv_extra.append(
            Conversation.matched_conversation_id.in_(
                select(sensor.id).where(
                    sensor.workspace_id == ws, sensor.job_id == records.paired_into_job
                )
            )
        )
    else:
        # A connection both Sysmon and the sensor recorded counts once, from the sensor.
        conv_extra.append(Conversation.matched_conversation_id.is_(None))
    if records.job_id is not None:
        conv_extra.append(Conversation.job_id == records.job_id)
        ev_extra.append(ProtocolEvent.job_id == records.job_id)
        end_extra.append(EndpointEvent.job_id == records.job_id)
    if records.jobs is not None:
        conv_extra.append(Conversation.job_id.in_(records.jobs))
        ev_extra.append(ProtocolEvent.job_id.in_(records.jobs))
        end_extra.append(EndpointEvent.job_id.in_(records.jobs))
    conv_ok = and_(
        Conversation.workspace_id == ws,
        Conversation.ts >= window.start,
        Conversation.ts < window.end,
        Conversation.evidence_id.not_in(_derived(ws)),
        *conv_extra,
    )
    ev_ok = and_(
        ProtocolEvent.workspace_id == ws,
        ProtocolEvent.ts >= window.start,
        ProtocolEvent.ts < window.end,
        ProtocolEvent.evidence_id.not_in(_derived(ws)),
        *ev_extra,
    )
    end_ok = and_(
        EndpointEvent.workspace_id == ws,
        EndpointEvent.ts >= window.start,
        EndpointEvent.ts < window.end,
        *end_extra,
    )

    def conv(subject: Any, value: Any, *extra: ColumnElement[bool]) -> Select[Any]:
        return (
            select(
                subject.label("subject"),
                value.label("value"),
                func.sum(Conversation.record_count).label("n"),
                func.min(Conversation.ts).label("first"),
                func.max(func.coalesce(Conversation.last_ts, Conversation.ts)).label("last"),
                func.array_agg(func.distinct(Conversation.evidence_id)).label("evidence"),
            )
            .where(conv_ok, *extra)
            .group_by(subject, value)
        )

    def event(protocol: str, subject: Any, value: Any) -> Select[Any]:
        return (
            select(
                subject.label("subject"),
                value.label("value"),
                func.count().label("n"),
                func.min(ProtocolEvent.ts).label("first"),
                func.max(ProtocolEvent.ts).label("last"),
                func.array_agg(func.distinct(ProtocolEvent.evidence_id)).label("evidence"),
            )
            .where(ev_ok, ProtocolEvent.protocol == protocol, subject != "", value != "")
            .group_by(subject, value)
        )

    def endpoint(subject: Any, value: Any, *extra: ColumnElement[bool]) -> Select[Any]:
        return (
            select(
                subject.label("subject"),
                value.label("value"),
                func.count().label("n"),
                func.min(EndpointEvent.ts).label("first"),
                func.max(EndpointEvent.ts).label("last"),
                func.array_agg(func.distinct(EndpointEvent.evidence_id)).label("evidence"),
            )
            .where(end_ok, subject != "", value != "", *extra)
            .group_by(subject, value)
        )

    detail = ProtocolEvent.detail
    if facet == "peer_out":
        return conv(Conversation.orig_h, Conversation.resp_h)
    if facet == "port_out":
        return conv(Conversation.orig_h, _port(Conversation.resp_p, Conversation.proto))
    if facet == "service_in":
        return conv(
            Conversation.resp_h,
            _port(Conversation.resp_p, Conversation.proto),
            Conversation.conn_state.not_in(ANSWERED_STATES_EXCLUDED),
        )
    if facet == "hour":
        utc = func.timezone("UTC", Conversation.ts)
        how = (extract("isodow", utc) - 1) * 24 + extract("hour", utc)
        return conv(Conversation.orig_h, cast(cast(how, Integer), String))
    if facet == "dns":
        return event("dns", ProtocolEvent.orig_h, func.lower(detail["query"].astext))
    if facet == "tls_sni":
        return event("tls", ProtocolEvent.orig_h, func.lower(detail["server_name"].astext))
    if facet == "tls_version":
        return event("tls", ProtocolEvent.orig_h, detail["version"].astext)
    if facet in ("tls_ja3", "tls_ja4"):
        return event("tls", ProtocolEvent.orig_h, detail[facet.removeprefix("tls_")].astext)
    if facet == "tls_ja3s":
        return event("tls", ProtocolEvent.resp_h, detail["ja3s"].astext)
    if facet in REFERENCE_FACETS:
        inner = (
            select(
                Conversation.orig_h.label("subject"),
                ip_reference.lookup_sql(Conversation.resp_h, REFERENCE_FACETS[facet]).label(
                    "value"
                ),
                Conversation.record_count,
                Conversation.ts,
                func.coalesce(Conversation.last_ts, Conversation.ts).label("last_ts"),
                Conversation.evidence_id,
            )
            .where(conv_ok, ip_reference.is_external_sql(Conversation.resp_h))
            .subquery()
        )
        return (
            select(
                inner.c.subject,
                inner.c.value,
                func.sum(inner.c.record_count).label("n"),
                func.min(inner.c.ts).label("first"),
                func.max(inner.c.last_ts).label("last"),
                func.array_agg(func.distinct(inner.c.evidence_id)).label("evidence"),
            )
            .where(inner.c.value.is_not(None), inner.c.value != "")
            .group_by(inner.c.subject, inner.c.value)
        )
    if facet == "kerberos":
        return event(
            "kerberos",
            func.lower(detail["client"].astext),
            func.lower(detail["service"].astext),
        )
    if facet == "account_host":
        return endpoint(func.lower(EndpointEvent.user_name), func.lower(EndpointEvent.computer))
    if facet == "process_port":
        image = func.lower(func.regexp_replace(EndpointEvent.image, r"^.*[\\/]", ""))
        value = func.concat(
            image, literal(" to port "), _port(EndpointEvent.resp_p, EndpointEvent.proto)
        )
        return endpoint(
            func.lower(EndpointEvent.computer),
            value,
            EndpointEvent.kind == "network_connect",
            EndpointEvent.resp_p.is_not(None),
            func.coalesce(EndpointEvent.extra["initiated"].astext, "true") != "false",
        )
    return None


def _rows(
    db: Session,
    facet: str,
    ws: uuid.UUID,
    window: Window,
    cap: int,
    records: Records = ALL_RECORDS,
) -> tuple[list[Any], bool]:
    query = _facet_query(facet, ws, window, records)
    if query is None:
        return [], False
    sub = query.subquery()
    rows = db.execute(
        select(sub).where(sub.c.subject.is_not(None), sub.c.value.is_not(None))
        .order_by(sub.c.n.desc()).limit(cap + 1)
    ).all()  # fmt: skip
    return list(rows[:cap]), len(rows) > cap


def peer_groups(db: Session, ws: uuid.UUID) -> dict[str, str]:
    """Address -> peer group, from the current IP identifiers of inventory assets. The group is
    the asset type an analyst recorded; addresses with no asset have no group."""
    rows = db.execute(
        select(AssetIdentifier.value, Asset.asset_type)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(
            Asset.workspace_id == ws,
            AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
            AssetIdentifier.valid_to.is_(None),
            Asset.asset_type != "unknown",
        )
    ).all()
    groups: dict[str, set[str]] = defaultdict(set)
    for ip, kind in rows:
        groups[ip].add(kind)
    # An address claimed by assets of two types has no single group.
    return {ip: next(iter(kinds)) for ip, kinds in groups.items() if len(kinds) == 1}


# --- computing a baseline ---------------------------------------------------------------------


def compute(db: Session, baseline_id: uuid.UUID) -> Baseline:
    """Fill a queued baseline's entries. The session must carry the creator's user id (RLS)."""
    base = db.get(Baseline, baseline_id)
    if base is None:
        raise LookupError(f"Baseline {baseline_id} not found or not visible to this user.")
    if base.status not in (BaselineStatus.QUEUED, BaselineStatus.FAILED):
        return base
    base.status = BaselineStatus.RUNNING
    base.error = ""
    db.commit()
    try:
        stats = _fill(db, base)
    except Exception as exc:
        db.rollback()
        base = db.get(Baseline, baseline_id)
        assert base is not None
        base.status = BaselineStatus.FAILED
        base.error = f"Computing the baseline failed: {type(exc).__name__}."
        db.commit()
        raise
    base.stats = stats
    base.status = BaselineStatus.READY
    base.computed_at = datetime.now(UTC)
    db.commit()
    return base


def _initial_jobs(db: Session, base: Baseline) -> Select[Any]:
    """For a following baseline, note every import that has finished so far as read by this
    computation, and return them as the records to read. Later imports are read one at a time
    by ``follow``, so no record is counted twice and none is missed."""
    db.execute(select(func.pg_advisory_xact_lock(func.hashtext(f"baseline:{base.id}"))))
    db.execute(delete(BaselineUpdate).where(BaselineUpdate.baseline_id == base.id))
    db.execute(
        insert(BaselineUpdate).from_select(
            ["workspace_id", "baseline_id", "job_id", "initial"],
            select(ImportJob.workspace_id, literal(base.id), ImportJob.id, literal(True)).where(
                ImportJob.workspace_id == base.workspace_id,
                ImportJob.status == JobStatus.SUCCEEDED,
            ),
        )
    )
    return select(BaselineUpdate.job_id).where(BaselineUpdate.baseline_id == base.id)


def _fill(db: Session, base: Baseline) -> dict[str, Any]:
    ws = base.workspace_id
    window = Window(base.train_start, base.train_end)
    records = ALL_RECORDS
    if base.follows_new_data:
        window = Window(base.train_start, FAR_FUTURE)
        records = Records(jobs=_initial_jobs(db, base))
    db.query(BaselineEntry).filter(BaselineEntry.baseline_id == base.id).delete()
    counts: dict[str, int] = {}
    truncated: list[str] = []
    newest: datetime | None = None
    references = ip_reference.active_sets(db)
    provides = {
        "asn": any(r.provides_asn for r in references),
        "country": any(r.provides_country for r in references),
    }
    for facet in FACETS:
        if facet in GROUP_OF.values():
            continue
        if facet in REFERENCE_FACETS and not provides[REFERENCE_FACETS[facet]]:
            continue  # no database loaded: the facet is left out, not recorded as empty
        rows, cut = _rows(db, facet, ws, window, MAX_ENTRIES_PER_FACET, records)
        if cut:
            truncated.append(facet)
        batch = _entries(base, facet, rows)
        for r in rows:
            if r.last is not None and (newest is None or r.last > newest):
                newest = r.last
        _insert(db, list(batch.values()))
        counts[facet] = len(batch)

    groups = _rebuild_groups(db, base)
    counts.update(groups["entries"])
    if base.follows_new_data and newest is not None:
        base.train_end = max(base.train_end, newest + timedelta(microseconds=1))
    stats: dict[str, Any] = {
        "entries": counts,
        "addresses": _addresses(db, base),
        "peer_groups": groups["peer_groups"],
        "truncated_facets": truncated,
        "ip_reference": [
            {"id": str(r.id), "filename": r.filename, "loaded_at": r.loaded_at.isoformat()}
            for r in references
        ],
        "training_days": _days(base),
        "counts_paired_once": True,
    }
    if base.follows_new_data:
        stats["updates"] = 0
        stats["imports_read"] = db.scalar(
            select(func.count()).where(BaselineUpdate.baseline_id == base.id)
        )
    return stats


def _days(base: Baseline) -> float:
    return round((base.train_end - base.train_start).total_seconds() / 86400, 2)


def _addresses(db: Session, base: Baseline) -> int:
    return int(
        db.scalar(
            select(func.count(func.distinct(BaselineEntry.subject))).where(
                BaselineEntry.baseline_id == base.id, BaselineEntry.facet.in_(HOST_FACETS)
            )
        )
        or 0
    )


def _entries(base: Baseline, facet: str, rows: Iterable[Any]) -> dict[tuple[str, str], Any]:
    """Facet rows as entry rows, keyed by (subject, value). Values cut to the column width can
    collide; those are merged."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        subject, value = str(r.subject)[:300], str(r.value)[:500]
        row = out.get((subject, value))
        if row is None:
            out[(subject, value)] = {
                "workspace_id": base.workspace_id,
                "baseline_id": base.id,
                "facet": facet,
                "subject": subject,
                "value": value,
                "count": int(r.n),
                "first_seen": r.first,
                "last_seen": r.last,
            }
            continue
        row["count"] += int(r.n)
        row["first_seen"] = min(filter(None, [row["first_seen"], r.first]), default=None)
        row["last_seen"] = max(filter(None, [row["last_seen"], r.last]), default=None)
    return out


def _rebuild_groups(db: Session, base: Baseline) -> dict[str, Any]:
    """Peer-group entries: for each asset type and value, how many addresses of that type had
    it. Worked out again from the address entries whenever those gain or lose a value."""
    groups = peer_groups(db, base.workspace_id)
    counts: dict[str, int] = {}
    for facet, group_facet in GROUP_OF.items():
        db.execute(
            delete(BaselineEntry).where(
                BaselineEntry.baseline_id == base.id, BaselineEntry.facet == group_facet
            )
        )
        members: dict[tuple[str, str], int] = defaultdict(int)
        for host, value in db.execute(
            select(BaselineEntry.subject, BaselineEntry.value).where(
                BaselineEntry.baseline_id == base.id, BaselineEntry.facet == facet
            )
        ).all():
            group = groups.get(host)
            if group is not None:
                members[(group, value)] += 1
        batch = [
            {
                "workspace_id": base.workspace_id,
                "baseline_id": base.id,
                "facet": group_facet,
                "subject": group,
                "value": value,
                "count": n,
                "first_seen": None,
                "last_seen": None,
            }
            for (group, value), n in members.items()
        ]
        _insert(db, batch)
        counts[group_facet] = len(batch)
    return {"entries": counts, "peer_groups": sorted(set(groups.values()))}


def _insert(db: Session, rows: list[dict[str, Any]]) -> None:
    for i in range(0, len(rows), 5000):
        db.execute(insert(BaselineEntry), rows[i : i + 5000])


# --- following new data -------------------------------------------------------------------------


@dataclass
class FollowResult:
    imports: int = 0
    added: int = 0
    changed: int = 0
    removed: int = 0
    unpaired: int = 0
    more: bool = False


def following(
    db: Session, workspace_id: uuid.UUID | None = None
) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """(baseline id, creator id) of each ready baseline that follows new data. Readable with no
    user, for the periodic update; the update itself runs as the creator."""
    rows = db.execute(
        text("SELECT baseline_id, workspace_id, created_by FROM following_baselines()")
    ).all()
    return [(r[0], r[2]) for r in rows if workspace_id is None or r[1] == workspace_id]


def _may_edit(db: Session, base: Baseline) -> bool:
    row = db.execute(
        select(WorkspaceMembership.role, User.is_active)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(
            WorkspaceMembership.workspace_id == base.workspace_id,
            WorkspaceMembership.user_id == base.created_by,
        )
    ).first()
    return row is not None and bool(row[1]) and allows(row[0], Permission.EDIT)


def pending_imports(db: Session, base: Baseline, limit: int) -> list[uuid.UUID]:
    done = select(BaselineUpdate.job_id).where(BaselineUpdate.baseline_id == base.id)
    return list(
        db.scalars(
            select(ImportJob.id)
            .where(
                ImportJob.workspace_id == base.workspace_id,
                ImportJob.status == JobStatus.SUCCEEDED,
                ImportJob.id.not_in(done),
            )
            .order_by(ImportJob.finished_at, ImportJob.id)
            .limit(limit)
        )
    )


def follow(db: Session, baseline_id: uuid.UUID, limit: int = MAX_JOBS_PER_UPDATE) -> FollowResult:
    """Read imports that finished since a following baseline last looked into its entries, one
    import per transaction. The session must carry the creator's user id (RLS), and the creator
    must still be allowed to edit the workspace; otherwise nothing changes."""
    total = FollowResult()
    base = db.get(Baseline, baseline_id)
    if base is None or not base.follows_new_data or base.status != BaselineStatus.READY:
        return total
    if not _may_edit(db, base):
        return total
    pending = pending_imports(db, base, limit + 1)
    total.more = len(pending) > limit
    db.commit()
    for job_id in pending[:limit]:
        # One reader per baseline at a time, and never while it is being computed.
        db.execute(select(func.pg_advisory_xact_lock(func.hashtext(f"baseline:{baseline_id}"))))
        db.expire_all()
        base = db.get(Baseline, baseline_id)
        if base is None or not base.follows_new_data or base.status != BaselineStatus.READY:
            db.rollback()
            break
        already = db.scalar(
            select(BaselineUpdate.id).where(
                BaselineUpdate.baseline_id == base.id, BaselineUpdate.job_id == job_id
            )
        )
        if already is not None:
            db.rollback()
            continue
        one = _read_import(db, base, job_id)
        db.commit()
        total.imports += 1
        total.added += one.added
        total.changed += one.changed
        total.removed += one.removed
        total.unpaired += one.unpaired
    return total


def _read_import(db: Session, base: Baseline, job_id: uuid.UUID) -> FollowResult:
    ws = base.workspace_id
    window = Window(base.train_start, FAR_FUTURE)
    stats = dict(base.stats or {})
    entries: dict[str, int] = dict(stats.get("entries", {}))
    truncated = set(stats.get("truncated_facets", []))
    result = FollowResult(imports=1)
    newest: datetime | None = None
    keys_changed = False
    table = ENTRIES
    for facet in [f for f in FACETS if f not in GROUP_OF.values()]:
        if facet not in entries:
            continue  # not part of this baseline (no reference data when it was computed)
        rows, _ = _rows(db, facet, ws, window, MAX_ENTRIES_PER_FACET, Records(job_id=job_id))
        batch = list(_entries(base, facet, rows).values())
        if not batch:
            continue
        for r in batch:
            if r["last_seen"] is not None and (newest is None or r["last_seen"] > newest):
                newest = r["last_seen"]
        if entries[facet] >= MAX_ENTRIES_PER_FACET:
            # At the cap: values already known are counted, new ones are not added.
            truncated.add(facet)
            changed = _rowcount(db.execute(
                update(table)
                .where(
                    table.c.baseline_id == base.id,
                    table.c.facet == facet,
                    table.c.subject == bindparam("k_subject"),
                    table.c.value == bindparam("k_value"),
                )
                .values(
                    count=table.c.count + bindparam("k_count"),
                    first_seen=func.least(table.c.first_seen, bindparam("k_first")),
                    last_seen=func.greatest(table.c.last_seen, bindparam("k_last")),
                ),
                [
                    {
                        "k_subject": r["subject"],
                        "k_value": r["value"],
                        "k_count": r["count"],
                        "k_first": r["first_seen"],
                        "k_last": r["last_seen"],
                    }
                    for r in batch
                ],
            ))  # fmt: skip
            result.changed += changed
            continue
        for i in range(0, len(batch), 2000):
            values = pg_insert(table).values(batch[i : i + 2000])
            upsert: Any = values.on_conflict_do_update(
                constraint="uq_baseline_entry", set_=_merge(values)
            ).returning(literal_column("xmax = 0"))
            inserted = [bool(x) for x in db.scalars(upsert)]
            added = sum(inserted)
            result.added += added
            result.changed += len(inserted) - added
            entries[facet] = entries.get(facet, 0) + added
            if added and facet in GROUP_OF:
                keys_changed = True

    # Sysmon records read earlier that this import's sensor records now pair with: the
    # connection is already counted from the sensor, so they are taken back out.
    read_before = select(BaselineUpdate.job_id).where(BaselineUpdate.baseline_id == base.id)
    paired = Records(paired_into_job=job_id, jobs=read_before)
    for facet in CONVERSATION_FACETS:
        if facet not in entries:
            continue
        rows, _ = _rows(db, facet, ws, window, MAX_ENTRIES_PER_FACET, paired)
        batch = list(_entries(base, facet, rows).values())
        if not batch:
            continue
        db.execute(
            update(table)
            .where(
                table.c.baseline_id == base.id,
                table.c.facet == facet,
                table.c.subject == bindparam("k_subject"),
                table.c.value == bindparam("k_value"),
            )
            .values(count=table.c.count - bindparam("k_count")),
            [
                {"k_subject": r["subject"], "k_value": r["value"], "k_count": r["count"]}
                for r in batch
            ],
        )
        gone = _rowcount(
            db.execute(
                delete(table).where(
                    table.c.baseline_id == base.id, table.c.facet == facet, table.c.count <= 0
                )
            )
        )
        result.removed += gone
        entries[facet] = max(0, entries.get(facet, 0) - gone)
        if gone and facet in GROUP_OF:
            keys_changed = True
    sensor = aliased(Conversation)
    result.unpaired = int(
        db.scalar(
            select(func.count()).where(
                Conversation.workspace_id == ws,
                Conversation.job_id.in_(read_before),
                Conversation.matched_conversation_id.in_(
                    select(sensor.id).where(sensor.workspace_id == ws, sensor.job_id == job_id)
                ),
            )
        )
        or 0
    )

    if keys_changed:
        groups = _rebuild_groups(db, base)
        entries.update(groups["entries"])
        stats["peer_groups"] = groups["peer_groups"]
    if newest is not None and newest >= base.train_end:
        base.train_end = newest + timedelta(microseconds=1)
    if result.added or result.removed:
        stats["addresses"] = _addresses(db, base)
    stats["entries"] = entries
    stats["truncated_facets"] = sorted(truncated)
    stats["training_days"] = _days(base)
    stats["updates"] = int(stats.get("updates", 0)) + 1
    stats["imports_read"] = int(stats.get("imports_read", 0)) + 1
    stats["last_update_at"] = datetime.now(UTC).isoformat()
    base.stats = stats
    db.add(
        BaselineUpdate(
            workspace_id=ws,
            baseline_id=base.id,
            job_id=job_id,
            added=result.added,
            changed=result.changed,
            removed=result.removed,
            unpaired=result.unpaired,
        )
    )
    db.flush()
    return result


def _rowcount(result: Any) -> int:
    return max(0, int(getattr(result, "rowcount", 0) or 0))


def _merge(stmt: Any) -> dict[str, Any]:
    table = ENTRIES
    return {
        "count": table.c.count + stmt.excluded.count,
        "first_seen": func.least(table.c.first_seen, stmt.excluded.first_seen),
        "last_seen": func.greatest(table.c.last_seen, stmt.excluded.last_seen),
    }


# --- deviations ---------------------------------------------------------------------------------


def _known(
    db: Session, baseline_id: uuid.UUID, facets: Iterable[str], before: datetime | None = None
) -> set[str]:
    query = select(BaselineEntry.subject).where(
        BaselineEntry.baseline_id == baseline_id, BaselineEntry.facet.in_(list(facets))
    )
    if before is not None:
        query = query.where(BaselineEntry.first_seen < before)
    return set(db.scalars(query.distinct()))


def _suppressions(db: Session, ws: uuid.UUID, now: datetime) -> list[BaselineSuppression]:
    return list(
        db.scalars(
            select(BaselineSuppression).where(
                BaselineSuppression.workspace_id == ws,
                or_(BaselineSuppression.expires_at.is_(None), BaselineSuppression.expires_at > now),
            )
        )
    )


def _suppressed_by(dev: Deviation, rules: list[BaselineSuppression]) -> uuid.UUID | None:
    for rule in rules:
        if rule.facet != dev.facet:
            continue
        if rule.subject and rule.subject != dev.subject:
            continue
        if rule.value and rule.value != dev.value:
            continue
        return rule.id
    return None


def deviations(
    db: Session,
    base: Baseline,
    window: Window,
    *,
    facets: Iterable[str] | None = None,
    subject: str | None = None,
) -> tuple[list[Deviation], dict[str, Any]]:
    """Everything in the window that the baseline did not contain, one row per (facet, subject,
    value). Suppressed rows are included and marked."""
    ws = base.workspace_id
    wanted = [f for f in (facets or BASE_LEVEL) if f in FACETS or f == "new_host"]
    # A following baseline has also read the window itself. What it learned there is still
    # new for the window: only entries first seen before the window starts count as known.
    learned_before = window.start if base.follows_new_data else None
    known_where = "before this window" if base.follows_new_data else "in the training window"
    known_hosts = _known(db, base.id, ("peer_out", "service_in", "port_out"), learned_before)
    groups = peer_groups(db, ws)
    training = base.train_end - base.train_start
    hour_basis: dict[str, int] = {}
    if "hour" in wanted:
        hour_basis = {
            r[0]: int(r[1])
            for r in db.execute(
                select(BaselineEntry.subject, func.sum(BaselineEntry.count))
                .where(BaselineEntry.baseline_id == base.id, BaselineEntry.facet == "hour")
                .group_by(BaselineEntry.subject)
            ).all()
        }
    out: list[Deviation] = []
    truncated: list[str] = []
    new_hosts: dict[str, Deviation] = {}
    computed = set((base.stats or {}).get("entries", {}))
    for facet in [f for f in FACETS if f not in GROUP_OF.values()]:
        if facet not in computed:
            # Not part of this baseline (no reference data then, or an older baseline): every
            # value would look new, so the facet is skipped.
            continue
        conversation_facet = facet in ("peer_out", "port_out", "service_in", "hour")
        if facet not in wanted and not (conversation_facet and "new_host" in wanted):
            continue
        query = _facet_query(facet, ws, window)
        assert query is not None
        sub = query.subquery()
        entry = aliased(BaselineEntry)
        stmt = select(sub).where(
            sub.c.subject.is_not(None),
            sub.c.value.is_not(None),
            not_(
                exists(
                    select(entry.id).where(
                        entry.baseline_id == base.id,
                        entry.facet == facet,
                        entry.subject == func.left(sub.c.subject, 300),
                        entry.value == func.left(sub.c.value, 500),
                        *(
                            [entry.first_seen < learned_before]
                            if learned_before is not None
                            else []
                        ),
                    )
                )
            ),
        )
        if subject is not None:
            stmt = stmt.where(sub.c.subject == subject)
        rows = db.execute(stmt.order_by(sub.c.n.desc()).limit(MAX_DEVIATIONS_PER_FACET + 1)).all()
        if len(rows) > MAX_DEVIATIONS_PER_FACET:
            truncated.append(facet)
            rows = rows[:MAX_DEVIATIONS_PER_FACET]
        group_values: dict[tuple[str, str], int] = {}
        if facet in GROUP_OF:
            group_values = {
                (r[0], r[1]): int(r[2])
                for r in db.execute(
                    select(BaselineEntry.subject, BaselineEntry.value, BaselineEntry.count).where(
                        BaselineEntry.baseline_id == base.id,
                        BaselineEntry.facet == GROUP_OF[facet],
                    )
                ).all()
            }
        for r in rows:
            subj, value = str(r.subject)[:300], str(r.value)[:500]
            evidence = [e for e in (r.evidence or []) if e is not None][:5]
            if conversation_facet and subj not in known_hosts:
                # Not in the baseline at all: one row for the address, not one per value.
                if "new_host" in wanted and facet in ("peer_out", "service_in"):
                    dev = new_hosts.get(subj)
                    if dev is None:
                        dev = new_hosts[subj] = Deviation(
                            facet="new_host",
                            subject=subj,
                            value="",
                            count=0,
                            first_seen=r.first,
                            last_seen=r.last,
                            evidence_ids=[],
                            level=BASE_LEVEL["new_host"],
                            reason=f"This address had no sessions {known_where}.",
                            peer_group=groups.get(subj, ""),
                        )
                    dev.count += int(r.n)
                    dev.first_seen = min(filter(None, [dev.first_seen, r.first]), default=None)
                    dev.last_seen = max(filter(None, [dev.last_seen, r.last]), default=None)
                    dev.evidence_ids = list(dict.fromkeys([*dev.evidence_ids, *evidence]))[:5]
                continue
            if facet not in wanted:
                continue
            level = LEVEL[BASE_LEVEL[facet]]
            reason = f"Not seen for this {FACETS[facet][0]} {known_where}."
            group = groups.get(subj, "") if FACETS[facet][0] == "address" else ""
            hosts = 0
            if facet == "hour":
                basis = hour_basis.get(subj, 0)
                if training < MIN_HOUR_TRAINING or basis < MIN_HOUR_BASIS:
                    continue
                reason = (
                    f"No sessions started in this hour of the week {known_where} "
                    f"({basis} sessions in other hours)."
                )
            if facet in GROUP_OF and group:
                hosts = group_values.get((group, value), 0)
                if hosts:
                    level = max(0, level - 1)
                    reason += f" Other {group} assets did this in training ({hosts})."
            out.append(
                Deviation(
                    facet=facet,
                    subject=subj,
                    value=value,
                    count=int(r.n),
                    first_seen=r.first,
                    last_seen=r.last,
                    evidence_ids=evidence,
                    level=LEVEL_NAME[level],
                    reason=reason,
                    peer_group=group,
                    group_hosts=hosts,
                )
            )
    out = list(new_hosts.values()) + out
    names = ip_reference.as_names(db, {d.value for d in out if d.facet == "asn_out"})
    for dev in out:
        if dev.facet in REFERENCE_FACETS:
            org = names.get(dev.value, "")
            dev.extra["registered_to"] = org
            dev.reason += (
                f" {dev.value}{f' ({org})' if org else ''} comes from the loaded reference data:"
                " who the address space is registered to, not who used it."
                if dev.facet == "asn_out"
                else " The country is where the address space is registered, from the loaded"
                " reference data, not where the host is."
            )
    used = {r["id"] for r in (base.stats or {}).get("ip_reference", [])}
    now_active = {str(r.id) for r in ip_reference.active_sets(db)}
    rules = _suppressions(db, ws, datetime.now(UTC))
    for dev in out:
        dev.suppressed_by = _suppressed_by(dev, rules)
    out.sort(key=lambda d: (-LEVEL[d.level], d.first_seen or datetime.max.replace(tzinfo=UTC)))
    meta: dict[str, Any] = {"truncated_facets": truncated}
    meta["reference_changed"] = bool(computed & set(REFERENCE_FACETS)) and used != now_active
    meta["skipped_facets"] = sorted(
        f for f in FACETS if f not in GROUP_OF.values() and f not in computed
    )
    return out, meta


# --- comparing two baselines -----------------------------------------------------------------


def compare(db: Session, a: Baseline, b: Baseline, limit: int = 500) -> dict[str, Any]:
    """Entries in B and not in A (added) and in A and not in B (dropped), per facet."""

    def only(x: Baseline, y: Baseline) -> tuple[list[Any], dict[str, int]]:
        other = aliased(BaselineEntry)
        missing = not_(
            exists(
                select(other.id).where(
                    other.baseline_id == y.id,
                    other.facet == BaselineEntry.facet,
                    other.subject == BaselineEntry.subject,
                    other.value == BaselineEntry.value,
                )
            )
        )
        base_q = select(BaselineEntry).where(BaselineEntry.baseline_id == x.id, missing)
        per_facet = {
            r[0]: int(r[1])
            for r in db.execute(
                select(BaselineEntry.facet, func.count())
                .where(BaselineEntry.baseline_id == x.id, missing)
                .group_by(BaselineEntry.facet)
            ).all()
        }
        items = list(db.scalars(base_q.order_by(BaselineEntry.count.desc()).limit(limit)))
        return items, per_facet

    added, added_counts = only(b, a)
    dropped, dropped_counts = only(a, b)
    return {
        "added": added,
        "added_by_facet": added_counts,
        "dropped": dropped,
        "dropped_by_facet": dropped_counts,
    }
