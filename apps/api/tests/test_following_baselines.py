"""Baselines that keep learning from new imports, and Zeek/Sysmon pairs counted once (ADR 0035)."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from conftest import Client, member, requires_db
from test_baselines import (
    TRAIN_START,
    WINDOW_END,
    WINDOW_START,
    _push,
    _training,
    _window,
)
from test_flow_matching import CONN_LOG, SYSMON, _upload

pytestmark = requires_db


@pytest.fixture
def baseline_worker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from cartographer.core import baseline, jobs
    from cartographer.core.db import new_session

    ran: list[str] = []

    def run(baseline_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            ran.append(baseline.compute(db, baseline_id).status.value)
        return True

    monkeypatch.setattr(jobs, "enqueue_baseline", run)
    return ran


def _follow(workspace_id: str) -> int:
    """What the worker does shortly after an import finishes."""
    from cartographer.worker.tasks import follow_baselines

    return int(follow_baselines(workspace_id))


def _entry(admin: Client, base: str, bid: str, facet: str, subject: str) -> dict[str, int]:
    r = admin.get(
        f"{base}/baselines/{bid}/entries",
        params={"facet": facet, "subject": subject, "limit": 500},
    )
    assert r.status_code == 200, r.text
    return {e["value"]: e["count"] for e in r.json()["items"]}


def test_following_baseline_reads_each_new_batch(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _training())

    reviewer = member(api, admin, ws, "reviewer")
    # A fixed baseline still needs an end.
    r = admin.post(f"{base}/baselines", json={"name": "x", "train_start": TRAIN_START.isoformat()})
    assert r.status_code == 422
    r = admin.post(
        f"{base}/baselines",
        json={"name": "Live", "train_start": TRAIN_START.isoformat(), "follows_new_data": True},
    )
    assert r.status_code == 201, r.text
    b = r.json()
    assert b["follows_new_data"] is True and baseline_worker == ["ready"]
    b = admin.get(f"{base}/baselines/{b['id']}").json()
    assert b["stats"]["imports_read"] == 1 and b["stats"]["counts_paired_once"] is True
    # The window runs from the start to now (or the newest record read, if that is later).
    made = datetime.fromisoformat(b["train_end"])
    assert made > WINDOW_END
    before = _entry(admin, base, b["id"], "port_out", "10.0.0.1")
    assert before == {"445/tcp": 64}

    # A new batch arrives; the baseline reads it once.
    _push(admin, src["token"], _window())
    assert _follow(ws) == 1
    assert _follow(ws) == 0
    after = _entry(admin, base, b["id"], "port_out", "10.0.0.1")
    assert after == {"445/tcp": 66, "3389/tcp": 1, "4444/tcp": 1}
    b = admin.get(f"{base}/baselines/{b['id']}").json()
    assert datetime.fromisoformat(b["train_end"]) == made
    assert b["stats"]["updates"] == 1 and b["stats"]["imports_read"] == 2
    updates = reviewer.get(f"{base}/baselines/{b['id']}/updates").json()
    assert len(updates) == 1 and updates[0]["live_source"] == "sensor"
    assert updates[0]["added"] > 0 and updates[0]["changed"] > 0

    # What it learned inside a window is still new for that window...
    params = {"start": WINDOW_START.isoformat(), "end": WINDOW_END.isoformat()}
    devs = reviewer.get(f"{base}/baselines/{b['id']}/deviations", params=params).json()
    found = {(d["facet"], d["subject"], d["value"]): d for d in devs["items"]}
    assert ("port_out", "10.0.0.1", "4444/tcp") in found
    assert ("new_host", "10.0.0.77", "") in found
    assert "before this window" in found[("port_out", "10.0.0.1", "4444/tcp")]["reason"]
    assert ("port_out", "10.0.0.1", "445/tcp") not in found
    # ...and normal for the windows after it.
    later = {
        "start": WINDOW_END.isoformat(),
        "end": (WINDOW_END + timedelta(hours=12)).isoformat(),
        "facet": ["new_host", "peer_out", "port_out"],
    }
    _push(
        admin,
        src["token"],
        (
            '{"ts": %f, "uid": "Clater1", "id.orig_h": "10.0.0.1", "id.orig_p": 51000, '
            '"id.resp_h": "203.0.113.5", "id.resp_p": 4444, "proto": "tcp", '
            '"conn_state": "SF"}\n' % (WINDOW_END + timedelta(hours=1)).timestamp()
        ).encode(),
    )
    assert _follow(ws) == 1
    quiet = reviewer.get(f"{base}/baselines/{b['id']}/deviations", params=later).json()
    assert quiet["items"] == []

    # Reviewers read it but cannot change it; stopping is audited and stops the reading.
    assert (
        reviewer.patch(
            f"{base}/baselines/{b['id']}", json={"follows_new_data": False}
        ).status_code
        == 403
    )
    r = admin.patch(f"{base}/baselines/{b['id']}", json={"follows_new_data": False})
    assert r.status_code == 200 and r.json()["follows_new_data"] is False
    _push(admin, src["token"], _window().replace(b'"10.0.0.77"', b'"10.0.0.78"'))
    assert _follow(ws) == 0
    actions = {e["action"] for e in admin.get(f"{base}/audit").json()["items"]}
    assert "baseline.following_changed" in actions

    # Starting again recomputes from the start, with every import read once.
    r = admin.patch(f"{base}/baselines/{b['id']}", json={"follows_new_data": True})
    assert r.status_code == 200 and r.json()["status"] in ("queued", "ready")
    assert baseline_worker[-1] == "ready"
    b = admin.get(f"{base}/baselines/{b['id']}").json()
    assert b["stats"]["imports_read"] == 4 and b["status"] == "ready"
    assert _entry(admin, base, b["id"], "port_out", "10.0.0.1")["4444/tcp"] == 3


def test_fixed_baseline_entries_cannot_be_changed(
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],
) -> None:
    from sqlalchemy import update
    from sqlalchemy.exc import DBAPIError

    from cartographer.core.db import new_session
    from cartographer.core.models import BaselineEntry

    base = f"/api/v1/workspaces/{workspace['id']}"
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _training())
    r = admin.post(
        f"{base}/baselines",
        json={
            "name": "Fixed",
            "train_start": TRAIN_START.isoformat(),
            "train_end": WINDOW_START.isoformat(),
        },
    )
    bid = uuid.UUID(r.json()["id"])
    with new_session(uuid.UUID(admin.user_id)) as db, pytest.raises(DBAPIError):
        db.execute(
            update(BaselineEntry)
            .where(BaselineEntry.baseline_id == bid)
            .values(count=BaselineEntry.count + 1)
        )
        db.commit()
    # Nothing to read for a fixed baseline.
    assert _follow(workspace["id"]) == 0


def test_matched_sysmon_records_count_once(
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    start = datetime(2025, 12, 12, tzinfo=UTC)
    # Sysmon first: the following baseline reads its three connection records.
    _upload(admin, base, "sysmon.ndjson", SYSMON)
    r = admin.post(
        f"{base}/baselines",
        json={"name": "Live", "train_start": start.isoformat(), "follows_new_data": True},
    )
    live = r.json()["id"]
    assert _entry(admin, base, live, "peer_out", "10.1.0.5")["10.1.0.10"] == 1

    # Then the sensor's log, which pairs with one of them. The connection stays counted once:
    # the sensor's record is added and the Sysmon record read earlier is taken back out.
    _upload(admin, base, "conn.log", CONN_LOG)
    assert inline_worker == ["succeeded", "succeeded"]
    assert _follow(ws) == 1
    peers = _entry(admin, base, live, "peer_out", "10.1.0.5")
    assert peers["10.1.0.10"] == 1
    assert peers["10.1.0.11"] == 2  # not paired: 40 s apart
    [update] = admin.get(f"{base}/baselines/{live}/updates").json()
    assert update["unpaired"] == 1

    # A baseline computed over both counts the pair once as well.
    r = admin.post(
        f"{base}/baselines",
        json={
            "name": "Fixed",
            "train_start": start.isoformat(),
            "train_end": (start + timedelta(days=1)).isoformat(),
        },
    )
    fixed = r.json()["id"]
    assert _entry(admin, base, fixed, "peer_out", "10.1.0.5") == peers
