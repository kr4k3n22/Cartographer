from datetime import UTC, datetime
from typing import Any

import pytest
from conftest import Client, member, requires_db
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from test_baselines import _push
from test_hunting import _records

from cartographer.core import hunts

pytestmark = requires_db


def test_snapshot_lines() -> None:
    who = {"address": "10.0.0.5", "asset_id": None, "asset_name": "ws-5", "asset_type": "x"}
    data = {
        "records": 40,
        "truncated": False,
        "periodic_total": 1,
        "periodic": [
            {
                "source": who, "destination": "203.0.113.9", "port": 443, "regularity": 0.98,
                "median_gap_seconds": 900.0, "count": 12, "evidence_ids": ["e1", "e2"],
            }
        ],
    }  # fmt: skip
    snap, evidence = hunts.snapshot("periodic", data)
    assert snap["rows"][0]["text"] == (
        "ws-5 (10.0.0.5) to 203.0.113.9:443 every 15 min, regularity 0.98, 12 connections"
    )
    assert snap["total"] == 1 and snap["records"] == 40 and evidence == ["e1", "e2"]


def test_hunt_notebooks(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    database_url: str,
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _records())
    assert inline_worker == ["succeeded"]
    analyst = member(api, admin, ws, "analyst")
    other = member(api, admin, ws, "analyst")
    lead = member(api, admin, ws, "lead_analyst")
    reviewer = member(api, admin, ws, "reviewer")

    new = {
        "title": "Beaconing from user subnet",
        "hypothesis": "A host in 10.30.1.0/24 calls out on a timer.",
        "techniques": ["T1071", "T1029", "T1071"],
    }
    assert reviewer.post(f"{base}/hunts", json=new).status_code == 403
    bad = analyst.post(f"{base}/hunts", json={**new, "techniques": ["T10"]})
    assert bad.status_code == 422
    r = analyst.post(f"{base}/hunts", json=new)
    assert r.status_code == 201, r.text
    hunt = r.json()["hunt"]
    hid, hbase = hunt["id"], f"{base}/hunts/{hunt['id']}"
    assert hunt["techniques"] == ["T1029", "T1071"] and hunt["status"] == "open"
    assert hunt["created_by_name"] and hunt["can_edit"] is True

    r = analyst.post(f"{hbase}/entries", json={"kind": "note", "body": "Starting with periodic."})
    assert r.status_code == 201, r.text
    r = analyst.post(
        f"{hbase}/entries", json={"kind": "view", "view": "periodic", "body": "One beacon."}
    )
    assert r.status_code == 201, r.text
    entries = r.json()["entries"]
    view = entries[1]
    assert view["view"] == "periodic" and view["window_start"] < view["window_end"]
    assert view["snapshot_total"] == 1 and view["snapshot_records"] > 0
    row = view["snapshot_rows"][0]
    assert row["text"].startswith("10.30.1.20 to 203.0.113.200:443 every 15 min")
    assert row["count"] == 13 and row["evidence_ids"] and view["evidence_ids"]

    w = {
        "kind": "view", "view": "admin",
        "start": (datetime(2026, 11, 2, tzinfo=UTC)).isoformat(),
        "end": (datetime(2026, 11, 3, tzinfo=UTC)).isoformat(),
    }  # fmt: skip
    r = other.post(f"{hbase}/entries", json=w)
    assert r.status_code == 201, r.text
    admin_entry = r.json()["entries"][2]
    texts = [x["text"] for x in admin_entry["snapshot_rows"]]
    assert texts[0] == "10.30.1.66 reached 6 hosts over admin protocols"
    assert any("RDP 3389/tcp" in t for t in texts)
    r = other.post(f"{hbase}/entries", json={"kind": "view", "view": "coverage"})
    assert r.status_code == 201
    cov = r.json()["entries"][3]["snapshot_rows"]
    assert any(c["text"].startswith("T1003.001 LSASS Memory: covered, but no") for c in cov)

    for body in (
        {"kind": "note", "body": ""},
        {"kind": "note", "body": "x", "view": "admin"},
        {"kind": "view"},
        {"kind": "view", "view": "detections"},
    ):
        assert analyst.post(f"{hbase}/entries", json=body).status_code == 422, body
    assert reviewer.post(f"{hbase}/entries", json={"kind": "note", "body": "hi"}).status_code == 403

    # Only the author or a lead analyst changes the hunt; versions guard concurrent edits.
    assert other.patch(hbase, json={"title": "Mine now", "version": 1}).status_code == 403
    assert analyst.patch(hbase, json={"title": "Renamed", "version": 9}).status_code == 409
    r = lead.patch(hbase, json={"title": "Timer beacons", "version": 1})
    assert r.status_code == 200 and r.json()["hunt"]["version"] == 2

    # Entries are retracted, never edited or deleted.
    note_id = entries[0]["id"]
    assert other.post(f"{hbase}/entries/{note_id}/retract", json={"reason": "x"}).status_code == 403
    r = analyst.post(f"{hbase}/entries/{note_id}/retract", json={"reason": "Wrong subnet."})
    assert r.status_code == 200
    gone = r.json()["entries"][0]
    assert gone["retracted_at"] and gone["retract_reason"] == "Wrong subnet." and gone["body"]
    assert r.json()["hunt"]["entries"] == 3
    again = analyst.post(f"{hbase}/entries/{note_id}/retract", json={"reason": "again"})
    assert again.status_code == 409

    r = analyst.post(
        f"{hbase}/conclude", json={"outcome": "maybe", "conclusion": "x", "version": 2}
    )
    assert r.status_code == 422
    r = analyst.post(
        f"{hbase}/conclude",
        json={"outcome": "explained", "conclusion": "Backup agent check-in.", "version": 2},
    )
    assert r.status_code == 200, r.text
    done = r.json()["hunt"]
    assert done["status"] == "concluded" and done["outcome"] == "explained"
    assert done["concluded_by_name"]
    blocked = analyst.post(f"{hbase}/entries", json={"kind": "note", "body": "late"})
    assert blocked.status_code == 409
    listed = reviewer.get(f"{base}/hunts", params={"status": "concluded"}).json()
    assert [h["id"] for h in listed["items"]] == [hid]
    assert reviewer.get(f"{base}/hunts", params={"technique": "T1029"}).json()["total"] == 1
    assert reviewer.get(f"{base}/hunts", params={"technique": "T1003.001"}).json()["total"] == 0
    r = analyst.post(f"{hbase}/reopen", json={"version": 3})
    assert r.status_code == 200 and r.json()["hunt"]["outcome"] is None

    # The database refuses edits to an entry's content, even outside the API.
    engine = create_engine(database_url.replace("postgresql://", "postgresql+psycopg://", 1))
    with engine.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(
                text("UPDATE hunt_entries SET body = 'changed' WHERE id = :id"),
                {"id": entries[1]["id"]},
            )
        conn.rollback()
        actions = list(
            conn.execute(
                text("SELECT action FROM audit_events WHERE object_type IN ('hunt', 'hunt_entry')")
            ).scalars()
        )
    engine.dispose()
    for action in (
        "hunt.created", "hunt.updated", "hunt.concluded", "hunt.reopened",
        "hunt_entry.created", "hunt_entry.retracted",
    ):  # fmt: skip
        assert action in actions

    outsider_ws = admin.post("/api/v1/workspaces", json={"name": "Other hunts ws"}).json()
    outsider = member(api, admin, outsider_ws["id"], "workspace_admin")
    assert outsider.get(hbase).status_code == 404
    assert outsider.get(f"{base}/hunts").status_code == 404
    obase = f"/api/v1/workspaces/{outsider_ws['id']}"
    assert outsider.get(f"{obase}/hunts/{hid}").status_code == 404
    note = {"kind": "note", "body": "x"}
    assert outsider.post(f"{obase}/hunts/{hid}/entries", json=note).status_code == 404

    # Deleting is not offered: no route removes a hunt.
    assert analyst.http.delete(hbase).status_code == 405
