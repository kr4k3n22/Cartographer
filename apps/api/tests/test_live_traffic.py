"""The live view of connections between devices (ADR 0038)."""

from typing import Any

from conftest import Client, member, requires_db
from test_baselines import TRAIN_END, TRAIN_START, _push, _training, _window
from test_flow_matching import CONN_LOG, SYSMON, _upload
from test_following_baselines import baseline_worker  # noqa: F401 (fixture)

pytestmark = requires_db


def test_live_pairs_connections_and_baseline(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],  # noqa: F811
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    empty = admin.get(f"{base}/traffic/live").json()
    assert empty["newest_record"] is None and empty["pairs"] == [] and empty["batches"] == []

    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _training())
    _push(admin, src["token"], _window())
    r = admin.post(
        f"{base}/baselines",
        json={
            "name": "Week",
            "train_start": TRAIN_START.isoformat(),
            "train_end": TRAIN_END.isoformat(),
        },
    )
    bid = r.json()["id"]

    viewer = member(api, admin, ws, "reviewer")
    live = viewer.get(f"{base}/traffic/live", params={"minutes": 60, "baseline_id": bid}).json()
    assert live["newest_record"].startswith("2026-11-11T10:00:00")
    assert live["window_start"].startswith("2026-11-11T09:00:00")
    assert live["baseline_name"] == "Week" and live["baseline_follows"] is False
    pairs = {(p["orig_h"], p["resp_h"]): p for p in live["pairs"]}
    assert set(pairs) == {
        ("10.0.0.1", "10.0.0.9"),
        ("10.0.0.1", "203.0.113.5"),
        ("10.0.0.2", "10.0.0.9"),
        ("10.0.0.77", "10.0.0.9"),
    }
    usual = pairs[("10.0.0.1", "10.0.0.9")]
    assert usual["connections"] == 2 and sum(usual["activity"]) == 2
    assert usual["known"] is True and sorted(usual["services"]) == ["3389/tcp", "445/tcp"]
    assert pairs[("10.0.0.1", "203.0.113.5")]["known"] is False
    assert pairs[("10.0.0.77", "10.0.0.9")]["known"] is False
    assert live["connections_total"] == 5 and len(live["connections"]) == 5
    assert [b["live_source"] for b in live["batches"]] == ["sensor", "sensor"]
    assert live["batches"][0]["records"] == 6

    # One pair, connection by connection, newest first.
    one = viewer.get(
        f"{base}/traffic/live",
        params={"minutes": 60, "host": "10.0.0.1", "peer": "10.0.0.9"},
    ).json()
    assert sorted(c["resp_p"] for c in one["connections"]) == [445, 3389]
    assert {c["orig_h"] for c in one["connections"]} == {"10.0.0.1"}
    assert [(p["orig_h"], p["resp_h"]) for p in one["pairs"]] == [("10.0.0.1", "10.0.0.9")]
    detail = viewer.get(f"{base}/traffic/conversations/{one['connections'][0]['id']}")
    assert detail.status_code == 200

    assert viewer.get(f"{base}/traffic/live", params={"host": "not-an-ip"}).status_code == 422
    other = admin.post("/api/v1/workspaces", json={"name": "Other live ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(f"{base}/traffic/live").status_code == 404
    assert (
        outsider.get(
            f"/api/v1/workspaces/{other['id']}/traffic/live", params={"baseline_id": bid}
        ).status_code
        == 404
    )


def test_live_counts_matched_pairs_once(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    _upload(admin, base, "conn.log", CONN_LOG)
    sysmon = _upload(admin, base, "sysmon.ndjson", SYSMON)
    live = admin.get(f"{base}/traffic/live", params={"minutes": 1440}).json()
    assert live["matched_records"] == 1
    smb = [c for c in live["connections"] if c["resp_p"] == 445]
    assert len(smb) == 1 and smb[0]["matched_conversation_id"] is None
    # One source on its own shows everything it recorded.
    only = admin.get(f"{base}/traffic/live", params={"minutes": 1440, "evidence_id": sysmon}).json()
    assert only["matched_records"] == 0 and len(only["connections"]) == 3
