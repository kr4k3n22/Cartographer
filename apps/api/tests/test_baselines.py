import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from conftest import Client, member, requires_db

pytestmark = requires_db

# Training: Monday 2026-11-02 to Tuesday 2026-11-10 (8 days). Window: 2026-11-11.
TRAIN_START = datetime(2026, 11, 2, tzinfo=UTC)
TRAIN_END = datetime(2026, 11, 10, tzinfo=UTC)
WINDOW_START = datetime(2026, 11, 11, tzinfo=UTC)
WINDOW_END = datetime(2026, 11, 12, tzinfo=UTC)


@pytest.fixture
def baseline_worker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Compute baselines in-process instead of on the queue."""
    import uuid

    from cartographer.core import baseline, jobs
    from cartographer.core.db import new_session

    ran: list[str] = []

    def run(baseline_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            ran.append(baseline.compute(db, baseline_id).status.value)
        return True

    monkeypatch.setattr(jobs, "enqueue_baseline", run)
    return ran


def _conn(ts: datetime, orig: str, resp: str, port: int, state: str = "SF", n: int = 0) -> str:
    return json.dumps(
        {
            "ts": ts.timestamp(),
            "uid": f"C{orig.replace('.', '')}{port}{int(ts.timestamp())}{n}",
            "id.orig_h": orig,
            "id.orig_p": 50000 + n,
            "id.resp_h": resp,
            "id.resp_p": port,
            "proto": "tcp",
            "duration": 1.0,
            "orig_bytes": 100,
            "resp_bytes": 200,
            "conn_state": state,
        }
    )


def _dns(ts: datetime, orig: str, query: str) -> str:
    return json.dumps(
        {
            "ts": ts.timestamp(),
            "uid": f"D{int(ts.timestamp())}{query}",
            "id.orig_h": orig,
            "id.orig_p": 53000,
            "id.resp_h": "10.0.0.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": query,
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["192.0.2.1"],
        }
    )


def _kerberos(ts: datetime, client: str, service: str) -> str:
    return json.dumps(
        {
            "ts": ts.timestamp(),
            "uid": f"K{int(ts.timestamp())}{service}",
            "id.orig_h": "10.0.0.1",
            "id.orig_p": 49000,
            "id.resp_h": "10.0.0.10",
            "id.resp_p": 88,
            "request_type": "TGS",
            "client": client,
            "service": service,
            "success": True,
        }
    )


def _training() -> bytes:
    lines = []
    for day in range(8):
        for hour in range(9, 17):
            ts = TRAIN_START + timedelta(days=day, hours=hour)
            lines.append(_conn(ts, "10.0.0.1", "10.0.0.9", 445, n=hour))
            lines.append(_conn(ts, "10.0.0.2", "10.0.0.9", 3389, n=hour))
        lines.append(
            _dns(TRAIN_START + timedelta(days=day, hours=10), "10.0.0.1", "intranet.corp.test")
        )
        lines.append(
            _kerberos(TRAIN_START + timedelta(days=day, hours=9), "alice@CORP.TEST", "cifs/fs01")
        )
    return ("\n".join(lines) + "\n").encode()


def _window() -> bytes:
    t = WINDOW_START + timedelta(hours=10)
    lines = [
        _conn(t, "10.0.0.1", "10.0.0.9", 445),  # normal
        _conn(t, "10.0.0.1", "10.0.0.9", 3389),  # new for the host, normal for its peer group
        _conn(t, "10.0.0.1", "203.0.113.5", 4444),  # new peer and new port
        _conn(t, "10.0.0.2", "10.0.0.9", 22),  # 10.0.0.9 answers on a new port
        _conn(t, "10.0.0.77", "10.0.0.9", 445),  # an address not seen in training
        _conn(WINDOW_START + timedelta(hours=3), "10.0.0.1", "10.0.0.9", 445, n=9),  # 03:00
        _dns(t, "10.0.0.1", "update.example-cdn.test"),
        _kerberos(t, "alice@CORP.TEST", "host/dc01"),
    ]
    return ("\n".join(lines) + "\n").encode()


def _push(admin: Client, token: str, body: bytes) -> None:
    r = admin.http.post(
        "/api/v1/ingest",
        content=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/x-ndjson"},
    )
    assert r.status_code == 202, r.text


def _setup(admin: Client, base: str) -> None:
    for name, ip in (("ws-1", "10.0.0.1"), ("ws-2", "10.0.0.2")):
        r = admin.post(
            f"{base}/assets",
            json={
                "name": name,
                "asset_type": "workstation",
                "identifiers": [{"kind": "ipv4", "value": ip}],
            },
        )
        assert r.status_code == 201, r.text
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _training())
    _push(admin, src["token"], _window())


def _create(admin: Client, base: str, name: str, start: datetime, end: datetime) -> dict[str, Any]:
    r = admin.post(
        f"{base}/baselines",
        json={"name": name, "train_start": start.isoformat(), "train_end": end.isoformat()},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_baseline_profiles_and_deviations(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    _setup(admin, base)
    assert inline_worker == ["succeeded", "succeeded"]

    reviewer = member(api, admin, ws, "reviewer")
    denied = reviewer.post(
        f"{base}/baselines",
        json={
            "name": "x",
            "train_start": TRAIN_START.isoformat(),
            "train_end": TRAIN_END.isoformat(),
        },
    )
    assert denied.status_code == 403
    bad = admin.post(
        f"{base}/baselines",
        json={
            "name": "x",
            "train_start": TRAIN_END.isoformat(),
            "train_end": TRAIN_START.isoformat(),
        },
    )
    assert bad.status_code == 422

    b = _create(admin, base, "First week", TRAIN_START, TRAIN_END)
    assert baseline_worker == ["ready"]
    b = admin.get(f"{base}/baselines/{b['id']}").json()
    assert b["status"] == "ready" and b["computed_at"]
    assert b["stats"]["addresses"] == 3 and b["stats"]["peer_groups"] == ["workstation"]
    assert b["stats"]["entries"]["service_in"] == 2  # 10.0.0.9 on 445 and 3389

    entries = reviewer.get(
        f"{base}/baselines/{b['id']}/entries", params={"facet": "port_out_group"}
    ).json()
    assert {(e["subject"], e["value"], e["count"]) for e in entries["items"]} == {
        ("workstation", "445/tcp", 1),
        ("workstation", "3389/tcp", 1),
    }
    hours = reviewer.get(
        f"{base}/baselines/{b['id']}/entries", params={"facet": "hour", "subject": "10.0.0.1"}
    ).json()
    assert hours["total"] == 7 * 8  # 8 working hours on each weekday... and the weekend days

    params = {"start": WINDOW_START.isoformat(), "end": WINDOW_END.isoformat()}
    devs = reviewer.get(f"{base}/baselines/{b['id']}/deviations", params=params).json()
    found = {(d["facet"], d["subject"], d["value"]): d for d in devs["items"]}
    assert ("new_host", "10.0.0.77", "") in found
    assert found[("service_in", "10.0.0.9", "22/tcp")]["level"] == "high"
    group = found[("port_out", "10.0.0.1", "3389/tcp")]
    assert (
        group["level"] == "low"
        and group["group_hosts"] == 1
        and group["peer_group"] == "workstation"
    )
    assert group["asset_name"] == "ws-1" and group["evidence_ids"]
    assert found[("port_out", "10.0.0.1", "4444/tcp")]["level"] == "medium"
    assert ("peer_out", "10.0.0.1", "203.0.113.5") in found
    assert ("dns", "10.0.0.1", "update.example-cdn.test") in found
    assert ("kerberos", "alice@corp.test", "host/dc01") in found
    hour = found[("hour", "10.0.0.1", str(2 * 24 + 3))]  # Wednesday 03:00 UTC
    assert hour["level"] == "medium"
    # Nothing that was already normal is reported.
    assert ("port_out", "10.0.0.1", "445/tcp") not in found
    assert ("peer_out", "10.0.0.1", "10.0.0.9") not in found
    # The new address is one row, not one per value.
    assert not any(k[1] == "10.0.0.77" and k[0] != "new_host" for k in found)

    # Analyst tuning: hide a known-good change, with a reason, audited.
    assert (
        reviewer.post(
            f"{base}/baseline-suppressions",
            json={"facet": "port_out", "subject": "10.0.0.1", "value": "4444/tcp", "reason": "x"},
        ).status_code
        == 403
    )
    assert (
        admin.post(
            f"{base}/baseline-suppressions", json={"facet": "port_out", "reason": "everything"}
        ).status_code
        == 422
    )
    r = admin.post(
        f"{base}/baseline-suppressions",
        json={
            "facet": "port_out",
            "subject": "10.0.0.1",
            "value": "4444/tcp",
            "reason": "vendor tunnel, ticket 42",
        },
    )
    assert r.status_code == 201, r.text
    rule = r.json()
    after = reviewer.get(f"{base}/baselines/{b['id']}/deviations", params=params).json()
    assert after["suppressed"] == 1 and after["total"] == devs["total"] - 1
    shown = reviewer.get(
        f"{base}/baselines/{b['id']}/deviations", params={**params, "include_suppressed": True}
    ).json()
    hidden = [d for d in shown["items"] if d["suppressed_by"]]
    assert [d["value"] for d in hidden] == ["4444/tcp"] and hidden[0]["suppressed_by"] == rule["id"]
    only_high = reviewer.get(
        f"{base}/baselines/{b['id']}/deviations", params={**params, "level": "high"}
    ).json()
    assert {d["facet"] for d in only_high["items"]} == {"service_in"}
    assert admin.delete(f"{base}/baseline-suppressions/{rule['id']}").status_code == 204

    # A second snapshot that includes the window; the comparison shows what was added.
    b2 = _create(admin, base, "Through the window", TRAIN_START, WINDOW_END)
    cmp = reviewer.get(f"{base}/baselines/compare", params={"a": b["id"], "b": b2["id"]}).json()
    added = {(e["facet"], e["subject"], e["value"]) for e in cmp["added"]}
    assert ("service_in", "10.0.0.9", "22/tcp") in added and cmp["dropped"] == []
    assert cmp["added_by_facet"]["port_out"] >= 2

    actions = {e["action"] for e in admin.get(f"{base}/audit").json()["items"]}
    assert {
        "baseline.created",
        "baseline_suppression.created",
        "baseline_suppression.deleted",
    } <= actions
    assert admin.delete(f"{base}/baselines/{b2['id']}").status_code == 204
    assert admin.get(f"{base}/baselines/{b2['id']}").status_code == 404


def test_baselines_stay_in_their_workspace(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    baseline_worker: list[str],
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    _setup(admin, base)
    b = _create(admin, base, "Private", TRAIN_START, TRAIN_END)

    other = admin.post("/api/v1/workspaces", json={"name": "Other baselines ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    obase = f"/api/v1/workspaces/{other['id']}"
    assert outsider.get(f"{base}/baselines").status_code == 404
    assert outsider.get(f"{obase}/baselines/{b['id']}").status_code == 404
    assert outsider.get(f"{obase}/baselines/{b['id']}/entries").status_code == 404
    # A baseline in the other workspace sees none of this workspace's traffic.
    ob = _create(outsider, obase, "Empty", TRAIN_START, TRAIN_END)
    ob = outsider.get(f"{obase}/baselines/{ob['id']}").json()
    assert ob["status"] == "ready" and ob["stats"]["addresses"] == 0
    assert (
        outsider.get(f"{obase}/baselines/compare", params={"a": ob["id"], "b": b["id"]}).status_code
        == 404
    )
