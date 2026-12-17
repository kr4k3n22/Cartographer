from datetime import UTC, datetime, timedelta
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _conn, _push

pytestmark = requires_db

DAY = datetime(2026, 11, 20, 9, tzinfo=UTC)


def _lines(*rows: str) -> bytes:
    return ("\n".join(rows) + "\n").encode()


def test_overview_counts(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"

    def asset(name: str, ip: str, state: str = "unassessed") -> dict[str, Any]:
        r = admin.post(
            f"{base}/assets",
            json={
                "name": name,
                "asset_type": "workstation",
                "assessment_state": state,
                "identifiers": [{"kind": "ipv4", "value": ip}],
            },
        )
        assert r.status_code == 201, r.text
        return dict(r.json()["asset"])

    asset("ws-1", "10.0.0.1", "suspected_compromise")
    asset("ws-2", "10.0.0.2")
    asset("quiet", "10.0.0.9")

    zeek = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    # An older pair, then the window: the same pair again plus a new one. Day 3 of 4 is empty.
    _push(
        admin, zeek["token"], _lines(_conn(DAY - timedelta(days=10), "10.0.0.1", "10.0.0.2", 445))
    )
    _push(
        admin,
        zeek["token"],
        _lines(
            _conn(DAY - timedelta(days=3), "10.0.0.1", "10.0.0.2", 445, n=1),
            _conn(DAY - timedelta(days=2), "10.0.0.1", "10.0.0.2", 445, n=2),
            _conn(DAY, "10.0.0.2", "198.51.100.7", 443, n=3),
        ),
    )
    admin.post(f"{base}/findings", json={"title": "a", "severity": "high"})
    admin.post(
        f"{base}/findings", json={"title": "b", "severity": "low", "verification": "disproven"}
    )
    admin.post(f"{base}/hypotheses", json={"statement": "h"})

    reader = member(api, admin, ws, "reviewer")
    r = reader.get(f"{base}/overview", params={"days": 4})
    assert r.status_code == 200, r.text
    o = r.json()
    assert o["start"].startswith("2026-11-17") and o["end"].startswith("2026-11-21")

    a = o["assets"]
    assert a["total"] == 3 and a["by_assessment"]["suspected_compromise"] == 1
    assert a["with_address"] == 3 and a["seen_in_window"] == 2
    assert [x["name"] for x in a["unseen_examples"]] == ["quiet"]

    c = o["communications"]
    assert c["pairs"] == 2 and c["records"] == 3 and c["new_pairs"] == 1

    f = o["findings"]
    assert f["total"] == 2 and f["open_by_severity"] == {"high": 1}
    assert f["by_verification"]["disproven"] == 1
    assert f["hypotheses"] == {"open": 1}

    imp = o["imports"]
    assert imp["evidence_uploaded"] == 0  # batches arrived now, outside the 2026 window
    col = o["collection"]
    conn = next(s for s in col["sources"] if s["id"] == "connections")
    assert conn["days"] == [1, 1, 0, 1]
    assert len(col["day_starts"]) == 4
    assert any("1 of 4 days" in g for g in col["gaps"])
    assert col["live_sources"][0]["name"] == "sensor"

    # Days are bounded, and another workspace sees none of this.
    assert reader.get(f"{base}/overview", params={"days": 93}).status_code == 422
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    oo = admin.get(f"/api/v1/workspaces/{other['id']}/overview").json()
    assert oo["assets"]["total"] == 0 and oo["collection"]["sources"] == []
    outsider = member(api, admin, other["id"], "reviewer")
    assert outsider.get(f"{base}/overview").status_code in (403, 404)
