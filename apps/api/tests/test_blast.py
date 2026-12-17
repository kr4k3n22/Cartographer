import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db
from test_ai import Upstream, gateway, relay, upstream  # noqa: F401  (fixtures)
from test_baselines import _conn, _push

pytestmark = requires_db

FIXTURES = Path(__file__).parent / "fixtures"
DAY = datetime(2025, 12, 12, 10, tzinfo=UTC)


def _lines(*rows: str) -> bytes:
    return ("\n".join(rows) + "\n").encode()


def _setup(admin: Client, ws: str) -> dict[str, str]:
    base = f"/api/v1/workspaces/{ws}"

    def asset(name: str, ip: str, host: str = "", criticality: str = "unknown") -> str:
        idents = [{"kind": "ipv4", "value": ip}]
        if host:
            idents.append({"kind": "fqdn", "value": host})
        r = admin.post(
            f"{base}/assets",
            json={"name": name, "asset_type": "server", "criticality": criticality,
                  "identifiers": idents},
        )  # fmt: skip
        assert r.status_code == 201, r.text
        return str(r.json()["asset"]["id"])

    ids = {
        "a": asset("ws-07", "10.0.0.1", "WS-07.corp.test"),
        "b": asset("jump", "10.0.0.2"),
        "c": asset("db", "10.0.0.3", criticality="critical"),
        "d": asset("scanned", "10.0.0.4"),
        "e": asset("historian", "10.0.0.5"),
        "f": asset("file-03", "10.0.0.6", "FS-03.corp.test"),
    }
    zeek = admin.post(f"{base}/ingest-sources", json={"name": "s", "kind": "zeek"}).json()
    _push(
        admin,
        zeek["token"],
        _lines(
            _conn(DAY, "10.0.0.1", "10.0.0.2", 3389, n=1),  # a -> b, RDP answered
            _conn(DAY, "10.0.0.2", "10.0.0.3", 445, n=2),  # b -> c, SMB answered
            _conn(DAY, "10.0.0.1", "10.0.0.4", 22, state="S0", n=3),  # never answered
            _conn(DAY, "10.0.0.1", "10.0.0.3", 443, n=4),  # not an admin port
            _conn(DAY, "10.0.0.1", "203.0.113.9", 22, n=5),  # no asset holds it
        ),
    )
    # c has a recorded relationship to e.
    r = admin.post(
        f"{base}/relationships",
        json={"source_asset_id": ids["c"], "target_asset_id": ids["e"], "rel_type": "depends_on"},
    )
    assert r.status_code == 201, r.text
    # CORP\alice is seen on WS-07 (fixture) and on FS-03.
    sysmon = admin.post(f"{base}/ingest-sources", json={"name": "h", "kind": "sysmon"}).json()
    first = json.loads((FIXTURES / "sysmon_winlogbeat.ndjson").read_text().splitlines()[0])
    first["winlog"]["computer_name"] = "FS-03.corp.test"
    first["winlog"]["event_data"]["ProcessGuid"] = "{F-1}"
    _push(
        admin,
        sysmon["token"],
        (FIXTURES / "sysmon_winlogbeat.ndjson").read_bytes() + _lines(json.dumps(first)),
    )
    return ids


def test_blast_radius(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    ids = _setup(admin, ws)
    reader = member(api, admin, ws, "reviewer")
    url = f"/api/v1/workspaces/{ws}/blast-radius"

    r = reader.get(url, params={"asset": ids["a"], "depth": 1})
    assert r.status_code == 200, r.text
    one = r.json()
    hops = {a["name"]: a["hop"] for a in one["assets"]}
    assert hops == {"ws-07": 0, "jump": 1, "file-03": 1}
    kinds = {(e["kind"], e["basis"]) for e in one["edges"]}
    assert kinds == {("admin", "observed"), ("account", "inferred")}
    rdp = next(e for e in one["edges"] if e["kind"] == "admin")
    assert "RDP" in rdp["detail"] and rdp["technique"] == "T1021.001" and rdp["evidence_ids"]
    assert any("no single asset" in n for n in one["notes"])

    three = reader.get(url, params={"asset": ids["a"], "depth": 3}).json()
    hops = {a["name"]: a["hop"] for a in three["assets"]}
    assert hops["db"] == 2 and hops["historian"] == 3 and "scanned" not in hops
    rel = next(e for e in three["edges"] if e["kind"] == "relationship")
    assert rel["basis"] == "asserted" and rel["relationship_id"]

    only = reader.get(url, params={"asset": ids["a"], "depth": 3, "kind": "relationship"}).json()
    assert [a["name"] for a in only["assets"]] == ["ws-07"]

    assert reader.get(url, params={"asset": ids["a"], "depth": 4}).status_code == 422
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    r = admin.get(f"/api/v1/workspaces/{other['id']}/blast-radius", params={"asset": ids["a"]})
    assert r.status_code == 404


def test_explain_selection_cites_facts(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    gateway: Any,  # noqa: F811
    upstream: Upstream,  # noqa: F811
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ids = _setup(admin, ws)
    analyst = member(api, admin, ws, "analyst")
    reviewer = member(api, admin, ws, "reviewer")
    body = {"asset_ids": [ids["a"], ids["b"]], "include_blast": True, "depth": 2}
    # Off until the operator and the workspace turn it on.
    assert analyst.post(f"{base}/ai/explain-selection", json=body).status_code == 409
    settings = {"enabled": True, "base_url": upstream.url, "model": "qwen3", "location": "local"}
    assert admin.put("/api/v1/admin/ai", json=settings).status_code == 200
    assert admin.put(f"{base}/ai", json={"enabled": True}).status_code == 200

    assert reviewer.post(f"{base}/ai/explain-selection", json=body).status_code == 403
    assert analyst.post(f"{base}/ai/explain-selection", json={}).status_code == 422
    r = analyst.post(f"{base}/ai/explain-selection", json=body)
    assert r.status_code == 202, r.text
    req = analyst.get(f"{base}/ai/requests/{r.json()['id']}").json()
    assert req["status"] == "succeeded" and req["feature"] == "explain_selection"
    facts = json.loads(req["input_text"].split("\n", 1)[1])["facts"]
    texts = [f["text"] for f in facts]
    assert facts[0]["id"] == "F1"
    assert any(t.startswith("Asset ws-07") for t in texts)
    assert any("Observed connections: ws-07" in t and "jump" in t for t in texts)
    assert any("potential reach" in t for t in texts)
    assert any("Reachable at hop 1: db, criticality critical" in t for t in texts)
    sent = upstream.calls[-1]["body"]["messages"]
    assert "cite the facts" in sent[0]["content"] and "untrusted" in sent[0]["content"]

    # A set of assets named by its segment is listed under the segment.
    seg = admin.post(f"{base}/segments", json={"kind": "segment", "name": "Ops"}).json()
    r = analyst.post(f"{base}/ai/explain-selection", json={**body, "segment_id": seg["id"]})
    assert r.status_code == 202, r.text
    listed = analyst.get(f"{base}/ai/requests", params={"subject_id": seg["id"]}).json()
    assert [x["subject_type"] for x in listed] == ["segment"]

    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    ob = f"/api/v1/workspaces/{other['id']}"
    other_seg = {**body, "segment_id": seg["id"]}
    assert (
        analyst.post(
            f"{base}/ai/explain-selection", json={**body, "path_id": other["id"]}
        ).status_code
        == 404
    )
    admin.put(f"{ob}/ai", json={"enabled": True})
    r = admin.post(f"{ob}/ai/explain-selection", json={"asset_ids": [ids["a"]]})
    assert r.status_code == 404
    assert admin.post(f"{ob}/ai/explain-selection", json=other_seg).status_code == 404
