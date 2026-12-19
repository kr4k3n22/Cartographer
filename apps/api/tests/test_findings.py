"""Findings, hypotheses, indicators and the links between them."""

from pathlib import Path
from typing import Any

import pytest
from conftest import Client, make_user, member, requires_db

from cartographer.core import indicators as ind

CONN_LOG = (Path(__file__).parent / "fixtures" / "zeek_conn.log").read_bytes()


@pytest.mark.parametrize(
    ("kind", "raw", "expected"),
    [
        ("ipv4", "10[.]0[.]0[.]1", "10.0.0.1"),
        ("ipv6", "2001:DB8::1", "2001:db8::1"),
        ("domain", "Evil[.]Example.COM.", "evil.example.com"),
        ("email", "Ops[@]Example[.]org", "ops@example.org"),
        ("sha256", "AB" * 32, "ab" * 32),
        (
            "md5",
            "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
            "aabbccddeeff00112233445566778899",
        ),
        ("url", "hxxps://Bad[.]Example/Path?a=B", "https://bad.example/Path?a=B"),
    ],
)
def test_indicator_values_are_normalized(kind: str, raw: str, expected: str) -> None:
    assert ind.normalize(kind, raw) == expected


@pytest.mark.parametrize(
    ("kind", "raw"),
    [("ipv4", "2001:db8::1"), ("ipv4", "999.1.1.1"), ("sha1", "abc"), ("domain", "no spaces.com")],
)
def test_bad_indicator_values_are_refused(kind: str, raw: str) -> None:
    with pytest.raises(ind.IndicatorError):
        ind.normalize(kind, raw)


def _evidence(admin: Client, base: str) -> str:
    r = admin.post(
        f"{base}/evidence",
        params={"filename": "conn.log"},
        content=CONN_LOG,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["evidence"]["id"])


@requires_db
def test_finding_needs_review_and_evidence_before_confirmed(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    analyst = member(api, admin, ws, "analyst")
    lead = member(api, admin, ws, "lead_analyst")
    reviewer = member(api, admin, ws, "reviewer")

    assert (
        analyst.post(
            f"{base}/findings", json={"title": "x", "verification": "confirmed"}
        ).status_code
        == 422
    )
    assert reviewer.post(f"{base}/findings", json={"title": "x"}).status_code == 403
    r = analyst.post(
        f"{base}/findings",
        json={
            "title": "SMB from ws-05 to file server",
            "severity": "high",
            "techniques": ["T1021.002"],
        },
    )
    assert r.status_code == 201, r.text
    f = r.json()
    assert f["verification"] == "suspected" and f["review_status"] == "draft"
    one = f"{base}/findings/{f['id']}"

    # Not reviewed: cannot confirm.
    assert analyst.patch(one, json={"version": 1, "verification": "confirmed"}).status_code == 409

    r = analyst.post(f"{one}/review", json={"version": 1, "decision": "submit"})
    assert r.status_code == 200 and r.json()["review_status"] == "in_review"
    # Authors cannot approve their own work; analysts cannot review at all.
    assert (
        analyst.post(f"{one}/review", json={"version": 2, "decision": "approve"}).status_code == 403
    )
    r = lead.post(f"{one}/review", json={"version": 2, "decision": "approve", "note": "ok"})
    assert r.status_code == 200 and r.json()["review_status"] == "approved"

    # Approved, but no supporting evidence and no exception: still refused.
    assert analyst.patch(one, json={"version": 3, "verification": "confirmed"}).status_code == 409

    ev = _evidence(admin, base)
    link = analyst.post(
        f"{base}/links",
        json={
            "source_type": "finding",
            "source_id": f["id"],
            "target_type": "evidence",
            "target_id": ev,
            "role": "supporting",
        },
    )
    assert link.status_code == 201, link.text
    assert link.json()["label"] == "conn.log" and link.json()["exists"]
    dup = {
        "source_type": "finding",
        "source_id": f["id"],
        "target_type": "evidence",
        "target_id": ev,
        "role": "supporting",
    }
    assert analyst.post(f"{base}/links", json=dup).status_code == 409

    r = analyst.patch(one, json={"version": 3, "verification": "confirmed"})
    assert r.status_code == 200, r.text
    assert r.json()["verification"] == "confirmed"

    # Confirmed findings are frozen, and their last supporting evidence stays.
    assert analyst.patch(one, json={"version": 4, "title": "changed"}).status_code == 409
    assert analyst.delete(f"{base}/links/{link.json()['id']}").status_code == 409
    assert analyst.delete(one).status_code == 409

    # Stepping back from confirmed sends it back to review.
    r = analyst.patch(one, json={"version": 4, "verification": "suspected", "title": "changed"})
    assert r.status_code == 200
    assert r.json()["review_status"] == "in_review" and r.json()["title"] == "changed"
    assert analyst.delete(f"{base}/links/{link.json()['id']}").status_code == 204

    refs = analyst.get(f"{base}/links", params={"target_type": "evidence", "target_id": ev})
    assert refs.status_code == 200 and refs.json() == []

    actions = [
        e["action"]
        for e in admin.get(f"{base}/audit", params={"object_id": f["id"]}).json()["items"]
    ]
    assert {
        "finding.created",
        "finding.review.submit",
        "finding.review.approve",
        "finding.updated",
        "link.created",
        "link.deleted",
    } <= set(actions)


@requires_db
def test_hypothesis_converts_to_an_inferred_draft_finding(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    analyst = member(api, admin, ws, "analyst")
    lead = member(api, admin, ws, "lead_analyst")
    asset = admin.post(f"{base}/assets", json={"name": "dc01", "asset_type": "server"}).json()[
        "asset"
    ]["id"]

    r = analyst.post(
        f"{base}/hypotheses",
        json={"statement": "The actor used dc01 for DCSync", "techniques": ["T1003.006"]},
    )
    assert r.status_code == 201, r.text
    h = r.json()
    assert h["status"] == "open"
    link = {
        "source_type": "hypothesis",
        "source_id": h["id"],
        "target_type": "asset",
        "target_id": asset,
        "role": "related",
    }
    assert analyst.post(f"{base}/links", json=link).status_code == 201
    bad = {**link, "target_id": h["id"], "target_type": "hypothesis"}
    assert analyst.post(f"{base}/links", json=bad).status_code == 422

    conv = f"{base}/hypotheses/{h['id']}/convert"
    assert analyst.post(conv).status_code == 403
    r = lead.post(conv)
    assert r.status_code == 200, r.text
    f = r.json()
    assert f["verification"] == "inferred" and f["review_status"] == "draft"
    assert f["techniques"] == ["T1003.006"]
    kinds = {(lk["target_type"], lk["role"]) for lk in f["links"]}
    assert ("asset", "affected") in kinds and ("hypothesis", "related") in kinds
    assert lead.post(conv).status_code == 409
    after = analyst.get(f"{base}/hypotheses/{h['id']}").json()
    assert after["status"] == "converted" and after["converted_finding_id"] == f["id"]

    refs = analyst.get(f"{base}/links", params={"target_type": "asset", "target_id": asset}).json()
    assert {r["source_type"] for r in refs} == {"finding", "hypothesis"}


@requires_db
def test_indicators_import_match_and_export(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    analyst = member(api, admin, ws, "analyst")
    _evidence(admin, base)

    r = analyst.post(f"{base}/indicators", json={"type": "ipv4", "value": "203[.]0[.]113[.]9"})
    assert r.status_code == 201, r.text
    ip = r.json()
    assert ip["value"] == "203.0.113.9" and ip["matchable"]
    assert (
        analyst.post(
            f"{base}/indicators", json={"type": "ipv4", "value": "203.0.113.9"}
        ).status_code
        == 409
    )
    assert (
        analyst.post(f"{base}/indicators", json={"type": "ipv4", "value": "nope"}).status_code
        == 422
    )

    m = analyst.get(f"{base}/indicators/{ip['id']}/matches").json()
    assert m["total"] == 1 and m["items"][0]["record_type"] == "connection"

    csv_text = (
        "type,value,disposition,description\n"
        "domain,Bad[.]Example,malicious,from report\n"
        "ipv4,203.0.113.9,,dup of existing\n"
        "sha1,xyz,,\n"
        "colour,blue,,\n"
        "domain,bad.example,,dup in file\n"
        "ipv4,=1+1,,\n"
    )
    dry = analyst.post(f"{base}/indicators/import", json={"text": csv_text, "source": "TI feed"})
    assert dry.status_code == 200, dry.text
    d = dry.json()
    assert d["dry_run"] and d["created"] == 0 and d["existing"] == 2 and d["errors"] == 3
    assert len(analyst.get(f"{base}/indicators").json()) == 1

    real = analyst.post(
        f"{base}/indicators/import", json={"text": csv_text, "source": "TI feed", "dry_run": False}
    ).json()
    assert real["created"] == 1
    items = analyst.get(f"{base}/indicators").json()
    dom = next(i for i in items if i["type"] == "domain")
    assert dom["value"] == "bad.example" and dom["source"] == "TI feed"

    # Spreadsheet formulas in exported cells are neutralized.
    analyst.patch(
        f"{base}/indicators/{dom['id']}",
        json={"version": dom["version"], "description": "=HYPERLINK(1)"},
    )
    out = analyst.get(f"{base}/indicators.csv")
    assert out.status_code == 200 and "'=HYPERLINK(1)" in out.text

    sweep = {s["indicator_id"]: s["total"] for s in analyst.get(f"{base}/indicator-sweep").json()}
    assert sweep[ip["id"]] == 1 and sweep[dom["id"]] == 0

    actions = {e["action"] for e in admin.get(f"{base}/audit").json()["items"]}
    assert {"indicator.created", "indicator.imported", "indicator.updated"} <= actions


@requires_db
def test_investigation_records_are_isolated_between_workspaces(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    f = admin.post(f"{base}/findings", json={"title": "mine"}).json()
    h = admin.post(f"{base}/hypotheses", json={"statement": "mine"}).json()
    i = admin.post(f"{base}/indicators", json={"type": "domain", "value": "a.example"}).json()

    outsider = Client(api, *make_user())
    assert outsider.get(f"{base}/findings").status_code == 404
    assert outsider.get(f"{base}/indicators").status_code == 404
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    ob = f"/api/v1/workspaces/{other}"
    assert admin.get(f"{ob}/findings/{f['id']}").status_code == 404
    assert admin.get(f"{ob}/hypotheses/{h['id']}").status_code == 404
    assert admin.get(f"{ob}/indicators/{i['id']}/matches").status_code == 404
    assert admin.get(f"{ob}/findings").json() == []
    own = admin.post(f"{ob}/findings", json={"title": "theirs"}).json()
    # Linking across workspaces is refused: the target is unknown in this workspace.
    cross = {
        "source_type": "finding",
        "source_id": own["id"],
        "target_type": "indicator",
        "target_id": i["id"],
        "role": "related",
    }
    assert admin.post(f"{ob}/links", json=cross).status_code == 422
    assert admin.post(f"{ob}/links", json={**cross, "source_id": f["id"]}).status_code == 404
