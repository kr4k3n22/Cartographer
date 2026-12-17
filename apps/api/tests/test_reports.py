"""Reports: build, Markdown escaping, STIX 2.1 export, audit and isolation."""

import json
from typing import Any

import stix2  # type: ignore[import-untyped]
from conftest import Client, make_user, member, requires_db

from cartographer.core import reports

pytestmark = requires_db


def _link(c: Client, base: str, finding: str, kind: str, target: str, role: str) -> None:
    r = c.post(
        f"{base}/links",
        json={
            "source_type": "finding",
            "source_id": finding,
            "target_type": kind,
            "target_id": target,
            "role": role,
        },
    )
    assert r.status_code == 201, r.text


def _setup(admin: Client, analyst: Client, base: str) -> dict[str, Any]:
    asset = admin.post(f"{base}/assets", json={"name": "fs01", "asset_type": "server"}).json()[
        "asset"
    ]["id"]
    hostile = analyst.post(
        f"{base}/findings",
        json={
            "title": "SMB <script>alert(1)</script> to fs01",
            "severity": "high",
            "summary": "See [link](http://x.example) and ![img](http://x.example/a.png)",
            "techniques": ["T1021.002"],
        },
    ).json()
    quiet = analyst.post(
        f"{base}/findings", json={"title": "Odd DNS volume", "severity": "low"}
    ).json()
    ip = analyst.post(f"{base}/indicators", json={"type": "ipv4", "value": "203.0.113.9"}).json()
    sha = analyst.post(f"{base}/indicators", json={"type": "sha256", "value": "ab" * 32}).json()
    mutex = analyst.post(f"{base}/indicators", json={"type": "mutex", "value": "Global\\x"}).json()
    _link(analyst, base, hostile["id"], "asset", asset, "affected")
    for i in (ip, sha, mutex):
        _link(analyst, base, hostile["id"], "indicator", i["id"], "related")
    return {"hostile": hostile, "quiet": quiet, "asset": asset}


def test_report_content_markdown_and_stix(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    analyst = member(api, admin, ws, "analyst")
    reviewer = member(api, admin, ws, "reviewer")
    s = _setup(admin, analyst, base)

    assert reviewer.post(f"{base}/reports", json={"title": "x"}).status_code == 403
    r = analyst.post(
        f"{base}/reports",
        json={
            "title": "Weekly <b>report</b>",
            "template": "technical",
            "summary": "Two findings.",
            "finding_ids": [s["hostile"]["id"]],
        },
    )
    assert r.status_code == 201, r.text
    rep = r.json()
    one = f"{base}/reports/{rep['id']}"

    c = reviewer.get(f"{one}/content").json()
    assert c["counts"]["findings"] == 1 and c["counts"]["assets"] == 1
    f = c["findings"][0]
    assert f["verification"] == "suspected"
    assert f["assets"][0]["name"] == "fs01"
    assert {i["type"] for i in f["indicators"]} == {"ipv4", "sha256", "mutex"}
    assert len(c["indicators"]) == 3
    assert c["techniques"][0]["id"] == "T1021.002"

    md = reviewer.get(f"{one}/export", params={"format": "markdown"})
    assert md.status_code == 200
    assert md.headers["content-type"].startswith("text/markdown")
    assert 'filename="Weekly-b-report-b.md"' in md.headers["content-disposition"]
    text = md.text
    assert "<script>" not in text and "&lt;script&gt;" in text
    assert "[link](" not in text and "\\[link\\]\\(" in text
    assert "![img]" not in text
    assert "verification **suspected**" in text
    assert "Odd DNS volume" not in text

    sx = reviewer.get(f"{one}/export", params={"format": "stix"})
    assert sx.status_code == 200
    bundle = sx.json()
    parsed = stix2.parse(json.dumps(bundle), allow_custom=False)
    kinds = [o.type for o in parsed.objects]
    assert kinds.count("indicator") == 2  # mutex has no STIX pattern
    assert {"identity", "attack-pattern", "note", "relationship", "report"} <= set(kinds)
    note = next(o for o in parsed.objects if o.type == "note")
    assert "verification:suspected" in note.labels
    # Same report exports with the same object ids.
    again = reviewer.get(f"{one}/export", params={"format": "stix"}).json()
    assert [o["id"] for o in again["objects"]] == [o["id"] for o in bundle["objects"]]

    events = admin.get(f"{base}/audit", params={"object_id": rep["id"]}).json()["items"]
    exports = [e for e in events if e["action"] == "report.exported"]
    assert len(exports) == 3
    stix_event = next(e for e in exports if (e.get("new") or {}).get("format") == "stix")
    assert any("mutex" in n for n in stix_event["new"]["notes"])
    assert "report.created" in {e["action"] for e in events}

    # Executive template with no selection covers every finding that is not disproven,
    # and leaves indicators out.
    ex = analyst.post(f"{base}/reports", json={"title": "Exec", "template": "executive"}).json()
    ce = reviewer.get(f"{base}/reports/{ex['id']}/content").json()
    assert ce["counts"]["findings"] == 2 and ce["indicators"] == []
    assert ce["findings"][0]["severity"] == "high"
    exec_md = reviewer.get(f"{base}/reports/{ex['id']}/export", params={"format": "markdown"})
    assert "203.0.113.9" not in exec_md.text

    # Edit with version check.
    p = analyst.patch(one, json={"version": 1, "title": "Renamed", "days": 7})
    assert p.status_code == 200 and p.json()["version"] == 2 and p.json()["days"] == 7
    assert analyst.patch(one, json={"version": 1, "title": "stale"}).status_code == 409
    assert analyst.delete(one).status_code == 204
    assert reviewer.get(one).status_code == 404


def test_reports_are_isolated(api: Any, admin: Client, workspace: dict[str, Any]) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    mine = admin.post(f"{base}/findings", json={"title": "mine"}).json()
    rep = admin.post(f"{base}/reports", json={"title": "R"}).json()

    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    ob = f"/api/v1/workspaces/{other}"
    assert admin.get(f"{ob}/reports/{rep['id']}").status_code == 404
    assert admin.get(f"{ob}/reports/{rep['id']}/content").status_code == 404
    assert (
        admin.get(f"{ob}/reports/{rep['id']}/export", params={"format": "stix"}).status_code == 404
    )
    bad = admin.post(f"{ob}/reports", json={"title": "x", "finding_ids": [mine["id"]]})
    assert bad.status_code == 422
    assert admin.get(f"{ob}/reports").json() == []

    outsider = Client(api, *make_user())
    assert outsider.get(f"{base}/reports").status_code == 404


def test_markdown_escape() -> None:
    assert reports.md("a *b* [c](d) <e> `f`") == ("a \\*b\\* \\[c\\]\\(d\\) &lt;e&gt; \\`f\\`")
