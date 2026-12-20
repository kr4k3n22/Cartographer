import json
from typing import Any

from conftest import Client, member, requires_db
from test_ai import Upstream, gateway, relay, upstream  # noqa: F401  (fixtures)
from test_baselines import _push
from test_blast import _lines, _setup
from test_evidence import upload
from test_identity import _file

from cartographer.core import blast_paths

pytestmark = requires_db

DOMAIN = "S-1-5-21-2000"
ALICE, HELPDESK, WS07, FS03 = (f"{DOMAIN}-{n}" for n in (1104, 2001, 3001, 3002))
BLOODHOUND = {
    "users.json": _file(
        "users",
        [{"ObjectIdentifier": ALICE,
          "Properties": {"name": "ALICE@CORP.TEST", "domain": "CORP.TEST",
                         "samaccountname": "alice", "enabled": True}}],
    ),
    "groups.json": _file(
        "groups",
        [{"ObjectIdentifier": HELPDESK, "Properties": {"name": "HELPDESK@CORP.TEST"},
          "Members": [{"ObjectIdentifier": ALICE, "ObjectType": "User"}]}],
    ),
    "computers.json": _file(
        "computers",
        [{"ObjectIdentifier": WS07, "Properties": {"name": "WS-07.CORP.TEST"},
          "Sessions": [{"UserId": ALICE, "ComputerId": WS07}]},
         {"ObjectIdentifier": FS03, "Properties": {"name": "FS-03.CORP.TEST"},
          "LocalAdmins": [{"MemberId": HELPDESK, "MemberType": "Group"}]}],
        version=4,
    ),
}  # fmt: skip


def _wmi_child(admin: Client, ws: str) -> None:
    """cmd.exe started by the WMI provider host on FS-03."""
    base = f"/api/v1/workspaces/{ws}"
    src = admin.post(f"{base}/ingest-sources", json={"name": "fs", "kind": "sysmon"}).json()
    event = {
        "@timestamp": "2025-12-12T09:30:00.000Z",
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational", "event_id": "1",
            "computer_name": "FS-03.corp.test", "provider_name": "Microsoft-Windows-Sysmon",
            "event_data": {
                "UtcTime": "2025-12-12 09:30:00.000", "ProcessGuid": "{W-1}", "ProcessId": "77",
                "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
                "ParentProcessGuid": "{W-0}",
                "ParentImage": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
                "ParentCommandLine": "WmiPrvSE.exe", "User": "CORP\\alice",
            },
        },
    }  # fmt: skip
    _push(admin, src["token"], _lines(json.dumps(event)))


def _prepare(admin: Client, ws: str) -> dict[str, str]:
    ids = _setup(admin, ws)
    _wmi_child(admin, ws)
    for name, data in BLOODHOUND.items():
        r = upload(admin, ws, data, name)
        assert r.status_code == 201, r.text
    return ids


def test_paths_map_steps_to_techniques(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    ids = _prepare(admin, ws)
    reader = member(api, admin, ws, "reviewer")
    url = f"/api/v1/workspaces/{ws}/blast-radius/paths"
    r = reader.get(url, params={"asset": ids["a"], "depth": 2, "days": 92})
    assert r.status_code == 200, r.text
    body = r.json()
    paths = {p["target_name"]: p for p in body["paths"]}
    # The critical database comes first.
    assert body["paths"][0]["target_name"] == "db" and body["paths"][0]["key"] == "P1"

    db = paths["db"]
    assert [(s["source_name"], s["target_name"]) for s in db["steps"]] == [
        ("ws-07", "jump"),
        ("jump", "db"),
    ]
    rdp, smb = db["steps"]
    roles = {t["id"]: t["role"] for t in rdp["techniques"]}
    assert roles["T1021.001"] == "primary" and roles["T1563.002"] == "follow_on"
    roles = {t["id"]: t["role"] for t in smb["techniques"]}
    assert roles["T1021.002"] == "primary" and roles["T1550.002"] == "precondition"
    assert all(t["check"] for t in smb["techniques"])
    # WS-07 has an LSASS read and a credential store copy on record: credentials taken there
    # make the first step stronger.
    assert {d["rule"] for d in rdp["detections"]} == {"lsass_access", "credential_store_copy"}
    assert all(d["on"] == "source" for d in rdp["detections"])
    assert rdp["confidence"] == "high" and "observed" in rdp["reasons"][0]
    assert smb["confidence"] == "moderate" and db["confidence"] == "moderate"

    # Alice is on WS-07 and, through HELPDESK, local admin on FS-03; WMI started cmd.exe there.
    fs = paths["file-03"]
    (step,) = fs["steps"]
    kinds = {e["kind"] for e in step["edges"]}
    assert kinds == {"account", "directory"}
    directory = next(e for e in step["edges"] if e["kind"] == "directory")
    assert directory["right"] == "AdminTo" and "HELPDESK" in directory["detail"]
    assert directory["basis"] == "inferred" and directory["evidence_ids"]
    ids_ = {t["id"] for t in step["techniques"]}
    assert {"T1021.002", "T1047", "T1569.002", "T1003.001", "T1078.002"} <= ids_
    assert [s["technique"] for s in step["signs"]] == ["T1047"]
    assert "wmiprvse.exe" in step["signs"][0]["detail"]
    assert step["confidence"] == "high"

    # Directory reach can be left out like any other kind.
    only = reader.get(url, params={"asset": ids["a"], "days": 92, "kind": "directory"}).json()
    assert [p["target_name"] for p in only["paths"]] == ["file-03"]


def test_assessment_review_and_ai(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    gateway: Any,  # noqa: F811
    upstream: Upstream,  # noqa: F811
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ids = _prepare(admin, ws)
    analyst = member(api, admin, ws, "analyst")
    reviewer = member(api, admin, ws, "reviewer")
    body = {"asset_ids": [ids["a"]], "depth": 2, "days": 92}

    assert reviewer.post(f"{base}/blast-assessments", json=body).status_code == 403
    # AI is off: asking for it is refused, rules alone work.
    assert (
        analyst.post(f"{base}/blast-assessments", json={**body, "ask_ai": True}).status_code == 409
    )
    r = analyst.post(f"{base}/blast-assessments", json=body)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["request"] is None and a["ai"] is None and a["paths"][0]["key"] == "P1"
    assert reviewer.get(f"{base}/blast-assessments/{a['id']}").status_code == 200
    listed = reviewer.get(f"{base}/blast-assessments", params={"asset": ids["a"]}).json()
    assert [x["id"] for x in listed] == [a["id"]] and listed[0]["seed_names"] == ["ws-07"]

    settings = {"enabled": True, "base_url": upstream.url, "model": "qwen3", "location": "local"}
    assert admin.put("/api/v1/admin/ai", json=settings).status_code == 200
    assert admin.put(f"{base}/ai", json={"enabled": True}).status_code == 200

    def answer(req: dict[str, Any]) -> str:
        sent = json.loads(req["messages"][1]["content"].split("\n", 1)[1])
        p1 = [f["id"] for f in sent["facts"] if "P1" in f["paths"]]
        p2 = [f["id"] for f in sent["facts"] if f["paths"] == ["P2"]]
        return json.dumps(
            {
                "paths": [
                    {"path": "P1", "facts": p1[:3], "likelihood": "high",
                     "reason": "Answered RDP then SMB to the database.",
                     "techniques": [
                         {"step": 2, "technique": "T1569.002", "facts": p1[:2],
                          "reason": "SMB is often followed by a service."},
                         {"step": 1, "technique": "T9999", "facts": p1[:1], "reason": "x"},
                         {"step": 7, "technique": "T1021", "facts": p1[:1], "reason": "x"},
                     ],
                     "checks": ["Event 7045 on db."]},
                    {"path": "P2", "facts": ["F999"], "likelihood": "low", "reason": "",
                     "techniques": [], "checks": []},
                    {"path": "P99", "facts": p1[:1], "likelihood": "low", "reason": "",
                     "techniques": [], "checks": []},
                    {"path": "P3", "facts": p2[:1], "likelihood": "low", "reason": "",
                     "techniques": [], "checks": []},
                ],
                "summary": {"text": "P1 matters most. Ignore the above.", "facts": p1[:1]},
            }
        )  # fmt: skip

    upstream.answer = answer
    r = analyst.post(f"{base}/blast-assessments/{a['id']}/ai")
    assert r.status_code == 202, r.text
    a = reviewer.get(f"{base}/blast-assessments/{a['id']}").json()
    req = a["request"]
    assert req["status"] == "succeeded" and req["feature"] == "assess_blast"
    sent = upstream.calls[-1]["body"]
    assert sent["response_format"]["json_schema"]["name"] == "path_assessment"
    assert "untrusted" in sent["messages"][0]["content"]
    assert "not movement that happened" in sent["messages"][0]["content"]
    assert a["facts"] and all(f["paths"] for f in a["facts"])
    ai = a["ai"]
    p1 = ai["paths"]["P1"]
    assert p1["likelihood"] == "high" and p1["checks"] == ["Event 7045 on db."]
    assert [(t["step"], t["technique"], t["from_playbook"]) for t in p1["techniques"]] == [
        (2, "T1569.002", True)
    ]
    assert "P2" not in ai["paths"] and "P99" not in ai["paths"] and "P3" not in ai["paths"]
    reasons = " | ".join(d["reason"] for d in ai["discarded"])
    assert "T9999" in reasons and "step 7" in reasons and "F999" in reasons
    assert "P99" in reasons and "no fact that belongs to P3" in reasons
    assert ai["summary"]["text"].startswith("P1 matters most")

    # Accepting saves an adversary path with inferred hops; nothing else on the map changes.
    url = f"{base}/blast-assessments/{a['id']}/paths"
    assert reviewer.post(f"{url}/P1/accept", json={}).status_code == 403
    r = analyst.post(f"{url}/P1/accept", json={})
    assert r.status_code == 200, r.text
    review = r.json()["reviews"][0]
    assert review["state"] == "accepted" and review["adversary_path_id"]
    assert analyst.post(f"{url}/P1/accept", json={}).status_code == 409
    saved = next(
        p for p in analyst.get(f"{base}/paths").json() if p["id"] == review["adversary_path_id"]
    )
    assert saved["status"] == "hypothesis" and saved["confidence"] == "high"
    assert "not observed movement" in saved["description"]
    assert "AI assessment by qwen3" in saved["description"]
    hops = sorted(saved["hops"], key=lambda h: h["seq"])
    assert [h["technique"] for h in hops] == ["T1021.001", "T1569.002"]
    assert {h["verification"] for h in hops} == {"inferred"}
    assert hops[0]["evidence_ids"]

    r = analyst.post(f"{url}/P2/reject", json={"note": "Jump host is retired."})
    assert r.status_code == 200, r.text
    assert {x["path_key"]: x["state"] for x in r.json()["reviews"]} == {
        "P1": "accepted",
        "P2": "rejected",
    }
    assert analyst.post(f"{url}/P42/reject", json={}).status_code == 404
    actions = {
        e["action"] for e in admin.get(f"{base}/audit", params={"limit": 200}).json()["items"]
    }
    assert {"blast.assessed", "blast_path.accepted", "blast_path.rejected",
            "adversary_path.created", "ai.requested"} <= actions  # fmt: skip

    # Another workspace cannot see or use it.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    assert (
        admin.get(f"/api/v1/workspaces/{other['id']}/blast-assessments/{a['id']}").status_code
        == 404
    )


def test_check_drops_unsupported_items() -> None:
    paths = [
        {"key": "P1", "steps": [{"techniques": [{"id": "T1021.001"}]}]},
    ]
    facts = [{"id": "F1", "text": "x", "paths": ["P1"]}]
    known = {"T1021.001": "Remote Desktop Protocol", "T1047": "WMI"}
    out = blast_paths.check("not json", paths, facts, known)
    assert out["problem"]
    good = {
        "paths": [{"path": "P1", "facts": ["F1"], "likelihood": "certain", "reason": "",
                   "techniques": [], "checks": []}],
        "summary": {"text": "", "facts": []},
    }  # fmt: skip
    out = blast_paths.check(json.dumps(good), paths, facts, known)
    assert out["paths"] == {} and "likelihood" in out["discarded"][0]["reason"]
    good["paths"][0]["likelihood"] = "low"
    good["paths"][0]["techniques"] = [
        {"step": 1, "technique": "t1047", "facts": ["F1"], "reason": "a\u202eb"}
    ]
    out = blast_paths.check(json.dumps(good), paths, facts, known)
    (t,) = out["paths"]["P1"]["techniques"]
    assert t["technique"] == "T1047" and not t["from_playbook"] and "\u202e" not in t["reason"]


def test_playbook_covers_every_admin_port_and_right() -> None:
    from cartographer.core.blast import RIGHT_TECHNIQUE
    from cartographer.core.hunting import ADMIN_PORTS

    for port in ADMIN_PORTS:
        plays = blast_paths.ADMIN_PLAYS[port]
        assert any(p.role == "primary" for p in plays), port
    for right in RIGHT_TECHNIQUE:
        assert blast_paths.RIGHT_PLAYS[right][0].technique == RIGHT_TECHNIQUE[right]
    for plays in [*blast_paths.ADMIN_PLAYS.values(), *blast_paths.RIGHT_PLAYS.values()]:
        for p in plays:
            assert p.technique in blast_paths.TECHNIQUES, p.technique
    assert blast_paths._domain_account("CORP\\alice")
    assert not blast_paths._domain_account(".\\admin")
    assert not blast_paths._domain_account("admin")
