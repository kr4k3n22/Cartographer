import json
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import baseline_worker  # noqa: F401  (fixture)
from test_evidence import upload
from test_graph import _setup

from cartographer.core import identity

pytestmark = requires_db

DOMAIN = "S-1-5-21-1000"
ALICE, BOB, HELPDESK, ADMINS = (f"{DOMAIN}-{n}" for n in (1104, 1105, 2001, 512))
WS07, FS01, DC01 = (f"{DOMAIN}-{n}" for n in (3001, 3002, 3003))


def _file(kind: str, data: list[dict[str, Any]], version: int = 6) -> bytes:
    return json.dumps(
        {"data": data, "meta": {"type": kind, "count": len(data), "version": version}}
    ).encode()


USERS = _file(
    "users",
    [
        {
            "ObjectIdentifier": ALICE,
            "Properties": {
                "name": "ALICE@CORP.TEST",
                "domain": "CORP.TEST",
                "samaccountname": "alice",
                "enabled": True,
            },
        },
        {
            "ObjectIdentifier": BOB,
            "Properties": {
                "name": "BOB@CORP.TEST",
                "domain": "CORP.TEST",
                "samaccountname": "bob",
                "enabled": False,
                "admincount": True,
            },
        },
        {"ObjectIdentifier": "", "Properties": {"name": "no sid"}},
    ],
)
GROUPS = _file(
    "groups",
    [
        {
            "ObjectIdentifier": HELPDESK,
            "Properties": {"name": "HELPDESK@CORP.TEST"},
            "Members": [{"ObjectIdentifier": ALICE, "ObjectType": "User"}],
        },
        {
            "ObjectIdentifier": ADMINS,
            "Properties": {"name": "DOMAIN ADMINS@CORP.TEST"},
            "Members": [{"ObjectIdentifier": HELPDESK, "ObjectType": "Group"}],
        },
    ],
)
# Version 4 shape: plain lists with MemberId.
COMPUTERS = _file(
    "computers",
    [
        {
            "ObjectIdentifier": WS07,
            "Properties": {"name": "WS-07.CORP.TEST"},
            "LocalAdmins": [{"MemberId": BOB, "MemberType": "User"}],
            "Sessions": [{"UserId": ALICE, "ComputerId": WS07}],
        },
        {
            "ObjectIdentifier": FS01,
            "Properties": {"name": "FS01.CORP.TEST"},
            "LocalAdmins": {
                "Results": [{"ObjectIdentifier": ADMINS, "ObjectType": "Group"}],
                "Collected": True,
            },
            "RemoteDesktopUsers": {
                "Results": [{"ObjectIdentifier": ALICE, "ObjectType": "User"}],
                "Collected": True,
            },
        },
        {"ObjectIdentifier": DC01, "Properties": {"name": "DC01.CORP.TEST"}},
    ],
    version=4,
)


def test_split_name() -> None:
    assert identity.split_name("CORP\\Alice") == ("alice", "corp", "netbios")
    assert identity.split_name("alice@CORP.TEST") == ("alice", "corp", "dns")
    assert identity.split_name("alice/CORP.TEST") == ("alice", "corp", "dns")
    assert identity.split_name("WS-07$@CORP.TEST") is None
    assert identity.split_name("NT AUTHORITY\\SYSTEM") is None
    assert identity.split_name("krbtgt/CORP.TEST") is None


def test_identity_view_keeps_observed_and_potential_apart(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    asset = _setup(admin, ws)
    fs = admin.post(
        f"{base}/assets",
        json={
            "name": "File server",
            "asset_type": "server",
            "identifiers": [{"kind": "hostname", "value": "fs01"}],
        },
    ).json()["asset"]
    for name, data in (
        ("users.json", USERS),
        ("groups.json", GROUPS),
        ("computers.json", COMPUTERS),
    ):
        r = upload(admin, ws, data, name)
        assert r.status_code == 201, r.text
        assert r.json()["evidence"]["detected_format"] == "bloodhound"
    jobs = admin.get(f"{base}/evidence").json()
    bh = [e["latest_job"] for e in jobs if e["detected_format"] == "bloodhound"]
    assert all(j["status"] == "succeeded" for j in bh), bh
    stats = {j["stats"]["bloodhound_type"]: j["stats"] for j in bh}
    assert stats["users"]["identities"] == 2 and stats["computers"]["AdminTo"] == 2
    assert any("skipped" in w for j in bh for w in j["warnings"])

    reader = member(api, admin, ws, "reviewer")
    view = reader.get(f"{base}/identities", params={"days": 92}).json()
    assert view["directory"]["users"] == 2 and view["directory"]["computers"] == 3
    people = {i["key"]: i for i in view["identities"]}
    alice = people["corp\\alice"]
    # Sysmon, Kerberos and BloodHound names joined, and the join is marked inferred.
    sources = {s for n in alice["names"] for s in n["sources"]}
    assert sources == {"sysmon", "kerberos", "bloodhound"}
    assert alice["join"] == "inferred" and alice["notes"]
    assert alice["groups"] == ["DOMAIN ADMINS@CORP.TEST", "HELPDESK@CORP.TEST"]
    hosts = {h["asset_name"] or h["host"]: h for h in alice["hosts"]}

    laptop = hosts[asset["name"]]
    kinds = {(a["kind"], a["basis"]) for a in laptop["access"]}
    assert ("ran_processes", "observed") in kinds and ("kerberos_from", "observed") in kinds
    assert ("session", "observed") in kinds
    assert laptop["observed"] and not laptop["potential"]
    assert all(a["evidence_ids"] for a in laptop["access"])

    server = hosts[fs["name"]]
    rights = {(a["kind"], a["via"]) for a in server["access"] if a["basis"] == "potential"}
    assert rights == {
        ("CanRDP", ""),
        ("AdminTo", "DOMAIN ADMINS@CORP.TEST (member through HELPDESK@CORP.TEST)"),
    }
    assert any(
        a["kind"] == "kerberos_service" and a["basis"] == "observed" for a in server["access"]
    )

    bob = people["corp\\bob"]
    assert bob["enabled"] is False and bob["admin_count"] is True
    bob_hosts = {h["asset_name"] or h["host"]: h for h in bob["hosts"]}
    assert bob_hosts[asset["name"]]["potential"]
    assert "ws-07$" not in json.dumps(view).lower()

    # Re-importing a file does not double the rows.
    upload(admin, ws, COMPUTERS + b" ", "computers-again.json")
    again = reader.get(f"{base}/identities", params={"days": 92}).json()
    alice2 = next(i for i in again["identities"] if i["key"] == "corp\\alice")
    server2 = next(h for h in alice2["hosts"] if h["asset_name"] == fs["name"])
    assert len([a for a in server2["access"] if a["basis"] == "potential"]) == 2

    # Isolation.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    empty = admin.get(f"/api/v1/workspaces/{other['id']}/identities").json()
    assert empty["identities"] == [] and empty["directory"]["objects"] == 0


def test_bloodhound_refuses_other_files(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    data = _file("gpos", [{"ObjectIdentifier": "x", "Properties": {"name": "p"}}])
    r = upload(admin, ws, data, "gpos.json")
    assert r.status_code == 201 and r.json()["evidence"]["detected_format"] == "bloodhound"
    job = admin.get(f"/api/v1/workspaces/{ws}/evidence").json()[0]["latest_job"]
    assert job["status"] == "failed" and "gpos" in job["error"]
