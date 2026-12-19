import json
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db

pytestmark = requires_db


def _ref(ext: str) -> list[dict[str, str]]:
    return [{"source_name": "mitre-attack", "external_id": ext, "url": "https://example.test"}]


def _technique(ext: str, name: str, tactics: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{ext}",
        "name": name,
        "external_references": _ref(ext),
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics
        ],
        "x_mitre_platforms": ["Windows", "<script>"],
        **extra,
    }


def bundle() -> dict[str, Any]:
    tactics = [
        ("TA0008", "Lateral Movement", "lateral-movement"),
        ("TA0006", "Credential Access", "credential-access"),
    ]
    objects: list[dict[str, Any]] = [
        {"type": "x-mitre-collection", "name": "Enterprise ATT&CK", "x_mitre_version": "99.0"},
        {
            "type": "x-mitre-matrix",
            "tactic_refs": ["x-mitre-tactic--TA0006", "x-mitre-tactic--TA0008"],
        },
    ]
    for ext, name, short in tactics:
        objects.append(
            {
                "type": "x-mitre-tactic",
                "id": f"x-mitre-tactic--{ext}",
                "name": name,
                "x_mitre_shortname": short,
                "external_references": _ref(ext),
            }
        )
    objects += [
        _technique("T1021", "Remote Services", ["lateral-movement"]),
        _technique("T1021.001", "Remote Desktop Protocol", ["lateral-movement"]),
        _technique("T1021.002", "SMB/Windows Admin Shares", ["lateral-movement"]),
        _technique("T1003", "OS Credential Dumping", ["credential-access"]),
        _technique("T1003.006", "DCSync", ["credential-access"]),
        _technique("T9999", "Gone", ["credential-access"], revoked=True),
        _technique("T1003.999", "<b>Bad</b>", ["not a tactic!"]),
        {"type": "attack-pattern", "name": "no id"},
        {"type": "malware", "name": "ignored"},
    ]
    return {"type": "bundle", "id": "bundle--1", "objects": objects}


@pytest.fixture
def attack_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, admin: Client) -> Path:
    from cartographer.core.settings import get_settings

    folder = tmp_path / "reference"
    folder.mkdir()
    (folder / "enterprise-attack.json").write_text(json.dumps(bundle()), encoding="utf-8")
    (folder / "broken.json").write_text("{not json", encoding="utf-8")
    (folder / "other.json").write_text(json.dumps({"objects": [{"type": "malware"}]}))
    (folder / "link.json").symlink_to(folder / "enterprise-attack.json")
    monkeypatch.setattr(get_settings(), "reference_dir", str(folder))
    # Reference data is instance-wide: start each test with none loaded.
    for s in admin.get("/api/v1/admin/attack").json()["sets"]:
        admin.delete(f"/api/v1/admin/attack/{s['id']}")
    return folder


def test_parse_keeps_ids_and_names_only() -> None:
    from cartographer.core import attack

    b = attack.parse(json.dumps(bundle()))
    assert b.domain == "enterprise" and b.version == "99.0"
    assert [t["id"] for t in b.tactics] == ["TA0006", "TA0008"]
    ids = [t["id"] for t in b.techniques]
    assert "T9999" not in ids
    bad = next(t for t in b.techniques if t["id"] == "T1003.999")
    assert bad["tactics"] == [] and bad["parent"] == "T1003"
    dcsync = next(t for t in b.techniques if t["id"] == "T1003.006")
    assert dcsync["platforms"] == ["Windows"]
    for broken in ["{", "[]", json.dumps({"objects": []})]:
        with pytest.raises(attack.ReferenceError):
            attack.parse(broken)


def test_load_and_admin_only(
    api: Any, admin: Client, workspace: dict[str, Any], attack_dir: Path, database_url: str
) -> None:
    lead = member(api, admin, workspace["id"], "lead_analyst")
    assert lead.get("/api/v1/admin/attack").status_code == 403
    assert (
        lead.post("/api/v1/admin/attack", json={"filename": "enterprise-attack.json"}).status_code
        == 403
    )

    o = admin.get("/api/v1/admin/attack").json()
    assert [f["name"] for f in o["files"]] == [
        "broken.json",
        "enterprise-attack.json",
        "other.json",
    ]
    for name in ["broken.json", "other.json", "link.json", "../x.json", "notes.txt"]:
        r = admin.post("/api/v1/admin/attack", json={"filename": name})
        assert r.status_code == 422, (name, r.text)

    r = admin.post("/api/v1/admin/attack", json={"filename": "enterprise-attack.json"})
    assert r.status_code == 201, r.text
    first = r.json()
    assert first["active"] and first["technique_count"] == 6 and first["tactic_count"] == 2
    second = admin.post("/api/v1/admin/attack", json={"filename": "enterprise-attack.json"}).json()
    sets = {s["id"]: s for s in admin.get("/api/v1/admin/attack").json()["sets"]}
    assert sets[second["id"]]["active"] and not sets[first["id"]]["active"]
    r = admin.patch(f"/api/v1/admin/attack/{first['id']}", json={"active": True})
    assert r.json()["active"]
    sets = {s["id"]: s for s in admin.get("/api/v1/admin/attack").json()["sets"]}
    assert not sets[second["id"]]["active"]

    from sqlalchemy import create_engine, text

    engine = create_engine(database_url.replace("postgresql://", "postgresql+psycopg://", 1))
    with engine.connect() as conn:
        actions = list(
            conn.execute(
                text(
                    "SELECT action FROM audit_events WHERE object_type = 'attack_set' "
                    "AND object_id = :id"
                ),
                {"id": first["id"]},
            ).scalars()
        )
    engine.dispose()
    assert sorted(actions) == ["attack.loaded", "attack.updated", "attack.updated"]


def test_matrix_builtin_then_loaded(
    api: Any, admin: Client, workspace: dict[str, Any], attack_dir: Path
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    reviewer = member(api, admin, ws, "reviewer")
    admin.post(
        f"{base}/findings",
        json={"title": "DCSync from ws-07", "techniques": ["T1003.006", "T1234"]},
    )
    admin.post(f"{base}/hypotheses", json={"statement": "SMB spread", "techniques": ["T1021.002"]})

    m = reviewer.get(f"{base}/attack/matrix").json()
    assert m["source"] == "builtin" and m["domain"] == "enterprise"
    cells = {c["technique"]: c for c in m["cells"]}
    assert cells["T1003.006"]["findings"][0]["title"] == "DCSync from ws-07"
    assert cells["T1003.006"]["coverage"] is not None  # a built-in rule looks for DCSync
    assert "T1234" in m["unmatched"]
    assert reviewer.get(f"{base}/attack/matrix", params={"domain": "ics"}).status_code == 404

    admin.post("/api/v1/admin/attack", json={"filename": "enterprise-attack.json"})
    m = reviewer.get(f"{base}/attack/matrix").json()
    assert m["source"] == "loaded" and m["version"] == "99.0"
    assert [t["name"] for t in m["tactics"]] == ["Credential Access", "Lateral Movement"]
    lateral = next(t for t in m["tactics"] if t["shortname"] == "lateral-movement")
    assert lateral["techniques"] == ["T1021"]  # sub-techniques sit under their parent
    cells = {c["technique"]: c for c in m["cells"]}
    assert cells["T1021.002"]["hypotheses"][0]["title"] == "SMB spread"
    # Rules that use techniques missing from this small bundle are reported, not dropped.
    assert "T1234" in m["unmatched"] and "T1059.001" in m["unmatched"]

    # Another workspace sees none of these citations; an outsider gets nothing.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    om = admin.get(f"/api/v1/workspaces/{other['id']}/attack/matrix").json()
    assert all(not c["findings"] and not c["hypotheses"] for c in om["cells"])
    stranger = member(api, admin, other["id"], "reviewer")
    assert stranger.get(f"{base}/attack/matrix").status_code in (403, 404)


def test_navigator_layers(admin: Client, workspace: dict[str, Any], attack_dir: Path) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    admin.post("/api/v1/admin/attack", json={"filename": "enterprise-attack.json"})
    admin.post(f"{base}/findings", json={"title": "x", "techniques": ["T1003.006"]})
    r = admin.get(f"{base}/attack/navigator", params={"layer": "coverage"})
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    layer = r.json()
    assert layer["versions"]["layer"] == "4.5" and layer["domain"] == "enterprise-attack"
    assert layer["versions"]["attack"] == "99.0"
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert "T1003.006" in ids and all(t["color"] for t in layer["techniques"])
    act = admin.get(f"{base}/attack/navigator", params={"layer": "activity"}).json()
    dc = next(t for t in act["techniques"] if t["techniqueID"] == "T1003.006")
    assert dc["score"] >= 1 and "1 findings" in dc["comment"]
    assert admin.get(f"{base}/attack/navigator", params={"layer": "bogus"}).status_code == 422


def test_window_in_days(admin: Client, workspace: dict[str, Any], attack_dir: Path) -> None:
    from datetime import datetime

    base = f"/api/v1/workspaces/{workspace['id']}/attack/matrix"
    m = admin.get(base, params={"days": 30}).json()
    span = datetime.fromisoformat(m["end"]) - datetime.fromisoformat(m["start"])
    assert span.days == 30
    assert admin.get(base, params={"days": 93}).status_code == 422
