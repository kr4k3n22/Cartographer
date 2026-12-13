from pathlib import Path
from typing import Any

from conftest import Client, member, requires_db

pytestmark = requires_db

NMAP = (Path(__file__).parent / "fixtures" / "nmap_small.xml").read_bytes()


def _asset(admin: Client, base: str, name: str, asset_type: str, **extra: Any) -> dict[str, Any]:
    idents = [{"kind": k, "value": v} for k, v in extra.pop("idents", [])]
    r = admin.post(
        f"{base}/assets",
        json={"name": name, "asset_type": asset_type, "identifiers": idents, **extra},
    )
    assert r.status_code == 201, r.text
    return dict(r.json()["asset"])


def _pair(cands: list[dict[str, Any]], x: str, y: str) -> dict[str, Any] | None:
    for c in cands:
        if {c["asset_a"]["id"], c["asset_b"]["id"]} == {x, y}:
            return c
    return None


def test_candidates_weigh_evidence_and_ip_alone_stays_low(
    admin: Client, workspace: dict[str, Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    a = _asset(
        admin, base, "plc-01", "plc", idents=[("mac", "00:11:22:33:44:55"), ("ipv4", "10.0.0.5")]
    )
    b = _asset(admin, base, "PLC 1 (inventory)", "plc", idents=[("mac", "00:11:22:33:44:55")])
    c = _asset(admin, base, "printer", "printer", idents=[("ipv4", "10.0.0.9")])
    d = _asset(admin, base, "laptop", "workstation", idents=[("ipv4", "10.0.0.9")])
    e = _asset(
        admin, base, "hmi", "hmi", idents=[("hostname", "hmi-a"), ("mac", "aa:aa:aa:00:00:01")]
    )
    f = _asset(
        admin,
        base,
        "hmi spare",
        "hmi",
        idents=[("hostname", "hmi-a"), ("mac", "aa:aa:aa:00:00:02")],
    )

    r = admin.get(f"{base}/resolution/candidates")
    assert r.status_code == 200, r.text
    cands = r.json()
    strong = _pair(cands, a["id"], b["id"])
    assert strong and strong["confidence"] == "high" and not strong["ip_only"]
    assert strong["supporting"][0]["kind"] == "mac"
    assert strong["supporting"][0]["sources"] == ["analyst assertion"]
    ip = _pair(cands, c["id"], d["id"])
    assert ip and ip["confidence"] == "low" and ip["ip_only"]
    assert any(x["kind"] == "asset_type" for x in ip["conflicting"])
    assert "Only an IP address" in ip["rationale"]
    hmi = _pair(cands, e["id"], f["id"])
    assert hmi and hmi["confidence"] == "low"
    assert [x["kind"] for x in hmi["conflicting"]] == ["mac"]
    assert cands[0] == strong  # strongest first

    # Listing proposes; nothing is merged.
    assert admin.get(f"{base}/assets").json()["total"] == 6
    no_ip = admin.get(f"{base}/resolution/candidates", params={"include_ip_only": False}).json()
    assert _pair(no_ip, c["id"], d["id"]) is None

    # "Not the same" hides the pair until the decision is removed.
    r = admin.post(
        f"{base}/resolution/decisions",
        json={"asset_a_id": d["id"], "asset_b_id": c["id"], "reason": "DHCP lease reused"},
    )
    assert r.status_code == 201, r.text
    decision = r.json()
    assert decision["asset_a_id"] == min(c["id"], d["id"])
    again = admin.post(
        f"{base}/resolution/decisions", json={"asset_a_id": c["id"], "asset_b_id": d["id"]}
    )
    assert again.status_code == 409
    assert _pair(admin.get(f"{base}/resolution/candidates").json(), c["id"], d["id"]) is None
    shown = admin.get(f"{base}/resolution/candidates", params={"include_dismissed": True}).json()
    dismissed = _pair(shown, c["id"], d["id"])
    assert dismissed and dismissed["decision"]["reason"] == "DHCP lease reused"
    cmp = admin.get(f"{base}/resolution/compare", params={"a": c["id"], "b": d["id"]}).json()
    assert cmp["decision"]["id"] == decision["id"]
    assert admin.delete(f"{base}/resolution/decisions/{decision['id']}").status_code == 204
    assert _pair(admin.get(f"{base}/resolution/candidates").json(), c["id"], d["id"])

    scoped = admin.get(f"{base}/resolution/candidates", params={"asset_id": e["id"]}).json()
    assert len(scoped) == 1 and _pair(scoped, e["id"], f["id"])
    actions = {x["action"] for x in admin.get(f"{base}/audit").json()["items"]}
    assert {"resolution.not_same", "resolution.not_same_removed"} <= actions


def test_merge_moves_everything_and_undo_restores_it(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    s1 = admin.post(f"{base}/segments", json={"kind": "subnet", "name": "Cell 1"}).json()
    s2 = admin.post(f"{base}/segments", json={"kind": "subnet", "name": "Cell 2"}).json()
    src = _asset(
        admin,
        base,
        "gw (scan)",
        "router",
        tags=["seen-in-scan", "shared"],
        segment_ids=[s1["id"]],
        idents=[("mac", "00:00:5e:00:53:01"), ("ipv4", "192.0.2.1")],
    )
    tgt = _asset(
        admin,
        base,
        "core-gw",
        "router",
        tags=["shared"],
        segment_ids=[s2["id"]],
        idents=[("mac", "00:00:5e:00:53:01")],
    )
    other = _asset(admin, base, "historian", "server")
    rel_out = admin.post(
        f"{base}/relationships",
        json={"source_asset_id": src["id"], "target_asset_id": other["id"], "rel_type": "routes"},
    ).json()
    rel_between = admin.post(
        f"{base}/relationships",
        json={"source_asset_id": tgt["id"], "target_asset_id": src["id"], "rel_type": "peer"},
    ).json()
    m1 = admin.post(f"{base}/maps", json={"name": "Both"}).json()
    m2 = admin.post(f"{base}/maps", json={"name": "Source only"}).json()
    admin.put(
        f"{base}/maps/{m1['id']}/layout",
        json={
            "upsert": [
                {"asset_id": src["id"], "x": 1, "y": 1},
                {"asset_id": tgt["id"], "x": 50, "y": 50},
            ]
        },
    )
    admin.put(
        f"{base}/maps/{m2['id']}/layout", json={"upsert": [{"asset_id": src["id"], "x": 7, "y": 8}]}
    )
    # Link an imported observation to the source asset.
    admin.post(
        f"{base}/evidence",
        params={"filename": "scan.xml"},
        content=NMAP,
        headers={"Content-Type": "application/octet-stream"},
    )
    obs = next(
        o
        for o in admin.get(f"{base}/observations").json()["items"]
        if o["label"] == "gw.example.test"
    )
    r = admin.post(
        f"{base}/observations/{obs['id']}/review", json={"action": "link", "asset_id": src["id"]}
    )
    assert r.status_code == 200, r.text
    src_before = admin.get(f"{base}/assets/{src['id']}").json()

    assert (
        admin.post(
            f"{base}/resolution/merge",
            json={"source_asset_id": src["id"], "target_asset_id": tgt["id"], "reason": " "},
        ).status_code
        == 422
    )
    r = admin.post(
        f"{base}/resolution/merge",
        json={
            "source_asset_id": src["id"],
            "target_asset_id": tgt["id"],
            "reason": "Same MAC; scan copy of the core gateway",
        },
    )
    assert r.status_code == 201, r.text
    action = r.json()
    assert action["kind"] == "merge" and not action["source_exists"] and action["target_exists"]
    assert action["moved"]["identifiers"] == len(src_before["identifiers"])
    assert action["moved"]["relationships_removed"] == 1
    assert action["moved"]["map_positions_removed"] == 1
    assert action["moved"]["observations"] == 1

    assert admin.get(f"{base}/assets/{src['id']}").status_code == 404
    kept = admin.get(f"{base}/assets/{tgt['id']}").json()
    assert kept["name"] == "core-gw"  # target keeps its own attributes
    assert {s1["id"], s2["id"]} == set(kept["segment_ids"])
    assert kept["tags"] == ["shared", "seen-in-scan"]
    # Both MAC rows stay, each with its own source, so provenance is not lost.
    assert len([i for i in kept["identifiers"] if i["kind"] == "mac"]) == 2
    rels = admin.get(f"{base}/relationships").json()
    assert [(x["id"], x["source_asset_id"]) for x in rels["items"]] == [(rel_out["id"], tgt["id"])]
    nodes1 = admin.get(f"{base}/maps/{m1['id']}").json()["nodes"]
    assert [(n["asset_id"], n["x"]) for n in nodes1] == [(tgt["id"], 50)]
    nodes2 = admin.get(f"{base}/maps/{m2['id']}").json()["nodes"]
    assert [(n["asset_id"], n["x"]) for n in nodes2] == [(tgt["id"], 7)]
    history = admin.get(f"{base}/assets/{tgt['id']}/observations").json()
    assert [h["id"] for h in history] == [obs["id"]]
    assert all(s["asset_id"] == tgt["id"] for s in history[0]["services"])
    listed = admin.get(f"{base}/resolution/actions", params={"asset_id": src["id"]}).json()
    assert [x["id"] for x in listed] == [action["id"]]

    r = admin.post(f"{base}/resolution/actions/{action['id']}/undo")
    assert r.status_code == 200, r.text
    assert r.json()["not_restored"] == {}
    assert r.json()["action"]["undone_at"] and r.json()["action"]["source_exists"]
    restored = admin.get(f"{base}/assets/{src['id']}").json()
    for key in ("name", "asset_type", "tags", "segment_ids", "created_at", "description"):
        assert restored[key] == src_before[key], key
    assert sorted(i["id"] for i in restored["identifiers"]) == sorted(
        i["id"] for i in src_before["identifiers"]
    )
    kept = admin.get(f"{base}/assets/{tgt['id']}").json()
    assert kept["tags"] == ["shared"] and kept["segment_ids"] == [s2["id"]]
    assert len(kept["identifiers"]) == 1
    rels = {x["id"]: x for x in admin.get(f"{base}/relationships").json()["items"]}
    assert rels.keys() == {rel_out["id"], rel_between["id"]}
    assert rels[rel_out["id"]]["source_asset_id"] == src["id"]
    assert rels[rel_between["id"]]["target_asset_id"] == src["id"]
    nodes1 = admin.get(f"{base}/maps/{m1['id']}").json()["nodes"]
    assert {(n["asset_id"], n["x"]) for n in nodes1} == {(src["id"], 1), (tgt["id"], 50)}
    nodes2 = admin.get(f"{base}/maps/{m2['id']}").json()["nodes"]
    assert [n["asset_id"] for n in nodes2] == [src["id"]]
    assert [h["id"] for h in admin.get(f"{base}/assets/{src['id']}/observations").json()] == [
        obs["id"]
    ]
    assert admin.post(f"{base}/resolution/actions/{action['id']}/undo").status_code == 409

    audit = admin.get(f"{base}/audit", params={"object_id": src["id"]}).json()["items"]
    assert [e["action"] for e in audit[:2]] == ["asset.merge_undone", "asset.merged_away"]
    assert audit[1]["prior"]["name"] == "gw (scan)"


def test_undo_order_and_split(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    a = _asset(admin, base, "a", "server", idents=[("hostname", "alpha")])
    b = _asset(admin, base, "b", "server", idents=[("hostname", "alpha")])
    c = _asset(admin, base, "c", "server")

    def merge(src: dict[str, Any], tgt: dict[str, Any]) -> dict[str, Any]:
        r = admin.post(
            f"{base}/resolution/merge",
            json={"source_asset_id": src["id"], "target_asset_id": tgt["id"], "reason": "test"},
        )
        assert r.status_code == 201, r.text
        return dict(r.json())

    first, second = merge(a, b), merge(b, c)
    blocked = admin.post(f"{base}/resolution/actions/{first['id']}/undo")
    assert blocked.status_code == 409 and "Undo that first" in blocked.json()["detail"]
    assert admin.post(f"{base}/resolution/actions/{second['id']}/undo").status_code == 200
    assert admin.post(f"{base}/resolution/actions/{first['id']}/undo").status_code == 200
    assert admin.get(f"{base}/assets").json()["total"] == 3

    # Split: move one identifier and nothing else onto a new asset.
    two = _asset(
        admin, base, "two-in-one", "server", idents=[("hostname", "left"), ("hostname", "right")]
    )
    right = next(i for i in two["identifiers"] if i["value"] == "right")
    empty = admin.post(f"{base}/assets/{two['id']}/split", json={"name": "x", "reason": "r"})
    assert empty.status_code == 422
    foreign = admin.post(
        f"{base}/assets/{two['id']}/split",
        json={"name": "x", "reason": "r", "identifier_ids": [a["identifiers"][0]["id"]]},
    )
    assert foreign.status_code == 422
    r = admin.post(
        f"{base}/assets/{two['id']}/split",
        json={"name": "right box", "reason": "Two hosts", "identifier_ids": [right["id"]]},
    )
    assert r.status_code == 201, r.text
    split = r.json()
    new_id = split["target_asset_id"]
    new = admin.get(f"{base}/assets/{new_id}").json()
    assert [i["id"] for i in new["identifiers"]] == [right["id"]]
    assert new["asset_type"] == "server" and new["source_kind"] == "analyst_assertion"
    assert len(admin.get(f"{base}/assets/{two['id']}").json()["identifiers"]) == 1

    assert admin.post(f"{base}/resolution/actions/{split['id']}/undo").status_code == 200
    assert admin.get(f"{base}/assets/{new_id}").status_code == 404
    assert len(admin.get(f"{base}/assets/{two['id']}").json()["identifiers"]) == 2

    # Once the new asset has its own data, undo refuses and points to merge instead.
    split = admin.post(
        f"{base}/assets/{two['id']}/split",
        json={"name": "right box", "reason": "Two hosts", "identifier_ids": [right["id"]]},
    ).json()
    admin.post(
        f"{base}/assets/{split['target_asset_id']}/identifiers",
        json={"kind": "ipv4", "value": "10.1.1.1"},
    )
    r = admin.post(f"{base}/resolution/actions/{split['id']}/undo")
    assert r.status_code == 409 and "Merge it into" in r.json()["detail"]


def test_resolution_is_workspace_scoped_and_role_checked(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    a = _asset(admin, base, "dup", "server", idents=[("mac", "02:00:00:00:00:01")])
    b = _asset(admin, base, "dup", "server", idents=[("mac", "02:00:00:00:00:01")])
    assert len(admin.get(f"{base}/resolution/candidates").json()) == 1

    other = admin.post("/api/v1/workspaces", json={"name": "Elsewhere"}).json()
    obase = f"/api/v1/workspaces/{other['id']}"
    x = _asset(admin, obase, "dup", "server", idents=[("mac", "02:00:00:00:00:01")])
    # The same MAC in another workspace is not a candidate in either.
    assert admin.get(f"{obase}/resolution/candidates").json() == []
    cross = admin.post(
        f"{obase}/resolution/merge",
        json={"source_asset_id": a["id"], "target_asset_id": x["id"], "reason": "no"},
    )
    assert cross.status_code == 404
    cross = admin.post(
        f"{obase}/resolution/decisions", json={"asset_a_id": a["id"], "asset_b_id": x["id"]}
    )
    assert cross.status_code == 404

    reviewer = member(api, admin, ws, "reviewer")
    assert reviewer.get(f"{base}/resolution/candidates").status_code == 200
    denied = reviewer.post(
        f"{base}/resolution/merge",
        json={"source_asset_id": a["id"], "target_asset_id": b["id"], "reason": "x"},
    )
    assert denied.status_code == 403
    assert (
        reviewer.post(
            f"{base}/assets/{a['id']}/split", json={"name": "n", "reason": "r"}
        ).status_code
        == 403
    )

    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(f"{base}/resolution/candidates").status_code == 404
    assert outsider.get(f"{base}/resolution/actions").status_code == 404
    action = admin.post(
        f"{base}/resolution/merge",
        json={"source_asset_id": a["id"], "target_asset_id": b["id"], "reason": "same"},
    ).json()
    assert outsider.post(f"{obase}/resolution/actions/{action['id']}/undo").status_code == 404
    assert admin.get(f"{obase}/resolution/actions").json() == []
    self_merge = admin.post(
        f"{base}/resolution/merge",
        json={"source_asset_id": b["id"], "target_asset_id": b["id"], "reason": "x"},
    )
    assert self_merge.status_code == 422
