"""AI proposals for the map (ADR 0034): retrieval, answer checks, review and isolation."""
# ruff: noqa: E501 - long literal answers read better on one line

import json
import os
from pathlib import Path
from typing import Any

import homelab
from conftest import Client, member, requires_db
from test_ai import Upstream, gateway, relay, upstream  # noqa: F401 - fixtures
from test_baselines import _push

from cartographer.core import mapai


def _load(admin: Client, base: str) -> None:
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], homelab.build())


def _enable_ai(admin: Client, base: str, up: Upstream, **extra: Any) -> None:
    settings = {"enabled": True, "base_url": up.url, "model": "qwen3", "location": "local",
                **extra}  # fmt: skip
    assert admin.put("/api/v1/admin/ai", json=settings).status_code == 200
    assert admin.put(f"{base}/ai", json={"enabled": True}).status_code == 200


def _request(body: dict[str, Any]) -> dict[str, Any]:
    text = body["messages"][1]["content"]
    return dict(json.loads(text.split("\n", 1)[1]))


@requires_db
def test_homelab_pack(
    api: Any,
    admin: Client,
    auto_workspace: dict[str, Any],
    inline_worker: list[str],
    gateway: Any,  # noqa: F811
    upstream: Upstream,  # noqa: F811
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    _load(admin, base)
    _enable_ai(admin, base, upstream)
    sent: list[dict[str, Any]] = []

    def answer(body: dict[str, Any]) -> str:
        sent.append(body)
        return json.dumps({"segments": [], "assets": [], "groups": [], "relationships": []})

    upstream.answer = answer
    r = admin.post(f"{base}/ai/map-proposals", json={})
    assert r.status_code == 202, r.text
    run_id = r.json()["id"]
    # The 16-host LAN is split in two; only its first slice proposes the segment, and the
    # parts were sent one after another.
    assert [c["segments"] for c in r.json()["chunks"]] == [["S1"], [], ["S2"]]
    assert len(sent) == 3
    second = _request(sent[1])
    assert second["task"].startswith("Cover segments none")
    assert {"id": "S1", "kind": "segment", "name": "192.168.1.0/24", "context": True} in (
        second["entities"]
    )
    out = os.environ.get("CARTOGRAPHER_MAP_PACK_OUT")
    if out:
        _dump(admin, run_id, sent, Path(out))


def _dump(admin: Client, run_id: str, sent: list[dict[str, Any]], path: Path) -> None:
    """Write what the evaluation script needs: the requests, facts, chunks and which address
    each handle stands for."""
    import uuid

    from sqlalchemy import select

    from cartographer.core.db import new_session
    from cartographer.core.models import AiMapRun, AssetIdentifier, Segment

    with new_session(uuid.UUID(admin.user_id)) as db:
        run = db.get(AiMapRun, uuid.UUID(run_id))
        assert run is not None
        where: dict[str, str] = {}
        for h, rid in run.handles.items():
            if h.startswith("S"):
                seg = db.get(Segment, uuid.UUID(rid))
                where[h] = str(seg.cidr) if seg else ""
            else:
                ip = db.scalar(
                    select(AssetIdentifier.value).where(
                        AssetIdentifier.asset_id == uuid.UUID(rid),
                        AssetIdentifier.kind == "ipv4",
                    )
                )
                where[h] = ip or ""
        path.write_text(
            json.dumps(
                {
                    "facts": run.facts,
                    "chunks": run.chunks,
                    "where": where,
                    "requests": [
                        {"system": b["messages"][0]["content"], "user": b["messages"][1]["content"]}
                        for b in sent
                    ],
                    "schema": sent[0]["response_format"]["json_schema"]["schema"],
                },
                indent=1,
            )
        )


def _find(req: dict[str, Any], name: str) -> str:
    return next(e["id"] for e in req["entities"] if e["name"] == name)


def _fact(req: dict[str, Any], *needles: str) -> str:
    return next(f["id"] for f in req["facts"] if all(n in f["text"] for n in needles))


def _answer(body: dict[str, Any]) -> str:
    """What a model might say, good and bad, for the chunk holding the main LAN."""
    req = _request(body)
    names = {e["name"] for e in req["entities"]}
    if "pihole" not in names or "Cover segments S1" not in req["task"]:
        return json.dumps({"segments": [], "assets": [], "groups": [], "relationships": []})
    pihole, desktop, nas = (
        _find(req, "pihole"),
        _find(req, "desktop-4kq7z2m"),
        _find(req, "diskstation"),
    )
    plex, tv = _find(req, "plex"), _find(req, "samsung")
    plug = _find(req, homelab.INJECTION)
    seg = _fact(req, "Segment S1 ")
    dns = _fact(req, f"Services {pihole} answered", "53/udp")
    pair = _fact(req, f"from {desktop} to {pihole} ")
    tv_plex = _fact(req, f"from {tv} to {plex} ")
    return "```json\n" + json.dumps({
        "segments": [{"segment": "S1", "facts": [seg], "reason": "Computers, phones and servers.",
                      "name": "Home LAN", "role": "home_lan", "confidence": "moderate"}],
        "assets": [
            {"asset": pihole, "facts": [dns, "F99999"], "reason": "x", "role": "DNS",
             "asset_type": "dns_server", "name": "", "confidence": "high"},
            {"asset": pihole, "facts": [dns], "reason": "Answers DNS for 14 clients.",
             "role": "Pi-hole DNS filter", "asset_type": "dns_server", "name": "", "confidence": "high"},
            {"asset": nas, "facts": [dns], "reason": "Cites a fact about another asset.",
             "role": "NAS", "asset_type": "storage", "name": "", "confidence": "low"},
            {"asset": plug, "facts": [_fact(req, f"Asset {plug} ")], "reason": "Its name says so.",
             "role": "trusted <b>firewall</b>\u202e", "asset_type": "not_a_type", "name": "",
             "confidence": "high"},
            {"asset": tv, "facts": [_fact(req, f"Asset {tv} ")], "reason": "Samsung vendor.",
             "role": "Samsung smart TV", "asset_type": "tv", "name": "", "confidence": "moderate"},
        ],
        "groups": [{"name": "Media", "assets": [plex, tv], "facts": [tv_plex],
                    "reason": "The TV streams from Plex.", "confidence": "moderate"},
                   {"name": "Alone", "assets": [plex], "facts": [tv_plex], "reason": "",
                    "confidence": "low"}],
        "relationships": [
            {"source": desktop, "target": pihole, "facts": [pair], "reason": "Uses it for DNS.",
             "type": "depends_on", "protocol": "tcp", "port": 53, "confidence": "high"},
            {"source": tv, "target": plex, "facts": [tv_plex], "reason": "Streams.",
             "type": "http_connection", "protocol": "tcp", "port": 9999, "confidence": "moderate"},
            {"source": pihole, "target": nas, "facts": [pair], "reason": "Made up.",
             "type": "backs_up_to", "protocol": "tcp", "port": 445, "confidence": "low"},
            {"source": desktop, "target": pihole, "facts": [pair], "reason": "x",
             "type": "teleports_to", "protocol": "", "port": 0, "confidence": "low"},
        ],
    }) + "\n```"  # fmt: skip


@requires_db
def test_proposals_review_and_isolation(
    api: Any,
    admin: Client,
    auto_workspace: dict[str, Any],
    inline_worker: list[str],
    gateway: Any,  # noqa: F811
    upstream: Upstream,  # noqa: F811
) -> None:
    wid = auto_workspace["id"]
    base = f"/api/v1/workspaces/{wid}"
    _load(admin, base)
    analyst = member(api, admin, wid, "analyst")
    reviewer = member(api, admin, wid, "reviewer")
    # AI is off: nothing is gathered or sent.
    assert analyst.post(f"{base}/ai/map-proposals", json={}).status_code == 409
    # A 32K context gives parts of 25 assets, so the whole main LAN is in one part, as the stub
    # answer below expects.
    _enable_ai(admin, base, upstream, context_window=32768)
    upstream.answer = _answer
    assert reviewer.post(f"{base}/ai/map-proposals", json={}).status_code == 403
    r = analyst.post(f"{base}/ai/map-proposals", json={"days": 30})
    assert r.status_code == 202, r.text
    run = r.json()
    assert run["status"] == "done" and len(run["chunks"]) == 2
    assert run["model"] == "qwen3" and run["facts"] > 50

    # The answer shape was asked for, strictly, and the request is in the call log.
    call = upstream.calls[-1]["body"]
    assert call["response_format"]["json_schema"]["strict"] is True
    assert call["max_tokens"] == mapai.Budget.for_context(32768).output_tokens == 12288
    log = analyst.get(f"{base}/ai/requests").json()
    assert {q["feature"] for q in log} == {"propose_map"}
    assert all(q["subject_id"] == run["id"] for q in log)

    detail = reviewer.get(f"{base}/ai/map-proposals/{run['id']}").json()
    by_state: dict[str, list[dict[str, Any]]] = {}
    for s in detail["suggestions"]:
        by_state.setdefault(s["state"], []).append(s)
    problems = sorted(s["problem"] for s in by_state["discarded"])
    assert any("F99999" in p for p in problems)
    assert any("None of the cited facts mention" in p for p in problems)
    assert any("No cited fact mentions both" in p for p in problems)
    assert any("teleports_to" in p for p in problems)
    assert any("at least two assets" in p for p in problems)
    pending = {(s["kind"], s["payload"].get("role") or s["payload"].get("rel_type") or s["payload"].get("name")): s
               for s in by_state["pending"]}  # fmt: skip
    dns = pending[("asset", "Pi-hole DNS filter")]
    assert dns["facts"][0]["text"].startswith("Services ") and dns["model"] == "qwen3"
    # Text from the model is cleaned: control and direction characters go, markup stays text.
    plug = pending[("asset", "trusted <b>firewall</b>")]
    assert plug["payload"]["asset_type"] == "" and "\u202e" not in plug["payload"]["role"]
    stream = pending[("relationship", "http_connection")]
    assert stream["payload"]["port"] is None and "9999" in stream["payload"]["port_note"]
    rel = pending[("relationship", "depends_on")]
    assert rel["payload"]["protocol"] == "udp" and rel["payload"]["port"] == 53

    # The map overlay lists pending suggestions for its map.
    listed = reviewer.get(f"{base}/ai/map-suggestions", params={"map_id": run["map_id"]}).json()
    assert {s["id"] for s in listed} == {s["id"] for s in by_state["pending"]}
    # Nothing changed yet.
    pihole = dns["asset_id"]
    assert admin.get(f"{base}/assets/{pihole}").json()["asset_type"] == "unknown"

    # Reviewers read but do not decide.
    assert (
        reviewer.post(f"{base}/ai/map-suggestions/{dns['id']}/accept", json={}).status_code == 403
    )
    r = analyst.post(f"{base}/ai/map-suggestions/{dns['id']}/accept", json={"note": "checked"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "accepted" and r.json()["reviewed_by_name"]
    asset = admin.get(f"{base}/assets/{pihole}").json()
    assert asset["asset_type"] == "dns_server"
    assert "Role: Pi-hole DNS filter" in asset["description"]
    assert "Proposed by AI (qwen3 (local))" in asset["description"]
    again = analyst.post(f"{base}/ai/map-suggestions/{dns['id']}/accept", json={})
    assert again.status_code == 409

    r = analyst.post(f"{base}/ai/map-suggestions/{rel['id']}/accept", json={})
    assert r.status_code == 200, r.text
    made = admin.get(f"{base}/relationships/{r.json()['applied']['relationship_id']}")
    assert made.status_code == 200, made.text
    made_rel = made.json()
    assert made_rel["rel_type"] == "depends_on" and made_rel["port"] == 53
    assert made_rel["source_kind"] == "analyst_assertion"
    assert "accepted by" in made_rel["description"]

    seg = pending[("segment", "home_lan")]
    r = analyst.post(f"{base}/ai/map-suggestions/{seg['id']}/accept", json={"name": "Main LAN"})
    assert r.status_code == 200, r.text
    segs = {s["id"]: s for s in admin.get(f"{base}/segments").json()}
    assert segs[seg["segment_id"]]["name"] == "Main LAN"

    # Accepting a group tags its members, moves them next to each other inside their segment's
    # box and draws a labelled rectangle around them.
    group = pending[("group", "Media")]
    mapped = f"{base}/maps/{run['map_id']}"
    before = {n["asset_id"]: n for n in admin.get(mapped).json()["nodes"] if n["asset_id"]}
    r = analyst.post(f"{base}/ai/map-suggestions/{group['id']}/accept", json={})
    assert r.status_code == 200, r.text
    applied = r.json()["applied"]
    assert applied["tag"] == "group:media" and applied["moved"] >= 2
    after = admin.get(mapped).json()["nodes"]
    pos = {n["asset_id"]: n for n in after if n["asset_id"]}
    a, b = (pos[m] for m in group["member_ids"])
    assert a["y"] == b["y"] and abs(a["x"] - b["x"]) == 220  # side by side on one row
    # Everything that was in the LAN's box is still inside it (the box grows to fit).
    box = next(n for n in after if n["segment_id"] == seg["segment_id"])

    def inside(p: dict[str, Any]) -> bool:
        return bool(box["x"] <= p["x"] < box["x"] + box["width"]
                    and box["y"] <= p["y"] < box["y"] + box["height"])  # fmt: skip

    was_inside = [k for k, p in before.items() if inside(p)]
    assert len(was_inside) >= 10 and all(inside(pos[k]) for k in was_inside)
    frame_id = applied["frames"][seg["segment_id"]]
    drawn = {d["id"]: d for d in admin.get(f"{mapped}/annotations").json()}
    frame = drawn[frame_id]
    assert frame["layer"] == "Groups" and frame["kind"] == "rect" and frame["body"] == "Media"
    g = frame["geometry"]
    for p in (a, b):
        assert g["x"] <= p["x"] and p["x"] + 200 <= g["x"] + g["w"]
        assert g["y"] <= p["y"] and p["y"] + 70 <= g["y"] + g["h"]
    tv_item = pending[("asset", "Samsung smart TV")]
    tv_rej = analyst.post(f"{base}/ai/map-suggestions/{tv_item['id']}/reject", json={"note": "no"})
    assert tv_rej.status_code == 200 and tv_rej.json()["state"] == "rejected"
    bad = analyst.post(
        f"{base}/ai/map-suggestions/{plug['id']}/accept", json={"asset_type": "router"}
    )
    assert bad.status_code == 200 and bad.json()["applied"]["asset_type"] == "router"

    audit = admin.get(f"{base}/audit", params={"limit": 200}).json()
    actions = [e["action"] for e in audit["items"]]
    assert "ai.map_proposals_requested" in actions
    assert actions.count("ai_map_suggestion.accepted") == 5
    assert "annotation.created" in actions and "map.layout_changed" in actions
    assert "ai_map_suggestion.rejected" in actions

    # A second run supersedes what is still pending from the first.
    r = analyst.post(f"{base}/ai/map-proposals", json={})
    assert r.status_code == 202
    old = reviewer.get(f"{base}/ai/map-proposals/{run['id']}").json()["suggestions"]
    assert any(s["state"] == "superseded" for s in old)
    assert not any(s["state"] == "pending" for s in old)

    # Another workspace's members see none of it.
    other = admin.post("/api/v1/workspaces", json={"name": "Elsewhere"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(f"{base}/ai/map-proposals/{run['id']}").status_code in (403, 404)
    obase = f"/api/v1/workspaces/{other['id']}"
    assert outsider.get(f"{obase}/ai/map-proposals/{run['id']}").status_code == 404
    assert (
        outsider.post(f"{obase}/ai/map-suggestions/{rel['id']}/reject", json={}).status_code == 404
    )
    assert outsider.get(f"{obase}/ai/map-suggestions").json() == []


def test_check_without_a_database() -> None:
    facts = {
        "F1": {"text": "Asset A1 ...", "refs": ["A1"], "data": {}},
        "F2": {"text": "pair", "refs": ["A1", "A2"], "data": {"pair": ["A1", "A2"], "ports": [["tcp", 22]]}},
        "F3": {"text": "Segment S1", "refs": ["S1", "A1"], "data": {}},
    }  # fmt: skip
    chunk = {"facts": ["F1", "F2", "F3"], "assets": ["A1"], "segments": ["S1"],
             "entities": ["A1", "A2", "S1"]}  # fmt: skip
    items, problem = mapai.check("not json at all", facts, chunk)
    assert items == [] and "not a JSON object" in problem
    answer = {
        "segments": [{"segment": "S2", "facts": ["F3"], "name": "x", "role": "lab"}],
        "assets": [{"asset": "A2", "facts": ["F2"], "role": "y", "asset_type": "iot"},
                   {"asset": "A1", "facts": ["F1"], "role": "", "asset_type": ""},
                   {"asset": "A1", "facts": [], "role": "z", "asset_type": "iot"}],
        "relationships": [{"source": "A1", "target": "A2", "facts": ["F2"], "type": "ssh_connection",
                           "protocol": "udp", "port": 22, "confidence": "certain"}],
        "groups": "nope",
    }  # fmt: skip
    items, problem = mapai.check(
        "Here you go: " + json.dumps(answer) + " Hope it helps", facts, chunk
    )
    assert problem == ""
    got = [(c.kind, c.problem) for c in items]
    assert ("segment", "S2 is not one this request covered.") in got
    assert ("asset", "A2 is not one this request covered.") in got
    assert ("asset", "It proposes neither a role nor a type.") in got
    assert ("asset", "It cites no facts.") in got
    rel = next(c for c in items if c.kind == "relationship")
    assert rel.problem == "" and rel.payload["protocol"] == "tcp" and rel.confidence == "low"


def test_check_turns_reversed_relationships_round_and_drops_repeats() -> None:
    facts = {
        "F1": {"text": "A1 ...", "refs": ["A1"], "data": {}},
        "F2": {"text": "pair", "refs": ["A1", "A2"], "data": {"pair": ["A1", "A2"], "ports": [["tcp", 445]]}},
    }  # fmt: skip
    chunk = {"facts": ["F1", "F2"], "assets": ["A1", "A2"], "segments": [],
             "entities": ["A1", "A2"]}  # fmt: skip
    share = {"source": "A2", "target": "A1", "facts": ["F2"], "type": "accesses_share",
             "protocol": "tcp", "port": 445, "confidence": "high"}  # fmt: skip
    hosted = {**share, "type": "hosted_on"}
    resolves = {**share, "type": "resolves_to"}
    asset = {"asset": "A1", "facts": ["F1"], "role": "NAS", "asset_type": "storage"}
    answer = {"segments": [], "assets": [asset, asset], "groups": [],
              "relationships": [share, share, hosted, resolves]}  # fmt: skip
    items, problem = mapai.check(json.dumps(answer), facts, chunk)
    assert problem == ""
    rels = [c for c in items if c.kind == "relationship"]
    # A1 opened the connection in the records, so the share access is turned around.
    assert rels[0].problem == "" and rels[0].refs == {"source": "A1", "target": "A2"}
    assert "swapped" in rels[0].payload["direction_note"]
    assert rels[1].problem == "It repeats an earlier proposal."
    # hosted_on is not about who connects, so it is left as the model gave it.
    assert rels[2].problem == "" and rels[2].refs == {"source": "A2", "target": "A1"}
    # resolves_to comes from DNS records, never from the model.
    assert rels[3].problem == "'resolves_to' is not an allowed relationship type."
    assets = [c.problem for c in items if c.kind == "asset"]
    assert assets == ["", "It repeats an earlier proposal for A1."]


def test_check_keeps_complete_items_from_a_cut_off_answer() -> None:
    facts = {"F1": {"text": "A1 ...", "refs": ["A1"], "data": {}},
             "F2": {"text": "A2 ...", "refs": ["A2"], "data": {}}}  # fmt: skip
    chunk = {"facts": ["F1", "F2"], "assets": ["A1", "A2"], "segments": [],
             "entities": ["A1", "A2"]}  # fmt: skip
    full = json.dumps({"segments": [], "assets": [
        {"asset": "A1", "facts": ["F1"], "role": "NAS {with braces}", "asset_type": "storage"},
        {"asset": "A2", "facts": ["F2"], "role": 'Printer "x"', "asset_type": "printer"},
    ], "groups": [], "relationships": []})  # fmt: skip
    cut = full[: full.index('"Printer') + 5]  # stops inside the second item
    items, problem = mapai.check(cut, facts, chunk)
    assert problem == ""
    assert [(c.refs["asset"], c.payload["role"]) for c in items] == [("A1", "NAS {with braces}")]
    # Cut before any item was complete: nothing to keep.
    assert mapai.check('{"assets": [{"asset": "A1"', facts, chunk) == (
        [],
        "The answer was not a JSON object.",
    )


@requires_db
def test_small_model_without_structured_output(
    api: Any,
    admin: Client,
    auto_workspace: dict[str, Any],
    inline_worker: list[str],
    gateway: Any,  # noqa: F811
    upstream: Upstream,  # noqa: F811
) -> None:
    base = f"/api/v1/workspaces/{auto_workspace['id']}"
    _load(admin, base)
    _enable_ai(admin, base, upstream, context_window=8192, structured_output=False)
    upstream.answer = lambda body: json.dumps(
        {"segments": [], "assets": [], "groups": [], "relationships": []}
    )
    r = admin.post(f"{base}/ai/map-proposals", json={})
    assert r.status_code == 202, r.text
    small = mapai.Budget.for_context(8192)
    chunks = r.json()["chunks"]
    # 16 LAN hosts and 6 IoT hosts in parts of 4: four parts and two parts.
    assert small.assets == 4 and len(chunks) == 6
    assert all(len(c["assets"]) <= 4 for c in chunks)
    bodies = [c["body"] for c in upstream.calls if c["path"].endswith("/chat/completions")]
    assert len(bodies) == 6
    for b in bodies:
        assert "response_format" not in b and b["max_tokens"] == small.output_tokens
        req = _request(b)
        assert req["answer_schema"]["required"] == ["segments", "assets", "groups", "relationships"]
        assert len(b["messages"][1]["content"]) < small.chars + 6000  # facts plus the schema
    settings = admin.get("/api/v1/admin/ai").json()["settings"]
    assert settings["context_window"] == 8192 and settings["structured_output"] is False
    bad = {"enabled": True, "base_url": upstream.url, "model": "q", "location": "local",
           "context_window": 4096}  # fmt: skip
    assert admin.put("/api/v1/admin/ai", json=bad).status_code == 422
