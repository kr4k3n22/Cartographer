from typing import Any

from conftest import Client, member, requires_db

pytestmark = requires_db


def _asset(admin: Client, base: str, name: str) -> str:
    r = admin.post(f"{base}/assets", json={"name": name, "asset_type": "server"})
    assert r.status_code == 201, r.text
    return str(r.json()["asset"]["id"])


def test_note_lifecycle_history_and_audit(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    asset = _asset(admin, base, "hist-01")
    analyst = member(api, admin, ws, "analyst")
    other = member(api, admin, ws, "analyst")
    lead = member(api, admin, ws, "lead_analyst")
    reviewer = member(api, admin, ws, "reviewer")

    r = analyst.post(f"{base}/assets/{asset}/notes", json={"body": "  Vendor laptop, <b>x</b>  "})
    assert r.status_code == 201, r.text
    note = r.json()
    assert note["body"] == "Vendor laptop, <b>x</b>"  # stored as written, as text
    assert note["version"] == 1 and note["can_edit"] is True and note["revisions"] == 0
    assert note["created_by"] == analyst.user_id and note["created_by_name"]

    assert analyst.post(f"{base}/assets/{asset}/notes", json={"body": "   "}).status_code == 422
    assert (
        analyst.post(f"{base}/assets/{asset}/notes", json={"body": "x" * 20001}).status_code == 422
    )
    assert reviewer.post(f"{base}/assets/{asset}/notes", json={"body": "no"}).status_code == 403
    listed = reviewer.get(f"{base}/assets/{asset}/notes").json()
    assert [n["id"] for n in listed] == [note["id"]] and listed[0]["can_edit"] is False

    # Only the author, a lead analyst or a workspace admin may change a note.
    url = f"{base}/notes/{note['id']}"
    assert other.patch(url, json={"body": "mine now", "version": 1}).status_code == 403
    assert other.delete(url).status_code == 403
    assert other.get(f"{base}/assets/{asset}/notes").json()[0]["can_edit"] is False

    r = analyst.patch(url, json={"body": "Vendor laptop, owner J. Doe", "version": 1})
    assert r.status_code == 200, r.text
    assert r.json()["version"] == 2 and r.json()["revisions"] == 1
    assert analyst.patch(url, json={"body": "stale", "version": 1}).status_code == 409
    r = lead.patch(url, json={"pinned": True, "version": 2})
    assert r.status_code == 200 and r.json()["pinned"] is True
    assert r.json()["updated_by"] == lead.user_id and r.json()["revisions"] == 1

    revs = reviewer.get(f"{url}/revisions").json()
    assert len(revs) == 1 and revs[0]["body"] == "Vendor laptop, <b>x</b>"
    assert revs[0]["written_by"] == analyst.user_id and revs[0]["replaced_by"] == analyst.user_id

    found = reviewer.get(f"{base}/notes", params={"q": "J. Doe"}).json()
    assert found["total"] == 1 and found["items"][0]["asset_name"] == "hist-01"
    assert reviewer.get(f"{base}/notes", params={"q": "%"}).json()["total"] == 0

    assert lead.delete(url).status_code == 204
    assert reviewer.get(f"{base}/assets/{asset}/notes").json() == []

    events = admin.get(f"{base}/audit").json()["items"]
    actions = [e["action"] for e in events if e["object_type"] == "asset_note"]
    assert actions.count("asset_note.updated") == 2
    assert {"asset_note.created", "asset_note.deleted"} <= set(actions)
    deleted = next(e for e in events if e["action"] == "asset_note.deleted")
    assert deleted["prior"]["body"] == "Vendor laptop, owner J. Doe"


def test_notes_stay_in_their_workspace(api: Any, admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    asset = _asset(admin, base, "iso-01")
    note = admin.post(f"{base}/assets/{asset}/notes", json={"body": "private"}).json()

    other = admin.post("/api/v1/workspaces", json={"name": "Other notes ws"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    obase = f"/api/v1/workspaces/{other['id']}"
    assert outsider.get(f"{base}/assets/{asset}/notes").status_code == 404
    # Through its own workspace, the outsider cannot reach the note or the asset either.
    assert outsider.get(f"{obase}/assets/{asset}/notes").status_code == 404
    assert outsider.patch(f"{obase}/notes/{note['id']}", json={"version": 1}).status_code == 404
    assert outsider.delete(f"{obase}/notes/{note['id']}").status_code == 404
    assert outsider.post(f"{obase}/assets/{asset}/notes", json={"body": "x"}).status_code == 404
    assert outsider.get(f"{obase}/notes").json()["total"] == 0


def test_notes_follow_merge_and_undo_and_survive_delete_in_audit(
    admin: Client, workspace: dict[str, Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    keep = _asset(admin, base, "keep-01")
    dup = _asset(admin, base, "dup-01")
    note = admin.post(f"{base}/assets/{dup}/notes", json={"body": "seen in rack 4"}).json()

    r = admin.post(
        f"{base}/resolution/merge",
        json={"source_asset_id": dup, "target_asset_id": keep, "reason": "same box"},
    )
    assert r.status_code == 201, r.text
    action = r.json()
    assert action["moved"].get("notes") == 1
    assert [n["id"] for n in admin.get(f"{base}/assets/{keep}/notes").json()] == [note["id"]]

    r = admin.post(f"{base}/resolution/actions/{action['id']}/undo")
    assert r.status_code == 200, r.text
    assert [n["id"] for n in admin.get(f"{base}/assets/{dup}/notes").json()] == [note["id"]]
    assert admin.get(f"{base}/assets/{keep}/notes").json() == []

    assert admin.delete(f"{base}/assets/{dup}").status_code == 204
    events = admin.get(f"{base}/audit").json()["items"]
    gone = [e for e in events if e["action"] == "asset_note.deleted"]
    assert gone and gone[0]["prior"]["body"] == "seen in rack 4"
