"""Workspace isolation and role checks, at the API and in the database itself."""

import uuid
from typing import Any

from conftest import Client, make_user, member, requires_db
from sqlalchemy import select, text

pytestmark = requires_db


def _asset(c: Client, ws: str, name: str = "srv-01") -> dict[str, Any]:
    r = c.post(f"/api/v1/workspaces/{ws}/assets", json={"name": name, "asset_type": "server"})
    assert r.status_code == 201, r.text
    return dict(r.json()["asset"])


def test_non_member_cannot_see_or_touch_workspace(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    asset = _asset(admin, ws)
    outsider = Client(api, *make_user())
    base = f"/api/v1/workspaces/{ws}"
    assert outsider.get(base).status_code == 404
    assert outsider.get(f"{base}/assets").status_code == 404
    assert outsider.get(f"{base}/assets/{asset['id']}").status_code == 404
    assert outsider.get(f"{base}/search", params={"q": "srv"}).status_code == 404
    assert outsider.get(f"{base}/assets.csv").status_code == 404
    assert (
        outsider.patch(f"{base}/assets/{asset['id']}", json={"version": 1, "name": "x"}).status_code
        == 404
    )
    assert outsider.get("/api/v1/workspaces").json() == []


def test_ids_from_another_workspace_are_rejected(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    foreign = _asset(admin, other, "foreign")
    local = _asset(admin, workspace["id"], "local")
    base = f"/api/v1/workspaces/{workspace['id']}"
    assert admin.get(f"{base}/assets/{foreign['id']}").status_code == 404
    r = admin.post(
        f"{base}/relationships",
        json={"source_asset_id": local["id"], "target_asset_id": foreign["id"], "rel_type": "x"},
    )
    assert r.status_code == 404
    m = admin.post(f"{base}/maps", json={"name": "m"}).json()
    r = admin.put(
        f"{base}/maps/{m['id']}/layout",
        json={"upsert": [{"asset_id": foreign["id"], "x": 0, "y": 0}]},
    )
    assert r.status_code == 404


def test_reviewer_is_read_only(api: Any, admin: Client, workspace: dict[str, Any]) -> None:
    ws = workspace["id"]
    asset = _asset(admin, ws)
    reviewer = member(api, admin, ws, "reviewer")
    base = f"/api/v1/workspaces/{ws}"
    assert reviewer.get(f"{base}/assets/{asset['id']}").status_code == 200
    assert reviewer.post(f"{base}/assets", json={"name": "a", "asset_type": "x"}).status_code == 403
    assert (
        reviewer.patch(f"{base}/assets/{asset['id']}", json={"version": 1, "name": "x"}).status_code
        == 403
    )
    assert reviewer.delete(f"{base}/assets/{asset['id']}").status_code == 403
    assert reviewer.post(f"{base}/maps", json={"name": "m"}).status_code == 403


def test_analyst_edits_but_cannot_manage(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    ws = workspace["id"]
    analyst = member(api, admin, ws, "analyst")
    base = f"/api/v1/workspaces/{ws}"
    assert analyst.post(f"{base}/assets", json={"name": "a", "asset_type": "x"}).status_code == 201
    assert analyst.patch(base, json={"version": 1, "name": "renamed"}).status_code == 403
    assert (
        analyst.put(
            f"{base}/members/{analyst.user_id}", json={"role": "workspace_admin"}
        ).status_code
        == 403
    )


def test_last_workspace_admin_cannot_be_removed(admin: Client, workspace: dict[str, Any]) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    assert admin.delete(f"{base}/members/{admin.user_id}").status_code == 409
    assert admin.put(f"{base}/members/{admin.user_id}", json={"role": "analyst"}).status_code == 409


def test_row_level_security_blocks_direct_queries(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    """Even with a bug in the API layer, the database returns no rows from other workspaces."""
    from cartographer.core.db import new_session
    from cartographer.core.models import Asset

    _asset(admin, workspace["id"], "visible-only-to-members")
    outsider_name, _ = make_user()
    with new_session() as s:
        outsider_id = s.execute(
            text("SELECT id FROM users WHERE username = :u"), {"u": outsider_name}
        ).scalar_one()
    with new_session(outsider_id) as s:
        assert s.scalars(select(Asset)).all() == []
    with new_session(uuid.UUID(admin.user_id)) as s:
        names = {a.name for a in s.scalars(select(Asset))}
        assert "visible-only-to-members" in names
    with new_session() as s:  # no user set at all
        assert s.scalars(select(Asset)).all() == []
        assert s.execute(text("SELECT current_user")).scalar_one() == "cartographer_app"
