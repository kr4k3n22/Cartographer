from typing import Any

import pytest
from conftest import Client, create_database, make_user, requires_db, use_database
from sqlalchemy import text
from sqlalchemy.orm import Session

pytestmark = requires_db


def test_first_run_setup_needs_valid_token(api: Any) -> None:
    from fastapi.testclient import TestClient

    from cartographer.api.main import create_app
    from cartographer.core.bootstrap import issue_setup_token
    from cartographer.core.db import get_owner_engine

    use_database(create_database())  # empty database: no users
    http = TestClient(create_app())
    assert http.get("/api/v1/setup/status").json() == {"setup_required": True}
    with Session(get_owner_engine()) as s, s.begin():
        token = issue_setup_token(s)
    assert token
    body = {"username": "admin", "display_name": "Admin", "password": "a long enough passphrase"}
    assert http.post("/api/v1/setup", json={**body, "token": "x" * 43}).status_code == 403
    assert (
        http.post("/api/v1/setup", json={**body, "token": token, "password": "short"}).status_code
        == 422
    )
    r = http.post("/api/v1/setup", json={**body, "token": token})
    assert r.status_code == 201, r.text
    assert r.json()["user"]["is_system_admin"] is True
    assert http.get("/api/v1/auth/me").status_code == 200
    # The token is single use and setup cannot be repeated.
    assert http.post("/api/v1/setup", json={**body, "token": token}).status_code == 409
    assert http.get("/api/v1/setup/status").json() == {"setup_required": False}
    with Session(get_owner_engine()) as s, s.begin():
        assert issue_setup_token(s) is None


def test_login_logout_and_session_cookie_flags(api: Any) -> None:
    username, password = make_user()
    http = api()
    r = http.post("/api/v1/auth/login", json={"username": username.upper(), "password": password})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    me = http.get("/api/v1/auth/me")
    assert me.json()["user"]["username"] == username
    csrf = me.json()["csrf_token"]
    assert http.post("/api/v1/auth/logout").status_code == 403  # no CSRF header
    assert http.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    assert http.get("/api/v1/auth/me").status_code == 401


def test_wrong_password_and_unknown_user_look_the_same(api: Any) -> None:
    username, _ = make_user()
    http = api()
    a = http.post("/api/v1/auth/login", json={"username": username, "password": "nope nope nope"})
    b = http.post("/api/v1/auth/login", json={"username": "no-such-user", "password": "nope"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(api: Any) -> None:
    username, password = make_user()
    http = api()
    for _ in range(10):
        http.post("/api/v1/auth/login", json={"username": username, "password": "wrong-password!"})
    r = http.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 429


def test_password_change_and_policy(api: Any) -> None:
    username, password = make_user()
    c = Client(api, username, password)
    assert (
        c.post(
            "/api/v1/auth/password", json={"current_password": password, "new_password": "short"}
        ).status_code
        == 422
    )
    assert (
        c.post(
            "/api/v1/auth/password",
            json={"current_password": password, "new_password": f"{username} is in here"},
        ).status_code
        == 422
    )
    assert (
        c.post(
            "/api/v1/auth/password",
            json={"current_password": "wrong", "new_password": "a brand new passphrase"},
        ).status_code
        == 403
    )
    assert (
        c.post(
            "/api/v1/auth/password",
            json={"current_password": password, "new_password": "a brand new passphrase"},
        ).status_code
        == 204
    )
    Client(api, username, "a brand new passphrase")


def test_user_admin_requires_system_admin(api: Any, admin: Client) -> None:
    plain = Client(api, *make_user())
    assert plain.get("/api/v1/users").status_code == 403
    assert plain.post("/api/v1/workspaces", json={"name": "x"}).status_code == 403
    r = admin.post(
        "/api/v1/users",
        json={"username": "new.person", "display_name": "New", "password": "long enough password"},
    )
    assert r.status_code in (201, 409)
    r = admin.patch(f"/api/v1/users/{admin.user_id}", json={"is_active": False})
    assert r.status_code == 409


def test_deactivated_user_is_signed_out(api: Any, admin: Client) -> None:
    username, password = make_user()
    c = Client(api, username, password)
    assert admin.patch(f"/api/v1/users/{c.user_id}", json={"is_active": False}).status_code == 200
    assert c.get("/api/v1/auth/me").status_code == 401


def test_audit_log_is_append_only(api: Any, admin: Client) -> None:
    from cartographer.core.db import get_owner_engine

    with Session(get_owner_engine()) as s:
        with pytest.raises(Exception, match="append-only"):
            s.execute(text("UPDATE audit_events SET action = 'x'"))
        s.rollback()
        with pytest.raises(Exception, match="append-only"):
            s.execute(text("DELETE FROM audit_events"))


def test_time_zone_preference_is_saved_on_the_account(api: Any) -> None:
    from cartographer.core.db import get_owner_engine

    username, password = make_user()
    c = Client(api, username, password)
    assert c.get("/api/v1/auth/me").json()["user"]["time_zone"] == ""  # browser's zone
    for bad in ("Not a zone", "../../etc/passwd", "America/New York", "x" * 65, "america/x"):
        r = c.put("/api/v1/auth/me/preferences", json={"time_zone": bad})
        assert r.status_code == 422, bad
    r = c.put("/api/v1/auth/me/preferences", json={"time_zone": "America/New_York"})
    assert r.status_code == 200, r.text
    assert r.json()["time_zone"] == "America/New_York"
    for good in ("UTC", "Etc/GMT+5", "America/Argentina/Buenos_Aires", "Asia/Calcutta", ""):
        assert c.put("/api/v1/auth/me/preferences", json={"time_zone": good}).status_code == 200
    c.put("/api/v1/auth/me/preferences", json={"time_zone": "Europe/Berlin"})
    # It follows the account to a new session (another browser).
    other = Client(api, username, password)
    assert other.get("/api/v1/auth/me").json()["user"]["time_zone"] == "Europe/Berlin"
    with Session(get_owner_engine()) as s:
        changes = s.execute(
            text(
                "SELECT prior->>'time_zone', new->>'time_zone' FROM audit_events "
                "WHERE action = 'user.preferences_changed' AND username = :u ORDER BY occurred_at"
            ),
            {"u": username},
        ).all()
    assert changes[-1] == ("", "Europe/Berlin")
    assert len(changes) == 7
