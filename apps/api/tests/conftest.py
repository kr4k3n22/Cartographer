import os
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pytest

os.environ.setdefault("CARTOGRAPHER_ENVIRONMENT", "test")
os.environ.setdefault("CARTOGRAPHER_QUEUE_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("CARTOGRAPHER_DEPENDENCY_TIMEOUT", "0.5")
os.environ.setdefault(
    "CARTOGRAPHER_EVIDENCE_DIR", tempfile.mkdtemp(prefix="cartographer-evidence-")
)

# Integration tests need a PostgreSQL server; point this at one you can create databases on.
TEST_SERVER_URL = os.environ.get("CARTOGRAPHER_TEST_DATABASE_URL")
API_ROOT = Path(__file__).resolve().parents[1]

os.environ.setdefault(
    "CARTOGRAPHER_DATABASE_URL", "postgresql://cartographer:unused@127.0.0.1:1/cartographer"
)


def _with_db(url: str, name: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(parts._replace(path=f"/{name}"))


def _admin_exec(sql: str) -> None:
    import psycopg

    assert TEST_SERVER_URL
    with psycopg.connect(TEST_SERVER_URL, autocommit=True) as conn:
        conn.execute(sql)  # type: ignore[arg-type]


def create_database() -> str:
    name = f"cartographer_test_{secrets.token_hex(4)}"
    _admin_exec(f'CREATE DATABASE "{name}"')
    url = _with_db(TEST_SERVER_URL or "", name)
    env = {**os.environ, "CARTOGRAPHER_DATABASE_URL": url}
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=API_ROOT,
        env=env,
        check=True,
        capture_output=True,
    )
    return url


def use_database(url: str) -> None:
    from cartographer.core import db
    from cartographer.core.settings import get_settings

    os.environ["CARTOGRAPHER_DATABASE_URL"] = url
    get_settings.cache_clear()
    for fn in (db.get_engine, db.get_owner_engine, db._session_factory):
        fn.cache_clear()


requires_db = pytest.mark.skipif(
    TEST_SERVER_URL is None, reason="set CARTOGRAPHER_TEST_DATABASE_URL to run integration tests"
)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    if TEST_SERVER_URL is None:
        pytest.skip("set CARTOGRAPHER_TEST_DATABASE_URL to run integration tests")
    url = create_database()
    yield url


@pytest.fixture
def inline_worker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Run import jobs in-process instead of sending them to the queue. Returns job statuses."""
    import uuid

    from cartographer.core import ingest, jobs
    from cartographer.core.db import new_session

    ran: list[str] = []

    def run(job_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            ran.append(ingest.run_job(db, job_id).status.value)
        return True

    monkeypatch.setattr(jobs, "enqueue_ingest", run)
    return ran


@pytest.fixture
def api(database_url: str) -> Iterator[Any]:
    from fastapi.testclient import TestClient

    from cartographer.api.main import create_app

    use_database(database_url)
    yield lambda: TestClient(create_app())


def make_user(
    username: str | None = None, *, admin: bool = False, password: str = "correct horse battery"
) -> tuple[str, str]:
    from sqlalchemy.orm import Session

    from cartographer.core.db import get_owner_engine
    from cartographer.core.models import User
    from cartographer.core.passwords import hash_password

    username = username or f"user-{secrets.token_hex(4)}"
    with Session(get_owner_engine()) as s, s.begin():
        s.add(
            User(
                username=username,
                display_name=username.title(),
                password_hash=hash_password(password),
                is_system_admin=admin,
            )
        )
    return username, password


class Client:
    """Test client signed in as one user, sending the CSRF header on writes."""

    def __init__(self, factory: Callable[[], Any], username: str, password: str) -> None:
        self.http = factory()
        r = self.http.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        self.csrf = r.json()["csrf_token"]
        self.user_id = r.json()["user"]["id"]

    def get(self, url: str, **kw: Any) -> Any:
        return self.http.get(url, **kw)

    def _write(self, method: str, url: str, **kw: Any) -> Any:
        headers = {"X-CSRF-Token": self.csrf, **kw.pop("headers", {})}
        return self.http.request(method, url, headers=headers, **kw)

    def post(self, url: str, **kw: Any) -> Any:
        return self._write("POST", url, **kw)

    def patch(self, url: str, **kw: Any) -> Any:
        return self._write("PATCH", url, **kw)

    def put(self, url: str, **kw: Any) -> Any:
        return self._write("PUT", url, **kw)

    def delete(self, url: str, **kw: Any) -> Any:
        return self._write("DELETE", url, **kw)


@pytest.fixture
def admin(api: Callable[[], Any]) -> Client:
    return Client(api, *make_user(admin=True))


@pytest.fixture
def workspace(admin: Client) -> dict[str, Any]:
    """A workspace with automatic map building off, so imports wait in Review as most tests
    expect. Tests of automatic building use ``auto_workspace``."""
    r = admin.post("/api/v1/workspaces", json={"name": f"WS {secrets.token_hex(3)}"})
    assert r.status_code == 201, r.text
    assert r.json()["auto_map"] is True  # the default for new workspaces
    r = admin.patch(
        f"/api/v1/workspaces/{r.json()['id']}",
        json={"auto_map": False, "version": r.json()["version"]},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


@pytest.fixture
def auto_workspace(admin: Client) -> dict[str, Any]:
    r = admin.post("/api/v1/workspaces", json={"name": f"WS {secrets.token_hex(3)}"})
    assert r.status_code == 201, r.text
    return dict(r.json())


def member(api: Callable[[], Any], admin: Client, workspace_id: str, role: str) -> Client:
    username, password = make_user()
    client = Client(api, username, password)
    r = admin.put(
        f"/api/v1/workspaces/{workspace_id}/members/{client.user_id}", json={"role": role}
    )
    assert r.status_code == 200, r.text
    return client
