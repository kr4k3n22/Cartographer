import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cartographer import __version__
from cartographer.api import health
from cartographer.api.main import create_app
from cartographer.api.security import SECURITY_HEADERS


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def test_liveness_reports_version(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_security_headers_present(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value


def test_ready_when_all_dependencies_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(health, "CHECKS", {"database": lambda: None, "queue": lambda: None})
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"database": "ok", "queue": "ok"}}


def test_not_ready_names_failed_dependency_without_detail(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> None:
        raise ConnectionError("password authentication failed for user secret")

    monkeypatch.setattr(health, "CHECKS", {"database": broken, "queue": lambda: None})
    response = client.get("/api/v1/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"] == {"database": "unavailable", "queue": "ok"}
    assert "secret" not in response.text


def test_real_checks_fail_closed_when_services_absent(client: TestClient) -> None:
    # conftest points both URLs at a closed port.
    response = client.get("/api/v1/ready")
    assert response.status_code == 503


def test_evidence_store_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cartographer.core import evidence

    monkeypatch.setattr(evidence, "evidence_root", lambda: tmp_path)
    evidence.check_evidence_store()
    monkeypatch.setattr(evidence, "evidence_root", lambda: tmp_path / "missing")
    with pytest.raises(OSError):
        evidence.check_evidence_store()
    if os.getuid() != 0:  # root can write anywhere, so the permission case needs another user
        locked = tmp_path / "locked"
        locked.mkdir(mode=0o500)
        monkeypatch.setattr(evidence, "evidence_root", lambda: locked)
        with pytest.raises(PermissionError):
            evidence.check_evidence_store()


def test_docs_hidden_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    from cartographer.core.settings import get_settings

    monkeypatch.setenv("CARTOGRAPHER_ENVIRONMENT", "production")
    get_settings.cache_clear()
    try:
        prod = TestClient(create_app())
        assert prod.get("/api/v1/docs").status_code == 404
        assert prod.get("/api/v1/openapi.json").status_code == 200
    finally:
        get_settings.cache_clear()
