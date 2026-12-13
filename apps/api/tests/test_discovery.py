"""Active discovery: scope rules, permissions, the scanner's own checks and the result path."""

import importlib.util
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db

from cartographer.core import discovery
from cartographer.core.discovery import ScopeError, plan

FIXTURES = Path(__file__).parent / "fixtures"
SCANNER = Path(__file__).parents[2] / "scanner" / "server.py"


def _scanner_module() -> Any:
    spec = importlib.util.spec_from_file_location("cartographer_scanner_server", SCANNER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- workspace scope rules --------------------------------------------------------------------


def test_plan_keeps_targets_inside_authorized_ranges() -> None:
    p = plan(
        ["10.20.1.0/28", "10.20.1.5", "10.20.1.0/28"],
        ["10.20.1.9"],
        "inventory",
        "",
        allow=["10.20.0.0/16"],
        exclude=["10.20.1.1"],
        max_addresses=4096,
    )
    assert p.targets == ["10.20.1.0/28", "10.20.1.5/32"]
    assert p.exclusions == ["10.20.1.1/32", "10.20.1.9/32"]
    assert p.address_count == 17
    for targets, message in (
        (["10.30.0.1"], "outside the ranges"),
        (["fileserver.corp"], "Hostnames are not accepted"),
        (["10.20.0.0/15"], "outside the ranges"),
        (["10.20.0.0/16"], "more than the limit"),
        (["2001:db8::1"], "outside the ranges"),
    ):
        with pytest.raises(ScopeError, match=message):
            plan(targets, [], "inventory", "", ["10.20.0.0/16"], [], 4096)
    with pytest.raises(ScopeError, match="No ranges are authorized"):
        plan(["10.20.1.1"], [], "inventory", "", [], [], 4096)
    with pytest.raises(ScopeError, match="Unknown scan profile"):
        plan(["10.20.1.1"], [], "vuln_scan", "", ["10.20.0.0/16"], [], 4096)


def test_plan_port_rules_follow_the_profile() -> None:
    allow = ["192.0.2.0/24"]
    assert plan(["192.0.2.1"], [], "tcp_services", "22, 80,8000-8100", allow, [], 10).ports == (
        "22,80,8000-8100"
    )
    assert plan(["192.0.2.1"], [], "service_versions", "", allow, [], 10).ports == ""
    for profile, ports, message in (
        ("tcp_services", "", "needs a port list"),
        ("inventory", "22", "chooses its own ports"),
        ("tcp_services", "0-10", "not within"),
        ("tcp_services", "22;rm -rf /", "numbers or ranges"),
        ("tcp_services", "80-22", "not within"),
    ):
        with pytest.raises(ScopeError, match=message):
            plan(["192.0.2.1"], [], profile, ports, allow, [], 10)


# --- the scanner's own checks -----------------------------------------------------------------


def test_scanner_builds_fixed_argument_lists_and_refuses_the_rest() -> None:
    s = _scanner_module()
    allowed = [__import__("ipaddress").ip_network("192.0.2.0/24")]
    job = str(uuid.uuid4())
    base = {"job_id": job, "max_rate": 50, "host_timeout": 120}
    args = s.build({**base, "profile": "inventory", "targets": ["192.0.2.0/28"]}, allowed, False)
    assert args[1:] == [
        "--unprivileged", "-sT", "--top-ports", "100", "--max-rate", "50", "--max-retries", "2",
        "--host-timeout", "120s", "-oX", "-", "192.0.2.0/28",
    ]  # fmt: skip
    args = s.build(
        {**base, "profile": "service_versions", "targets": ["192.0.2.5"], "exclude": ["192.0.2.1"]},
        allowed,
        False,
    )
    assert "-sV" in args and "--version-light" in args and "--top-ports" in args
    assert args[args.index("--exclude") + 1] == "192.0.2.1/32"
    assert not any(a.startswith("--script") for a in args)
    refusals = [
        ({**base, "profile": "inventory", "targets": ["198.51.100.1"]}, "outside the ranges"),
        ({**base, "profile": "inventory", "targets": ["example.com"]}, "not an IP"),
        ({**base, "profile": "inventory", "targets": ["192.0.2.1 -sC"]}, "not an IP"),
        ({**base, "profile": "udp_services", "targets": ["192.0.2.1"], "ports": "53"}, "raw"),
        ({**base, "profile": "tcp_services", "targets": ["192.0.2.1"]}, "needs a port list"),
        ({**base, "profile": "tcp_services", "targets": ["192.0.2.1"], "ports": "22 --script x"},
         "numbers or ranges"),
        ({**base, "profile": "inventory", "targets": ["192.0.2.1"], "max_rate": 10**6}, "max_rate"),
        ({**base, "profile": "script_scan", "targets": ["192.0.2.1"]}, "Unknown"),
        ({**base, "job_id": "../x", "profile": "inventory", "targets": ["192.0.2.1"]}, "UUID"),
    ]  # fmt: skip
    for spec, message in refusals:
        with pytest.raises(s.Refused, match=message):
            s.build(spec, allowed, False)
    with pytest.raises(s.Refused, match="No ranges are allowed"):
        s.build({**base, "profile": "inventory", "targets": ["192.0.2.1"]}, [], False)


# --- API ------------------------------------------------------------------------------------


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    from cartographer.core.settings import get_settings

    monkeypatch.setattr(get_settings(), "discovery_enabled", True)
    monkeypatch.setattr(
        discovery,
        "scanner_health",
        lambda timeout=3.0: {
            "status": "ok",
            "nmap": "7.94SVN",
            "allowed": ["192.0.2.0/24"],
            "raw": False,
            "max_addresses": 4096,
            "max_rate": 300,
            "profiles": {k: not p.raw for k, p in discovery.PROFILES.items()},
        },
    )


@pytest.fixture
def fake_scanner(
    monkeypatch: pytest.MonkeyPatch, api: Callable[[], Any], inline_worker: list[str]
) -> list[dict[str, Any]]:
    """Run scan jobs in-process: the scanner returns the Nmap fixture, and the result is handed
    to the API through the test client, as the worker would over the backend network."""
    from cartographer.core import jobs
    from cartographer.core.db import new_session

    specs: list[dict[str, Any]] = []
    http = api()

    def post(path: str, body: dict[str, Any], timeout: float) -> tuple[bytes, dict[str, str]]:
        assert path == "/scan"
        specs.append(body)
        return (FIXTURES / "nmap_small.xml").read_bytes(), {"X-Nmap-Version": "7.94SVN"}

    def submit(job_id: uuid.UUID, token: str, xml: bytes, version: str) -> None:
        r = http.post(
            f"/api/v1/scan-results/{job_id}",
            content=xml,
            headers={"Authorization": f"Bearer {token}", "X-Nmap-Version": version},
        )
        assert r.status_code == 202, r.text
        specs.append({"token": token})

    def run(job_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            discovery.run(db, job_id)
        return True

    monkeypatch.setattr(discovery, "_post", post)
    monkeypatch.setattr(discovery, "submit_result", submit)
    monkeypatch.setattr(discovery, "scanner_cancel", lambda job_id: None)
    monkeypatch.setattr(jobs, "enqueue_scan", run)
    return specs


SCAN = {
    "profile": "inventory",
    "targets": ["192.0.2.0/29"],
    "authorization": "CHG-1042, approved by plant IT",
    "acknowledged": True,
}


@requires_db
def test_scanning_is_off_until_the_operator_turns_it_on(
    api: Any, admin: Client, workspace: dict[str, Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    status = admin.get(f"{base}/discovery/status").json()
    assert status["enabled"] is False and status["can_scan"] is False
    r = admin.post(f"{base}/scan-jobs", json=SCAN)
    assert r.status_code == 409 and "turned off" in r.json()["detail"]


@requires_db
def test_scan_needs_grant_scope_and_authorization(
    api: Any, admin: Client, workspace: dict[str, Any], enabled: None, fake_scanner: list[Any]
) -> None:
    wid = workspace["id"]
    base = f"/api/v1/workspaces/{wid}"
    analyst = member(api, admin, wid, "analyst")
    reviewer = member(api, admin, wid, "reviewer")

    # Not granted yet.
    assert analyst.post(f"{base}/scan-jobs", json=SCAN).status_code == 403
    # Only workspace administrators manage scopes and grants; reviewers cannot be granted.
    assert (
        analyst.post(
            f"{base}/discovery/scopes", json={"cidr": "192.0.2.0/24", "kind": "allow"}
        ).status_code
        == 403
    )
    assert (
        analyst.put(
            f"{base}/members/{analyst.user_id}/scanning", json={"allowed": True}
        ).status_code
        == 403
    )
    assert (
        admin.put(f"{base}/members/{reviewer.user_id}/scanning", json={"allowed": True}).status_code
        == 409
    )
    r = admin.put(f"{base}/members/{analyst.user_id}/scanning", json={"allowed": True})
    assert r.status_code == 200 and r.json()["can_scan"] is True
    members = {m["user_id"]: m for m in admin.get(f"{base}/members").json()}
    assert members[analyst.user_id]["can_scan"] is True
    assert analyst.get(f"{base}/discovery/status").json()["can_scan"] is True

    # No authorized ranges yet.
    r = analyst.post(f"{base}/scan-jobs", json=SCAN)
    assert r.status_code == 422 and "No ranges are authorized" in r.json()["detail"]
    for body in ({"cidr": "192.0.2.0/24", "kind": "allow", "label": "Lab"},
                 {"cidr": "192.0.2.1", "kind": "exclude", "label": "Gateway"}):  # fmt: skip
        assert admin.post(f"{base}/discovery/scopes", json=body).status_code == 201
    assert (
        admin.post(
            f"{base}/discovery/scopes", json={"cidr": "0.0.0.0/0", "kind": "allow"}
        ).status_code
        == 422
    )
    assert (
        admin.post(f"{base}/discovery/scopes", json={"cidr": "fs01", "kind": "allow"}).status_code
        == 422
    )

    for body, code in (
        ({**SCAN, "targets": ["198.51.100.0/29"]}, 422),
        ({**SCAN, "targets": ["fs01.corp"]}, 422),
        ({**SCAN, "acknowledged": False}, 422),
        ({**SCAN, "authorization": "ok"}, 422),
        ({**SCAN, "profile": "os_fingerprint"}, 422),  # needs raw sockets
        ({**SCAN, "max_rate": 5000}, 422),
    ):
        assert analyst.post(f"{base}/scan-jobs", json=body).status_code == code, body
    assert reviewer.post(f"{base}/scan-jobs", json=SCAN).status_code == 403

    r = analyst.post(f"{base}/scan-jobs", json=SCAN)
    assert r.status_code == 201, r.text
    job = analyst.get(f"{base}/scan-jobs").json()[0]
    assert job["status"] == "succeeded" and job["evidence_id"]
    assert job["import_status"] == "succeeded" and job["observations"] > 0
    assert job["scanner_version"] == "7.94SVN" and job["address_count"] == 8
    assert job["requested_by_name"]
    spec = fake_scanner[0]
    assert spec["targets"] == ["192.0.2.0/29"] and spec["exclude"] == ["192.0.2.1/32"]
    assert spec["profile"] == "inventory" and spec["max_rate"] == 100

    # The result is evidence like an upload and its observations wait for review.
    ev = analyst.get(f"{base}/evidence/{job['evidence_id']}").json()
    assert ev["detected_format"] == "nmap_xml" and "CHG-1042" in ev["source_description"]
    assert ev["pending_observations"] == job["observations"] == 2
    assert analyst.get(f"{base}/assets").json()["total"] == 0

    # The one-time token stops working once the result is in.
    token = fake_scanner[1]["token"]
    again = api().post(
        f"/api/v1/scan-results/{job['id']}",
        content=(FIXTURES / "nmap_small.xml").read_bytes(),
        headers={"Authorization": f"Bearer {token}"},
    )
    assert again.status_code == 401

    actions = [e["action"] for e in admin.get(f"{base}/audit").json()["items"]]
    for action in ("discovery_scope.added", "workspace.member_scanning", "scan_job.requested",
                   "scan_job.succeeded"):  # fmt: skip
        assert action in actions, action

    # Revoking the grant stops new scans; a reviewer role also clears it.
    admin.put(f"{base}/members/{analyst.user_id}/scanning", json={"allowed": False})
    assert analyst.post(f"{base}/scan-jobs", json=SCAN).status_code == 403


@requires_db
def test_scan_jobs_are_isolated_and_cancellable(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    enabled: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cartographer.core import jobs

    queued: list[uuid.UUID] = []
    monkeypatch.setattr(jobs, "enqueue_scan", lambda job_id, user_id: queued.append(job_id) or True)
    monkeypatch.setattr(discovery, "scanner_cancel", lambda job_id: None)
    wid = workspace["id"]
    base = f"/api/v1/workspaces/{wid}"
    admin.post(f"{base}/discovery/scopes", json={"cidr": "192.0.2.0/24", "kind": "allow"})
    admin.put(f"{base}/members/{admin.user_id}/scanning", json={"allowed": True})
    r = admin.post(f"{base}/scan-jobs", json=SCAN)
    assert r.status_code == 201 and r.json()["status"] == "queued"
    job_id = r.json()["id"]

    other = admin.post("/api/v1/workspaces", json={"name": f"Other {uuid.uuid4().hex[:4]}"}).json()
    outsider = member(api, admin, other["id"], "workspace_admin")
    assert outsider.get(f"{base}/scan-jobs").status_code == 404
    assert outsider.post(f"{base}/scan-jobs/{job_id}/cancel").status_code == 404

    plain = member(api, admin, wid, "analyst")
    assert plain.post(f"{base}/scan-jobs/{job_id}/cancel").status_code == 403
    r = admin.post(f"{base}/scan-jobs/{job_id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"

    # The worker sees the cancellation and does nothing.
    from cartographer.core.db import new_session

    with new_session(uuid.UUID(admin.user_id)) as db:
        job = discovery.run(db, uuid.UUID(job_id))
        assert getattr(job, "status", None) == "cancelled"
    # A token for a job that is not running is refused.
    bogus = api().post(
        f"/api/v1/scan-results/{job_id}", content=b"<?xml", headers={"Authorization": "Bearer x"}
    )
    assert bogus.status_code == 401
