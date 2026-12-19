"""Packet capture import and the traffic views. The packet analyzer is replaced by the Zeek
output that the real analyzer produced for tests/fixtures/synthetic.pcap."""

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, make_user, member, requires_db

from cartographer.core.models import EvidenceFormat
from cartographer.core.parsers import ParseError

FIXTURES = Path(__file__).parent / "fixtures"
PCAP = (FIXTURES / "synthetic.pcap").read_bytes()
ZEEK = [json.loads(line) for line in (FIXTURES / "synthetic.zeek.ndjson").read_text().splitlines()]
CLIENT, SERVER, DNS = "192.0.2.10", "192.0.2.20", "192.0.2.53"


def test_detects_pcap_by_magic() -> None:
    from cartographer.core.evidence import detect_format

    assert detect_format(PCAP[:64], "capture.bin") == EvidenceFormat.PCAP
    assert detect_format(b"\x0a\x0d\x0d\x0a" + b"\0" * 20, "x") == EvidenceFormat.PCAP  # pcapng
    assert detect_format(b"not a capture", "capture.pcap") == EvidenceFormat.UNKNOWN


@pytest.fixture
def analyzer(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Feed the parser fixed analyzer output. Tests may edit the returned list first."""
    from cartographer.core.parsers import zeek_capture

    records = list(ZEEK)

    def fake(sha256: str) -> Iterator[dict[str, Any]]:
        assert len(sha256) == 64
        for rec in records:
            if rec.get("_raise"):
                raise ParseError(rec["_raise"])
            yield rec

    monkeypatch.setattr(zeek_capture, "records", fake)
    return records


def upload(client: Client, ws: str) -> Any:
    r = client.post(
        f"/api/v1/workspaces/{ws}/evidence",
        params={"filename": "lab.pcap"},
        content=PCAP,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return r.json()["evidence"]


@requires_db
def test_capture_import_proposes_hosts_and_answered_services(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str], analyzer: list[Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    ev = upload(admin, workspace["id"])
    assert ev["detected_format"] == "pcap"
    assert inline_worker == ["succeeded"]
    job = admin.get(f"{base}/evidence/{ev['id']}").json()["latest_job"]
    assert job["parser_version"] == "zeek_capture/1"
    stats = job["stats"]
    assert stats["conversations"] == 4 and stats["protocol_events"] == 3
    assert stats["local_hosts"] == 3 and stats["observations"] == 3
    assert stats["zeek_version"] == "9.0.2"

    obs = {
        o["data"]["addresses"][0]["value"]: o
        for o in admin.get(f"{base}/observations").json()["items"]
    }
    assert set(obs) == {CLIENT, SERVER, DNS}
    server = obs[SERVER]
    # Port 445 was refused, so it is not proposed as a service.
    assert [(s["protocol"], s["port"]) for s in server["services"]] == [("tcp", 80), ("tcp", 443)]
    assert all(s["method"] == "passive" for s in server["services"])
    # The DNS answer is kept as context, not proposed as an identifier.
    assert server["label"] == "files.example.test"
    assert {"name": "files.example.test", "type": "dns answer"} in server["data"]["hostnames"]
    assert all(i["kind"] != "fqdn" for i in server["data"]["identifiers"])
    assert [(s["protocol"], s["port"]) for s in obs[DNS]["services"]] == [("udp", 53)]
    assert obs[CLIENT]["services"] == []
    assert ("mac", "00:00:5e:00:53:10") in {
        (i["kind"], i["value"]) for i in obs[CLIENT]["data"]["identifiers"]
    }

    # A second parse of the same capture is refused, so rows are never duplicated.
    assert admin.post(f"{base}/evidence/{ev['id']}/parse").status_code == 409


@requires_db
def test_traffic_views(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str], analyzer: list[Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    ev = upload(admin, workspace["id"])
    q = {"evidence_id": ev["id"]}

    summary = admin.get(f"{base}/traffic/summary", params=q).json()
    assert summary["conversations"] == 4 and summary["hosts"] == 3
    assert summary["by_proto"] == {"tcp": 3, "udp": 1}
    assert summary["events_by_protocol"] == {"dns": 1, "http": 1, "tls": 1}
    assert summary["bytes"] == 36 + 52 + 83 + 112 + 80

    comms = admin.get(f"{base}/traffic/communications", params=q).json()
    assert len(comms) == 4
    http = next(c for c in comms if c["resp_p"] == 80)
    assert (http["orig_h"], http["resp_h"], http["service"]) == (CLIENT, SERVER, "http")
    assert http["answered"] == 1
    smb = next(c for c in comms if c["resp_p"] == 445)
    assert smb["answered"] == 0

    hosts = {h["ip"]: h for h in admin.get(f"{base}/traffic/hosts", params=q).json()}
    assert hosts[CLIENT]["started"] == 4 and hosts[CLIENT]["answered"] == 0
    assert hosts[SERVER]["answered"] == 2 and hosts[SERVER]["peers"] == 1
    assert hosts[SERVER]["asset_id"] is None

    page = admin.get(f"{base}/traffic/conversations", params={**q, "port": 80}).json()
    assert page["total"] == 1
    conv = page["items"][0]
    assert conv["orig_bytes"] == 83 and conv["resp_bytes"] == 112 and conv["conn_state"] == "SF"
    assert admin.get(f"{base}/traffic/conversations", params={"host": DNS}).json()["total"] == 1
    assert admin.get(f"{base}/traffic/conversations", params={"proto": "udp"}).json()["total"] == 1
    bad = admin.get(f"{base}/traffic/conversations", params={"host": "x'; drop"})
    assert bad.status_code == 422

    detail = admin.get(f"{base}/traffic/conversations/{conv['id']}").json()
    assert [e["protocol"] for e in detail["events"]] == ["http"]
    assert detail["events"][0]["detail"]["uri"] == "/reports/q4.pdf"
    packets = detail["packets"]
    assert packets["sha256"] == ev["sha256"] and packets["filename"] == "lab.pcap"
    assert packets["bpf_filter"] == (
        f"tcp and host {CLIENT} and host {SERVER} and port 49152 and port 80"
    )

    events = admin.get(f"{base}/traffic/events", params={"q": "q4.pdf"}).json()
    assert events["total"] == 1 and events["items"][0]["protocol"] == "http"
    dns = admin.get(f"{base}/traffic/events", params={"protocol": "dns"}).json()["items"]
    assert dns[0]["summary"] == "files.example.test A → 192.0.2.20"
    # Wildcards in the search text are literal.
    assert admin.get(f"{base}/traffic/events", params={"q": "%"}).json()["total"] == 0

    # Once the server is an asset, the host view links to it.
    server_obs = next(
        o
        for o in admin.get(f"{base}/observations").json()["items"]
        if o["data"]["addresses"][0]["value"] == SERVER
    )
    r = admin.post(f"{base}/observations/{server_obs['id']}/review", json={"action": "accept_new"})
    assert r.status_code == 200, r.text
    hosts = {h["ip"]: h for h in admin.get(f"{base}/traffic/hosts", params=q).json()}
    assert hosts[SERVER]["asset_name"] == "files.example.test"


@requires_db
def test_traffic_is_workspace_scoped(
    api: Callable[[], Any],
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    analyzer: list[Any],
) -> None:
    ws = workspace["id"]
    upload(admin, ws)
    conv = admin.get(f"/api/v1/workspaces/{ws}/traffic/conversations").json()["items"][0]

    reviewer = member(api, admin, ws, "reviewer")
    assert reviewer.get(f"/api/v1/workspaces/{ws}/traffic/summary").json()["conversations"] == 4

    outsider = Client(api, *make_user())
    assert outsider.get(f"/api/v1/workspaces/{ws}/traffic/summary").status_code == 404

    other_admin = Client(api, *make_user(admin=True))
    other = other_admin.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    assert other_admin.get(f"/api/v1/workspaces/{other}/traffic/summary").json() == {
        "conversations": 0,
        "rows": 0,
        "excluded_records": 0,
        "matched_records": 0,
        "sources": [],
        "hosts": 0,
        "bytes": 0,
        "first_seen": None,
        "last_seen": None,
        "by_proto": {},
        "events_by_protocol": {},
    }
    r = other_admin.get(f"/api/v1/workspaces/{other}/traffic/conversations/{conv['id']}")
    assert r.status_code == 404
    assert other_admin.get(f"/api/v1/workspaces/{other}/traffic/events").json()["total"] == 0


@requires_db
def test_analyzer_failure_stores_nothing(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str], analyzer: list[Any]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    analyzer.insert(2, {"_raise": "Zeek could not read this capture."})
    ev = upload(admin, workspace["id"])
    assert inline_worker == ["failed"]
    job = admin.get(f"{base}/evidence/{ev['id']}").json()["latest_job"]
    assert job["error"] == "Zeek could not read this capture."
    assert admin.get(f"{base}/traffic/summary").json()["conversations"] == 0
    assert admin.get(f"{base}/observations").json()["total"] == 0

    # After the analyzer recovers, a retry imports the capture once.
    analyzer.pop(2)
    assert admin.post(f"{base}/evidence/{ev['id']}/parse").status_code == 200
    assert inline_worker == ["failed", "succeeded"]
    assert admin.get(f"{base}/traffic/summary").json()["conversations"] == 4


@requires_db
def test_truncated_analyzer_output_fails(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str], analyzer: list[Any]
) -> None:
    analyzer.pop()  # no closing summary record
    upload(admin, workspace["id"])
    assert inline_worker == ["failed"]
    base = f"/api/v1/workspaces/{workspace['id']}"
    assert admin.get(f"{base}/traffic/summary").json()["conversations"] == 0


def test_analyzer_down_gives_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from cartographer.core.parsers import zeek_capture
    from cartographer.core.settings import get_settings

    monkeypatch.setattr(get_settings(), "packets_url", "http://127.0.0.1:9")
    monkeypatch.setattr(get_settings(), "packets_timeout", 2)
    with pytest.raises(
        ParseError, match=r"packet analyzer \(cartographer-packets\) is not reachable"
    ):
        list(zeek_capture.records("0" * 64))
