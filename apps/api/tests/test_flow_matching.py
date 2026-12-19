"""Matching Sysmon network events to the sensor's record of the same connection (ADR 0031)."""

import json
from pathlib import Path
from typing import Any

from conftest import Client, requires_db

CONN_LOG = (Path(__file__).parent / "fixtures" / "zeek_conn.log").read_bytes()
# zeek_conn.log: 2025-12-12 12:00:00 UTC, 10.1.0.5:50000 -> 10.1.0.10:445/tcp (smb)
#                2025-12-12 12:01:40 UTC, 10.1.0.5:50001 -> 10.1.0.11:22/tcp


def _event(
    utc: str, src: str, sport: int, dst: str, dport: int, image: str, guid: str
) -> dict[str, Any]:
    return {
        "@timestamp": utc.replace(" ", "T") + "Z",
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "event_id": "3",
            "computer_name": "WS-05.corp.test",
            "provider_name": "Microsoft-Windows-Sysmon",
            "event_data": {
                "UtcTime": utc,
                "ProcessGuid": guid,
                "Image": image,
                "User": "CORP\\bob",
                "Protocol": "tcp",
                "Initiated": "true",
                "SourceIp": src,
                "SourcePort": str(sport),
                "DestinationIp": dst,
                "DestinationPort": str(dport),
            },
        },
    }


def _sysmon(events: list[dict[str, Any]]) -> bytes:
    return "\n".join(json.dumps(e) for e in events).encode() + b"\n"


SYSMON = _sysmon(
    [
        # The SMB connection, logged 1.2 s after Zeek's first packet: matched.
        _event(
            "2025-12-12 12:00:01.200",
            "10.1.0.5", 50000, "10.1.0.10", 445,
            "C:\\Windows\\explorer.exe", "{a1}",
        ),
        # Same addresses and ports as the SSH connection but 40 s off: not matched.
        _event(
            "2025-12-12 12:02:20.000",
            "10.1.0.5", 50001, "10.1.0.11", 22,
            "C:\\Windows\\System32\\OpenSSH\\ssh.exe", "{a2}",
        ),
        # A connection the sensor did not see (another segment): left alone.
        _event(
            "2025-12-12 12:00:05.000",
            "10.1.0.5", 50010, "10.9.9.9", 3389,
            "C:\\Windows\\System32\\mstsc.exe", "{a3}",
        ),
    ]
)  # fmt: skip


def _upload(client: Client, base: str, name: str, body: bytes) -> str:
    r = client.post(
        f"{base}/evidence",
        params={"filename": name},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["evidence"]["id"])


def _check(admin: Client, base: str, zeek: str, sysmon: str) -> None:
    sysmon_job = admin.get(f"{base}/evidence/{sysmon}").json()["latest_job"]
    zeek_job = admin.get(f"{base}/evidence/{zeek}").json()["latest_job"]
    assert sysmon_job["stats"]["matched_flows"] + zeek_job["stats"]["matched_flows"] == 1

    # Across sources, the matched Sysmon record is left out so the connection counts once.
    all_sources = admin.get(f"{base}/traffic/summary").json()
    assert all_sources["matched_records"] == 1
    assert all_sources["conversations"] == 3 + 3 - 1  # 3 Zeek rows, 3 Sysmon rows, 1 matched
    # One source on its own still shows everything it recorded.
    only_sysmon = admin.get(f"{base}/traffic/summary", params={"evidence_id": sysmon}).json()
    assert only_sysmon["conversations"] == 3 and only_sysmon["matched_records"] == 0

    # The sensor's SMB session shows the process behind it, marked as inferred.
    convs = admin.get(
        f"{base}/traffic/conversations", params={"evidence_id": zeek, "limit": 50}
    ).json()
    rows = convs["items"] if isinstance(convs, dict) else convs
    smb = next(c for c in rows if c["resp_p"] == 445)
    ssh = next(c for c in rows if c["resp_p"] == 22)
    detail = admin.get(f"{base}/traffic/conversations/{smb['id']}").json()
    [ep] = detail["endpoints"]
    assert ep["basis"] == "inferred" and ep["image"] == "C:\\Windows\\explorer.exe"
    assert ep["computer"] == "ws-05.corp.test" and ep["user_name"] == "CORP\\bob"
    assert ep["evidence_id"] == sysmon and ep["delta_ms"] == 1200
    assert admin.get(f"{base}/traffic/conversations/{ssh['id']}").json()["endpoints"] == []


@requires_db
def test_sysmon_after_zeek_is_matched(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    zeek = _upload(admin, base, "conn.log", CONN_LOG)
    sysmon = _upload(admin, base, "sysmon.ndjson", SYSMON)
    assert inline_worker == ["succeeded", "succeeded"]
    _check(admin, base, zeek, sysmon)


@requires_db
def test_zeek_after_sysmon_is_matched(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    sysmon = _upload(admin, base, "sysmon.ndjson", SYSMON)
    zeek = _upload(admin, base, "conn.log", CONN_LOG)
    assert inline_worker == ["succeeded", "succeeded"]
    _check(admin, base, zeek, sysmon)


@requires_db
def test_ambiguous_candidates_are_not_matched(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    base = f"/api/v1/workspaces/{workspace['id']}"
    _upload(admin, base, "conn.log", CONN_LOG)
    two = _sysmon(
        [
            _event(
                "2025-12-12 12:00:01.000",
                "10.1.0.5", 50000, "10.1.0.10", 445, "C:\\a.exe", "{b1}",
            ),
            _event(
                "2025-12-12 12:00:02.000",
                "10.1.0.5", 50000, "10.1.0.10", 445, "C:\\b.exe", "{b2}",
            ),
        ]
    )  # fmt: skip
    ev = _upload(admin, base, "two.ndjson", two)
    assert admin.get(f"{base}/evidence/{ev}").json()["latest_job"]["stats"]["matched_flows"] == 0
    assert admin.get(f"{base}/traffic/summary").json()["matched_records"] == 0
