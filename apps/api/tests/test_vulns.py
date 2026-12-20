# ruff: noqa: E501  (test records are kept on few lines)
"""Known vulnerabilities by version and the deeper device fingerprints (ADR 0035)."""

import gzip
import json
import types
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db
from test_baselines import _push
from test_evidence import upload

T0 = datetime(2026, 11, 2, 18, tzinfo=UTC)
SSH_HOST, WIN_HOST, PHONE = "192.168.0.30", "192.168.0.35", "192.168.0.50"

NMAP = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV 192.0.2.10-11" start="1765540800" version="7.95" xmloutputversion="1.05">
<host starttime="1765540801"><status state="up" reason="echo-reply" reason_ttl="62"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="62"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.6" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="62"/><service name="http" product="Apache httpd" version="2.4.49" method="probed" conf="10"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port>
</ports>
</host>
<host starttime="1765540802"><status state="up" reason="echo-reply" reason_ttl="126"/>
<address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack" reason_ttl="126"/><service name="microsoft-ds" method="table" conf="3"/></port></ports>
</host>
</nmaprun>
"""


def _cpe(criteria: str, **bounds: str) -> dict[str, Any]:
    return {
        "vulnerable": True,
        "criteria": criteria,
        "matchCriteriaId": str(uuid.uuid4()),
        **bounds,
    }


def _cve(cve_id: str, score: float, configs: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {
        "cve": {
            "id": cve_id,
            "published": "2024-01-01T00:00:00.000",
            "lastModified": "2024-02-01T00:00:00.000",
            "vulnStatus": extra.pop("status", "Analyzed"),
            "descriptions": [{"lang": "en", "value": f"Test record {cve_id}."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                "baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH"}}]},
            "configurations": configs,
        }
    }  # fmt: skip


def _nodes(*matches: dict[str, Any], operator: str = "OR") -> dict[str, Any]:
    return {"nodes": [{"operator": operator, "negate": False, "cpeMatch": list(matches)}]}


def _feed(items: list[dict[str, Any]], stamp: str) -> bytes:
    body = {"resultsPerPage": len(items), "startIndex": 0, "totalResults": len(items),
            "format": "NVD_CVE", "version": "2.0", "timestamp": stamp, "vulnerabilities": items}  # fmt: skip
    return gzip.compress(json.dumps(body, indent=1).encode())


OPENSSH = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
APACHE = "cpe:2.3:a:apache:http_server:{}:*:*:*:*:*:*:*"
YEARLY = [
    _cve("CVE-2023-38408", 9.8, [_nodes(_cpe(OPENSSH, versionEndExcluding="9.3"))]),
    _cve("CVE-2021-41773", 7.5, [_nodes(_cpe(APACHE.format("2.4.49")))]),
    _cve("CVE-2024-0001", 5.0, [_nodes(_cpe("cpe:2.3:a:openbsd:openssh:9.6:-:*:*:*:*:*:*"))]),
    # Needs a platform as well: flagged, not dropped.
    _cve("CVE-2024-0002", 8.0, [{"operator": "AND", "nodes": [
        {"operator": "OR", "negate": False, "cpeMatch": [_cpe(APACHE.format("*"), versionEndExcluding="2.4.50")]},
        {"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": False, "criteria": "cpe:2.3:o:example:os:-:*:*:*:*:*:*:*"}]},
    ]}]),
    _cve("CVE-2024-0003", 9.0, [_nodes(_cpe(OPENSSH, versionEndExcluding="9.9"))], status="Rejected"),
    # Changed later: the modified feed's criteria win.
    _cve("CVE-2024-0004", 6.0, [_nodes(_cpe(OPENSSH, versionEndExcluding="9.0"))]),
    _cve("CVE-2024-0005", 8.8, [_nodes(_cpe("cpe:2.3:o:apple:iphone_os:*:*:*:*:*:*:*:*",
                                            versionEndExcluding="17.3"))]),
]  # fmt: skip
MODIFIED = [
    _cve("CVE-2024-0004", 6.0, [_nodes(_cpe(OPENSSH, versionEndExcluding="8.0"))]),
]
KEV = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.18",
    "count": 1,
    "vulnerabilities": [{
        "cveID": "CVE-2021-41773", "vendorProject": "Apache", "product": "HTTP Server",
        "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability",
        "dateAdded": "2021-11-03", "shortDescription": "x", "requiredAction":
        "Apply updates per vendor instructions.", "dueDate": "2021-11-17",
        "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-22"],
    }],
}  # fmt: skip


@pytest.fixture
def vuln_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from cartographer.core.settings import get_settings

    folder = tmp_path / "reference"
    folder.mkdir()
    (folder / "nvdcve-2.0-2024.json.gz").write_bytes(_feed(YEARLY, "2026-12-01T00:00:00.000"))
    (folder / "nvdcve-2.0-modified.json.gz").write_bytes(_feed(MODIFIED, "2026-12-19T00:00:00.000"))
    (folder / "known_exploited_vulnerabilities.json").write_text(json.dumps(KEV), "utf-8")
    (folder / "enterprise-attack.json").write_text('{"type": "bundle", "objects": []}', "utf-8")
    monkeypatch.setattr(get_settings(), "reference_dir", str(folder))
    return folder


@pytest.fixture
def vuln_worker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from cartographer.core import jobs, vulns
    from cartographer.core.db import new_session

    ran: list[str] = []

    def run(set_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            ran.append(vulns.load(db, set_id).status)
        return True

    monkeypatch.setattr(jobs, "enqueue_vuln_set", run)
    return ran


def _rec(n: int, path: str, orig: str, resp: str, port: int, **fields: Any) -> str:
    ts = (T0 + timedelta(minutes=n)).timestamp()
    return json.dumps(
        {"_path": path, "ts": ts, "uid": f"V{path}{n}", "id.orig_h": orig, "id.orig_p": 50000 + n,
         "id.resp_h": resp, "id.resp_p": port, **fields}
    )  # fmt: skip


def _zeek() -> bytes:
    lines = [
        _rec(1, "ssh", "192.168.0.2", SSH_HOST, 22, client="SSH-2.0-PuTTY_Release_0.81",
             server="SSH-2.0-OpenSSH_7.4", auth_success=True, version=2, direction="INBOUND"),
        # A SYN from a Windows machine and a SYN-ACK from the Linux SSH server.
        _rec(2, "tcp_syn", WIN_HOST, SSH_HOST, 22, host=WIN_HOST, is_orig=True, ttl=128,
             df=True, win_size=64240, win_scale=8, mss=1460, sack_ok=True, ts_opt=False, size=52),
        _rec(2, "tcp_syn", WIN_HOST, SSH_HOST, 22, host=SSH_HOST, is_orig=False, ttl=64,
             df=True, win_size=65160, win_scale=7, mss=1460, sack_ok=True, ts_opt=True, size=60),
        _rec(3, "http", PHONE, "23.9.9.9", 80, method="GET", host="example.org", uri="/",
             status_code=200, user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"),
    ]  # fmt: skip
    return ("\n".join(lines) + "\n").encode()


def _asset(admin: Client, base: str, name: str, ip: str) -> str:
    r = admin.post(
        f"{base}/assets",
        json={
            "name": name,
            "asset_type": "unknown",
            "identifiers": [{"kind": "ipv4", "value": ip}],
        },
    )
    assert r.status_code == 201, r.text
    return str(r.json()["asset"]["id"])


@requires_db
def test_vulnerability_data_and_matching(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    inline_worker: list[str],
    vuln_dir: Path,
    vuln_worker: list[str],
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"

    # Before any data is loaded the status says so.
    empty = admin.get(f"{base}/vulnerabilities").json()
    assert empty["status"]["nvd_sets"] == 0 and empty["rows"] == []

    # Only system administrators see and load the files.
    reviewer = member(api, admin, ws, "reviewer")
    assert reviewer.get("/api/v1/admin/vuln-data").status_code == 403
    assert (
        reviewer.post(
            "/api/v1/admin/vuln-data", json={"filename": "nvdcve-2.0-2024.json.gz"}
        ).status_code
        == 403
    )
    over = admin.get("/api/v1/admin/vuln-data").json()
    kinds = {f["name"]: f["kind"] for f in over["files"]}
    assert kinds == {
        "nvdcve-2.0-2024.json.gz": "nvd",
        "nvdcve-2.0-modified.json.gz": "nvd",
        "known_exploited_vulnerabilities.json": "kev",
        "enterprise-attack.json": None,
    }
    assert "not endorsed or certified by the NVD" in over["notice"]
    bad = admin.post("/api/v1/admin/vuln-data", json={"filename": "enterprise-attack.json"})
    assert bad.status_code == 422
    assert (
        admin.post("/api/v1/admin/vuln-data", json={"filename": "../etc/passwd"}).status_code == 422
    )
    for name in (
        "nvdcve-2.0-2024.json.gz",
        "nvdcve-2.0-modified.json.gz",
        "known_exploited_vulnerabilities.json",
    ):
        r = admin.post("/api/v1/admin/vuln-data", json={"filename": name})
        assert r.status_code == 202, r.text
    assert vuln_worker == ["ready", "ready", "ready"]
    sets = {s["filename"]: s for s in admin.get("/api/v1/admin/vuln-data").json()["sets"]}
    assert sets["nvdcve-2.0-2024.json.gz"]["records"] == 6  # the rejected CVE is left out
    assert sets["known_exploited_vulnerabilities.json"]["data_version"] == "2026.12.18"

    # A scan with banners and a CPE.
    ev = upload(admin, ws, NMAP, name="scan.xml").json()
    assert ev["evidence"]["detected_format"] == "nmap_xml", ev
    items = admin.get(f"{base}/observations").json()["items"]
    r = admin.post(
        f"{base}/observations/review",
        json={"ids": [o["id"] for o in items], "action": "accept_new"},
    )
    assert r.json()["accepted"] == 2
    web = next(a for a in admin.get(f"{base}/assets", params={"q": "192.0.2.10"}).json()["items"])
    # Zeek records: an SSH banner, SYN signatures, an iPhone user agent.
    ssh_id = _asset(admin, base, "old-ssh", SSH_HOST)
    win_id = _asset(admin, base, "win-box", WIN_HOST)
    phone_id = _asset(admin, base, "phone", PHONE)
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _zeek())
    assert inline_worker[-1] == "succeeded"
    window = {
        "start": (T0 - timedelta(days=1)).isoformat(),
        "end": (T0 + timedelta(days=1)).isoformat(),
    }
    assert admin.post(f"{base}/device-identifications", json=window).status_code == 201

    got = reviewer.get(f"{base}/assets/{web['id']}/vulnerabilities").json()
    software = {(s["product"], s["version"]): s for s in got["software"]}
    assert software[("openssh", "8.9p1")]["backport_possible"] is True
    assert software[("http_server", "2.4.49")]["sources"][0]["source"].startswith("Scan")
    by = {m["cve_id"]: m for m in got["matches"]}
    assert set(by) == {"CVE-2021-41773", "CVE-2023-38408", "CVE-2024-0002"}
    # KEV first, with CISA's due date and required action.
    assert got["matches"][0]["cve_id"] == "CVE-2021-41773"
    assert by["CVE-2021-41773"]["kev"]["due_date"] == "2021-11-17"
    assert by["CVE-2021-41773"]["kev"]["ransomware"] == "Known"
    assert by["CVE-2021-41773"]["matched_by"] == "version 2.4.49 is listed as affected"
    assert by["CVE-2023-38408"]["matched_by"] == "affected range before 9.3"
    assert by["CVE-2023-38408"]["kev"] is None
    assert by["CVE-2024-0002"]["conditional"] is True
    assert "CVE-2024-0004" not in by  # the modified feed narrowed it to before 8.0

    old = admin.get(f"{base}/assets/{ssh_id}/vulnerabilities").json()
    assert {m["cve_id"] for m in old["matches"]} == {"CVE-2023-38408", "CVE-2024-0004"}
    assert old["software"][0]["sources"][0]["source"] == "Zeek SSH server banner"

    phone = admin.get(f"{base}/assets/{phone_id}/vulnerabilities").json()
    assert phone["software"][0]["inferred"] is True
    assert [m["cve_id"] for m in phone["matches"]] == ["CVE-2024-0005"]

    # The workspace view lists assets with recorded versions, KEV matches first.
    rows = admin.get(f"{base}/vulnerabilities").json()["rows"]
    assert rows[0]["asset_id"] == web["id"] and rows[0]["kev"] == 1
    assert {r["asset_id"] for r in rows} == {web["id"], ssh_id, phone_id}

    # SYN signatures and scan reply TTLs reach device identification.
    idents = admin.get(f"{base}/device-identifications", params={"limit": 50}).json()["items"]
    sig = {i["asset_name"]: {s["rule"] for s in i["attributes"]["signals"]} for i in idents}
    assert "tcp.windows" in sig["win-box"]
    assert "tcp.linux" in sig["old-ssh"]
    win_ident = next(i for i in idents if i["asset_name"] == "win-box")
    assert win_ident["os"] == "Windows"
    nmap_win = next(i for i in idents if i["asset_name"] not in ("win-box", "old-ssh", "phone")
                    and "reply.ttl128" in sig[i["asset_name"]])  # fmt: skip
    assert nmap_win["os"] == "Windows"

    # Isolation: another workspace cannot read this asset's matches.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    assert (
        admin.get(f"/api/v1/workspaces/{other['id']}/assets/{win_id}/vulnerabilities").status_code
        == 404
    )

    # Deleting a set removes its data and is audited.
    kev_id = sets["known_exploited_vulnerabilities.json"]["id"]
    assert admin.delete(f"/api/v1/admin/vuln-data/{kev_id}").status_code == 204
    again = admin.get(f"{base}/assets/{web['id']}/vulnerabilities").json()
    assert all(m["kev"] is None for m in again["matches"])


# --- pure functions ------------------------------------------------------------------------


def _range(**kw: str) -> Any:
    d = {"version": "*", "version_update": "*", "start_including": "", "start_excluding": "",
         "end_including": "", "end_excluding": ""}  # fmt: skip
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_version_ordering_and_ranges() -> None:
    from cartographer.core.vulns import in_range, vkey

    assert vkey("10.0") == vkey("10.0.0")
    assert vkey("1.0rc1") < vkey("1.0") < vkey("1.0.1")
    assert vkey("9.3") < vkey("9.3p2") < vkey("9.4")
    assert vkey("2.4.9") < vkey("2.4.49")
    assert in_range("8.9p1", _range(start_including="8.5p1", end_excluding="9.8p1"))[0]
    assert not in_range("9.8p1", _range(start_including="8.5p1", end_excluding="9.8p1"))[0]
    assert in_range("9.8", _range(end_including="9.8"))[0]
    assert not in_range("4.4", _range(start_excluding="4.4"))[0]
    # Exact versions: an update of "*" covers 8.9p1; "-" means the release with no update.
    assert in_range("8.9p1", _range(version="8.9"))[0]
    assert in_range("8.9p1", _range(version="8.9", version_update="p1"))[0]
    assert not in_range("8.9p1", _range(version="8.9", version_update="-"))[0]
    assert not in_range("8.9p1", _range(version="-"))[0]
    assert in_range("1.2", _range()) == (True, "all versions are listed as affected")


def test_nvd_stream_parser_reads_large_and_split_records(tmp_path: Path) -> None:
    from cartographer.core import vulns

    items = [_cve(f"CVE-2024-{i:05d}", 5.0, [_nodes(_cpe(OPENSSH, versionEndExcluding="9.3"))])
             for i in range(1, 400)]  # fmt: skip
    path = tmp_path / "nvdcve-2.0-2024.json.gz"
    path.write_bytes(_feed(items, "x"))
    assert vulns.kind_of(path) == "nvd"
    with vulns._open(path) as fh:
        parsed = [vulns.parse_nvd(i) for i in vulns._stream_array(fh, "vulnerabilities")]
    assert len(parsed) == 399 and parsed[-1] is not None
    assert parsed[-1][0]["cve_id"] == "CVE-2024-00399"
    truncated = tmp_path / "cut.json"
    truncated.write_bytes(gzip.decompress(path.read_bytes())[:5000])
    with pytest.raises(vulns.ReferenceError), vulns._open(truncated) as fh:
        list(vulns._stream_array(fh, "vulnerabilities"))


def test_tcp_stack_rules() -> None:
    from cartographer.core.device_rules import initial_ttl, tcp_stack

    assert initial_ttl(126) == 128 and initial_ttl(64) == 64 and initial_ttl(250) == 255
    assert initial_ttl(90) is None  # 38 hops from 128: not plausible on a LAN
    assert tcp_stack(128, 64240, 8, False)[0] == "tcp.windows"  # type: ignore[index]
    assert tcp_stack(127)[0] == "tcp.ttl128"  # type: ignore[index]
    assert tcp_stack(64, 65160, 7, True)[2] == {"os": "Linux"}  # type: ignore[index]
    assert tcp_stack(64, 65535, 6, True)[2] == {"os": "BSD family"}  # type: ignore[index]
    assert tcp_stack(64) is None  # TTL 64 alone says too little
    assert tcp_stack(254)[2] == {"device_class": "network"}  # type: ignore[index]


def test_bsd_family_supports_apple_and_playstation() -> None:
    from cartographer.core.device_id import Signal, resolve

    signals = [
        Signal("TCP SYN signature", "tcp.bsd", "x", 0.8, {"os": "BSD family"}, ""),
        Signal("HTTP user agent", "ua.ps5", "y", 1.4, {"os": "PlayStation system software"}, ""),
    ]
    out = resolve(signals)["os"]
    assert out["value"] == "PlayStation system software"
    assert not out.get("contested")


def test_ja4_operator_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cartographer.core import ja4
    from cartographer.core.settings import get_settings

    monkeypatch.setattr(get_settings(), "reference_dir", str(tmp_path))
    assert ja4.table() == {}
    fp = "t13d1516h2_8daaf6152771_e5627efa2ab1"
    (tmp_path / "ja4db.json").write_text(json.dumps([
        {"application": "Chromium Browser", "library": None, "os": "Windows", "device": None,
         "verified": True, "ja4_fingerprint": fp, "ja4s_fingerprint": "ignored"},
        {"application": "<script>x</script>", "ja4_fingerprint": "not-a-ja4"},
    ]), "utf-8")  # fmt: skip
    (tmp_path / "ja4.csv").write_text(f"JA4,application,os,device\n{fp},Chrome,,PlayStation 5\n")
    entries = ja4.table()[fp]
    assert len(ja4.table()) == 1 and len(entries) == 2
    assert ja4.os_claim(entries[0]) == "Windows" and entries[0].verified
    assert ja4.os_claim(entries[1]) == "PlayStation system software"
    assert ja4.status()["fingerprints"] == 1


def test_zeek_tcp_syn_log_and_nmap_reply_ttls(tmp_path: Path) -> None:
    from cartographer.core.parsers import nmap_xml, zeek_log

    log = tmp_path / "tcp_syn.log"
    log.write_text(
        json.dumps({"ts": 1.0, "uid": "C1", "id.orig_h": "10.0.0.1", "id.orig_p": 5,
                    "id.resp_h": "10.0.0.2", "id.resp_p": 22, "host": "10.0.0.1",
                    "is_orig": True, "ttl": 128, "win_size": 64240, "win_scale": 8}) + "\n"
    )  # fmt: skip
    recs = list(zeek_log.records(log, "something.json"))
    assert recs[0]["_log"] == "tcp_syn"
    xml = tmp_path / "scan.xml"
    xml.write_bytes(NMAP)
    hosts = nmap_xml.parse(xml).hosts
    ttls = {h.label: h.data.get("reply_ttls") for h in hosts}
    assert ttls["192.0.2.11"] == [
        {"reason": "echo-reply", "ttl": 126, "count": 1},
        {"reason": "syn-ack", "ttl": 126, "count": 1},
    ]
