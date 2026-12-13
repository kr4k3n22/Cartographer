"""M4 historical imports: Zeek logs, flow CSV exports with mapping profiles, lineage, and
comparison of time windows."""

import gzip
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, make_user, requires_db

from cartographer.core.models import EvidenceFormat
from cartographer.core.parsers import ParseError, flow_csv, zeek_log

FIXTURES = Path(__file__).parent / "fixtures"

CONN_TSV = (FIXTURES / "zeek_conn.log").read_text()

DNS_JSON = (
    json.dumps(
        {
            "ts": 1765540799.5,
            "uid": "C9",
            "id.orig_h": "10.1.0.5",
            "id.orig_p": 5353,
            "id.resp_h": "10.1.0.53",
            "id.resp_p": 53,
            "proto": "udp",
            "query": "fs.corp.test",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["10.1.0.10"],
        }
    )
    + "\n"
)

CIM_PAIRS = (FIXTURES / "splunk_tstats_pairs.csv").read_text()

FIREWALL = (
    "when,from,to,dport,proto,sent,recv\n"
    "2025-12-12 08:00:00,10.3.0.5,10.3.0.9,1433,6,1200,64000\n"
    "2025-12-12 08:05:00,10.3.0.6,10.3.0.9,1433,6,800,32000\n"
)


# --- parsers --------------------------------------------------------------------------------


def test_zeek_tsv_log(tmp_path: Path) -> None:
    path = tmp_path / "conn.log"
    path.write_text(CONN_TSV)
    assert zeek_log.sniff(path.read_bytes()[:8192])
    recs = list(zeek_log.records(path, "conn.log"))
    summary = recs.pop()["_summary"]
    assert summary["log_records"] == {"conn": 3}
    assert "Skipped 1 lines" in summary["warnings"][0]
    first, second, third = recs
    assert first["_log"] == "conn" and first["ts"] == 1765540800.0
    assert first["id.resp_p"] == 445 and first["local_orig"] is True
    assert second["service"] is None and second["duration"] is None
    assert third["tunnel_parents"] == ["Ca", "Cb"] and third["local_resp"] is False


def test_zeek_json_gzip_log(tmp_path: Path) -> None:
    path = tmp_path / "upload"
    path.write_bytes(gzip.compress(DNS_JSON.encode()))
    assert zeek_log.sniff(path.read_bytes()[:8192])
    recs = list(zeek_log.records(path, "dns.2025-12-12-12-00-00.log.gz"))
    assert recs[0]["_log"] == "dns" and recs[0]["query"] == "fs.corp.test"
    assert recs[-1]["_summary"]["log_records"] == {"dns": 1}
    path.write_bytes(gzip.compress(DNS_JSON.encode())[:-12])  # truncated archive
    with pytest.raises(ParseError, match="damaged or truncated"):
        list(zeek_log.records(path, "dns.log.gz"))


def test_zeek_log_detection_is_by_content() -> None:
    from cartographer.core.evidence import detect_format

    assert detect_format(CONN_TSV.encode(), "anything.txt") == EvidenceFormat.ZEEK_LOG
    assert detect_format(gzip.compress(DNS_JSON.encode()), "x") == EvidenceFormat.ZEEK_LOG
    assert detect_format(b'{"hello": 1}\n', "conn.log") == EvidenceFormat.UNKNOWN


def test_flow_profiles_detect_and_resolve() -> None:
    assert flow_csv.detect(CIM_PAIRS.splitlines()[0].split(",")) == "splunk_cim_traffic"
    zeek_cols = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]
    assert flow_csv.detect(zeek_cols) == "splunk_zeek_conn"
    assert flow_csv.detect(["timestamp", "source", "destination", "bytes"]) == "generic_flow"
    assert flow_csv.detect(FIREWALL.splitlines()[0].split(",")) is None
    with pytest.raises(ParseError, match=r"Source \(originator\) IP address"):
        flow_csv.resolve(["when", "to"], {"ts": "when", "dst_ip": "to"})


def test_flow_csv_records(tmp_path: Path) -> None:
    path = tmp_path / "pairs.csv"
    path.write_text(CIM_PAIRS)
    mapping = {k: list(v) for k, v in flow_csv.BUILTIN["splunk_cim_traffic"].columns.items()}
    recs = list(flow_csv.records(path, mapping, "CIM"))
    summary = recs.pop()["_summary"]
    assert summary["rows"] == 5 and summary["skipped_rows"] == 1
    assert "lines 6" in summary["warnings"][0]
    assert [r["_count"] for r in recs] == [10, 3, 40, 2]
    assert recs[0]["_last_ts"] == 1765580000.0 and recs[0]["service"] == "ssl"
    assert recs[0]["id.orig_p"] == 0  # tstats by pair drops source ports

    fw = tmp_path / "fw.csv"
    fw.write_text(FIREWALL)
    recs = list(flow_csv.records(fw, {"ts": "when", "src_ip": "from", "dst_ip": "to",
                                      "proto": "proto"}, "fw"))  # fmt: skip
    assert recs[0]["proto"] == "tcp"  # protocol number 6
    assert any("read as UTC" in w for w in recs[-1]["_summary"]["warnings"])


# --- API ------------------------------------------------------------------------------------


def upload(client: Client, ws: str, data: bytes, name: str) -> dict[str, Any]:
    r = client.post(
        f"/api/v1/workspaces/{ws}/evidence",
        params={"filename": name},
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert r.status_code == 201, r.text
    return dict(r.json()["evidence"])


def job(client: Client, ws: str, ev: dict[str, Any]) -> dict[str, Any]:
    return dict(client.get(f"/api/v1/workspaces/{ws}/evidence/{ev['id']}").json()["latest_job"])


@requires_db
def test_zeek_logs_import(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ev = upload(admin, ws, CONN_TSV.encode(), "conn.log")
    assert ev["detected_format"] == "zeek_log" and inline_worker == ["succeeded"]
    j = job(admin, ws, ev)
    assert j["stats"]["conversations"] == 3 and j["stats"]["log_records"] == {"conn": 3}
    assert any("Skipped 1 lines" in w for w in j["warnings"])

    obs = {
        o["data"]["addresses"][0]["value"]: o
        for o in admin.get(f"{base}/observations").json()["items"]
    }
    # 203.0.113.9 was outside the sensor's local networks, so it is not proposed.
    assert set(obs) == {"10.1.0.5", "10.1.0.6", "10.1.0.10", "10.1.0.11"}
    assert [s["port"] for s in obs["10.1.0.10"]["services"]] == [445]
    assert obs["10.1.0.11"]["services"] == []  # S0: no answer

    dns = upload(admin, ws, gzip.compress(DNS_JSON.encode()), "dns.2025-12-12.log.gz")
    assert dns["detected_format"] == "zeek_log" and inline_worker[-1] == "succeeded"
    assert any("No IP conversations" in w for w in job(admin, ws, dns)["warnings"])
    events = admin.get(f"{base}/traffic/events", params={"protocol": "dns"}).json()
    assert events["items"][0]["summary"] == "fs.corp.test A → 10.1.0.10"


@requires_db
def test_flow_csv_import_and_counts(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ev = upload(admin, ws, CIM_PAIRS.encode(), "tstats_pairs.csv")
    assert ev["detected_format"] == "flow_csv" and inline_worker == ["succeeded"]
    j = job(admin, ws, ev)
    assert j["options"]["profile"] == "splunk_cim_traffic"
    assert j["stats"]["source_records"] == 55 and j["stats"]["skipped_rows"] == 1

    s = admin.get(f"{base}/traffic/summary").json()
    assert s["conversations"] == 55 and s["rows"] == 4
    assert s["sources"][0]["filename"] == "tstats_pairs.csv" and s["sources"][0]["records"] == 55
    comms = admin.get(f"{base}/traffic/communications").json()
    https = next(c for c in comms if c["resp_p"] == 443)
    assert https["conversations"] == 50 and https["answered"] == 50
    conv = admin.get(f"{base}/traffic/conversations", params={"port": 443}).json()["items"][0]
    assert conv["record_count"] == 10 and conv["last_ts"] is not None
    detail = admin.get(f"{base}/traffic/conversations/{conv['id']}").json()
    assert detail["packets"]["is_capture"] is False
    assert (
        detail["packets"]["bpf_filter"] == "tcp and host 10.2.0.5 and host 10.2.0.10 and port 443"
    )

    # Time filters use each row's time range.
    day1 = {"start": "2025-12-12T00:00:00Z", "end": "2025-12-13T00:00:00Z"}
    assert admin.get(f"{base}/traffic/summary", params=day1).json()["conversations"] == 13
    bad = admin.get(f"{base}/traffic/summary", params={"start": day1["end"], "end": day1["start"]})
    assert bad.status_code == 422


@requires_db
def test_custom_profile_for_unrecognized_csv(
    api: Callable[[], Any], admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ev = upload(admin, ws, FIREWALL.encode(), "fw.csv")
    # No built-in profile fits, so it was treated as an inventory CSV and that import failed.
    assert ev["detected_format"] == "inventory_csv" and inline_worker == ["failed"]
    cols = admin.get(f"{base}/evidence/{ev['id']}/columns").json()
    assert cols["columns"] == ["when", "from", "to", "dport", "proto", "sent", "recv"]
    assert cols["detected_profile"] is None and cols["required"] == ["ts", "src_ip", "dst_ip"]

    r = admin.post(f"{base}/import-profiles", json={"name": "Plant firewall", "mapping": {
        "ts": "when", "src_ip": "from"}})  # fmt: skip
    assert r.status_code == 422
    mapping = {"ts": "when", "src_ip": "from", "dst_ip": "to", "dst_port": "dport",
               "proto": "proto", "bytes_out": "sent", "bytes_in": "recv"}  # fmt: skip
    r = admin.post(f"{base}/import-profiles", json={"name": "Plant firewall", "mapping": mapping})
    assert r.status_code == 201, r.text
    profile = r.json()
    dup = admin.post(f"{base}/import-profiles", json={"name": "Plant firewall", "mapping": mapping})
    assert dup.status_code == 409
    listed = admin.get(f"{base}/import-profiles").json()
    assert [p["id"] for p in listed if p["builtin"]] == list(flow_csv.BUILTIN)
    assert any(p["id"] == profile["id"] for p in listed)

    choice = {"format": "flow_csv", "profile": profile["id"]}
    r = admin.post(f"{base}/evidence/{ev['id']}/parse", json=choice)
    assert r.status_code == 200, r.text
    assert inline_worker == ["failed", "succeeded"]
    j = job(admin, ws, ev)
    assert j["parser"] == "flow_csv" and j["options"]["mapping"]["ts"] == "when"
    assert any("read as UTC" in w for w in j["warnings"])
    assert admin.get(f"{base}/traffic/summary").json()["bytes"] == 1200 + 64000 + 800 + 32000

    # Deleting the profile leaves the finished import untouched.
    assert admin.delete(f"{base}/import-profiles/{profile['id']}").status_code == 204
    assert job(admin, ws, ev)["options"]["profile_name"] == "Plant firewall"

    # A profile from another workspace cannot be used, and only CSVs can be reinterpreted.
    other = Client(api, *make_user(admin=True))
    other_ws = other.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    theirs = other.post(f"/api/v1/workspaces/{other_ws}/import-profiles",
                        json={"name": "x", "mapping": mapping}).json()  # fmt: skip
    ev2 = upload(admin, ws, FIREWALL.replace("10.3.0.6", "10.3.0.7").encode(), "fw2.csv")
    r = admin.post(f"{base}/evidence/{ev2['id']}/parse",
                   json={"format": "flow_csv", "profile": theirs["id"]})  # fmt: skip
    assert r.status_code == 422
    binary = upload(admin, ws, b"\x00\x01binary,data\n" * 10, "blob.bin")
    assert admin.get(f"{base}/evidence/{binary['id']}/columns").status_code == 422
    r = admin.post(f"{base}/evidence/{binary['id']}/parse", json={"format": "flow_csv"})
    assert r.status_code == 422
    nmap = upload(admin, ws, (FIXTURES / "nmap_small.xml").read_bytes(), "scan.xml")
    r = admin.post(f"{base}/evidence/{nmap['id']}/parse", json={"format": "flow_csv"})
    assert r.status_code == 422

    templates = admin.get(f"{base}/import-templates").json()
    assert all(t["profile"] in flow_csv.BUILTIN for t in templates)
    assert any("tstats" in t["query"] for t in templates)


@requires_db
def test_lineage_prevents_double_counting(
    api: Callable[[], Any], admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    parent = upload(admin, ws, CONN_TSV.encode(), "conn.log")
    # The same connections exported again through Splunk.
    export = (
        "ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,service,orig_bytes,resp_bytes,"
        "conn_state\n"
        "1765540800,C1,10.1.0.5,50000,10.1.0.10,445,tcp,smb,100,2000,SF\n"
        "1765540900,C2,10.1.0.5,50001,10.1.0.11,22,tcp,,0,0,S0\n"
    )
    child = upload(admin, ws, export.encode(), "splunk_conn.csv")
    assert child["detected_format"] == "flow_csv"
    assert admin.get(f"{base}/traffic/summary").json()["conversations"] == 5

    r = admin.patch(f"{base}/evidence/{child['id']}", json={"derived_from_id": parent["id"]})
    assert r.status_code == 200 and r.json()["derived_from_id"] == parent["id"]
    s = admin.get(f"{base}/traffic/summary").json()
    assert s["conversations"] == 3 and s["excluded_records"] == 2
    assert [x["filename"] for x in s["sources"]] == ["conn.log"]
    assert (
        admin.get(f"{base}/traffic/summary", params={"include_derived": True}).json()[
            "conversations"
        ]
        == 5
    )
    # Selecting the derived evidence itself still shows its records.
    own = admin.get(f"{base}/traffic/summary", params={"evidence_id": child["id"]}).json()
    assert own["conversations"] == 2

    # Lineage cannot loop or point outside the workspace.
    r = admin.patch(f"{base}/evidence/{parent['id']}", json={"derived_from_id": child["id"]})
    assert r.status_code == 422
    r = admin.patch(f"{base}/evidence/{child['id']}", json={"derived_from_id": child["id"]})
    assert r.status_code == 422
    other = Client(api, *make_user(admin=True))
    other_ws = other.post("/api/v1/workspaces", json={"name": "Other"}).json()["id"]
    elsewhere = upload(other, other_ws, CIM_PAIRS.encode(), "x.csv")
    r = admin.patch(f"{base}/evidence/{child['id']}", json={"derived_from_id": elsewhere["id"]})
    assert r.status_code == 422
    audit = admin.get(f"{base}/audit", params={"object_id": child["id"]}).json()["items"]
    assert any(e["action"] == "evidence.updated" for e in audit)


@requires_db
def test_compare_time_windows(
    admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    upload(admin, ws, CIM_PAIRS.encode(), "tstats_pairs.csv")
    r = admin.get(
        f"{base}/traffic/compare",
        params={
            "a_start": "2025-12-12T00:00:00Z",
            "a_end": "2025-12-13T00:00:00Z",
            "b_start": "2025-12-13T00:00:00Z",
            "b_end": "2025-12-14T00:00:00Z",
        },
    )
    assert r.status_code == 200, r.text
    c = r.json()
    assert (c["a"]["records"], c["a"]["pairs"]) == (13, 2)
    assert (c["b"]["records"], c["b"]["pairs"]) == (42, 2)
    assert [(p["orig_h"], p["resp_p"]) for p in c["new_in_b"]["items"]] == [("10.2.0.7", 3389)]
    assert [(p["orig_h"], p["resp_p"]) for p in c["not_seen_in_b"]["items"]] == [("10.2.0.5", 22)]
    changed = c["changed"]["items"]
    assert len(changed) == 1 and (changed[0]["a_records"], changed[0]["b_records"]) == (10, 40)
    assert c["unchanged"] == 0 and c["truncated"] is False
    assert c["a"]["sources"][0]["filename"] == "tstats_pairs.csv"

    bad = admin.get(
        f"{base}/traffic/compare",
        params={"a_start": "2025-12-13T00:00:00Z", "a_end": "2025-12-12T00:00:00Z",
                "b_start": "2025-12-13T00:00:00Z", "b_end": "2025-12-14T00:00:00Z"},
    )  # fmt: skip
    assert bad.status_code == 422
