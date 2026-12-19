import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conftest import Client, member, requires_db
from test_baselines import _push

T0 = datetime(2026, 11, 2, 18, tzinfo=UTC)
WIN, PS5, TV, PHONE, QUIET = (
    "192.168.0.20", "192.168.0.31", "192.168.0.40", "192.168.0.50", "192.168.0.60",
)  # fmt: skip


def _rec(n: int, path: str, orig: str, resp: str, port: int, **fields: Any) -> str:
    ts = (T0 + timedelta(minutes=n)).timestamp()
    return json.dumps(
        {"_path": path, "ts": ts, "uid": f"C{path}{n}", "id.orig_h": orig, "id.orig_p": 50000 + n,
         "id.resp_h": resp, "id.resp_p": port, **fields}
    )  # fmt: skip


def _dhcp(n: int, mac: str, ip: str, host: str, vendor_class: str = "") -> str:
    return _rec(
        n, "dhcp", ip, "192.168.0.1", 67, mac=mac, assigned_addr=ip, host_name=host,
        msg_types=["REQUEST", "ACK"], client_software=vendor_class,
    )  # fmt: skip


def _conn(n: int, orig: str, resp: str, port: int) -> str:
    return _rec(
        n, "conn", orig, resp, port, proto="tcp", duration=1.0, orig_bytes=10, resp_bytes=20,
        conn_state="SF",
    )  # fmt: skip


def _records() -> bytes:
    lines = [
        # A Windows PC: default name, Windows DHCP client, Windows services, RPC and SMB.
        _dhcp(1, "3c:7c:3f:11:22:33", WIN, "DESKTOP-4KQ7Z2M", "MSFT 5.0"),
        _rec(2, "http", WIN, "93.184.215.14", 80, method="GET", host="ctldl.windowsupdate.com",
             uri="/x.cab", status_code=200, user_agent="Microsoft-CryptoAPI/10.0"),
        _rec(3, "dns", WIN, "192.168.0.1", 53, query="www.msftconnecttest.com", qtype_name="A",
             answers=["13.107.4.52"], rcode_name="NOERROR"),
        _conn(4, PHONE, WIN, 445),
        _conn(5, PHONE, WIN, 135),
        # A PlayStation 5: Sony Interactive Entertainment MAC, its browser, PSN look-ups.
        _dhcp(10, "f4:64:12:aa:bb:cc", PS5, "PS5-123"),
        _rec(11, "http", PS5, "23.1.2.3", 80, method="GET", host="example.net", uri="/",
             status_code=200, user_agent="Mozilla/5.0 (PlayStation; PlayStation 5/2.26) "
             "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0 Safari/605.1.15"),
        _rec(12, "ssl", PS5, "52.1.2.3", 443, server_name="auth.api.np.playstation.net",
             version="TLSv13", established=True),
        # A Samsung TV: Tizen user agent, its mDNS announcement, its remote control ports.
        _rec(20, "http", TV, "23.4.5.6", 80, method="GET", host="time.samsungcloudsolution.com",
             uri="/", status_code=200, user_agent="Mozilla/5.0 (SMART-TV; LINUX; Tizen 6.0) "
             "AppleWebKit/537.36 (KHTML, like Gecko) 76.0.3809.146/6.0 TV Safari/537.36"),
        _rec(21, "dns", TV, "224.0.0.251", 5353, query="_airplay._tcp.local", qtype_name="PTR",
             answers=["[TV] Samsung Q80 Series (55)._airplay._tcp.local"], rcode_name="NOERROR"),
        _conn(22, PHONE, TV, 8001),
        _conn(23, PHONE, TV, 8002),
        # A phone that only asks for Cast devices: a query, not an announcement.
        _rec(30, "dns", PHONE, "224.0.0.251", 5353, query="_googlecast._tcp.local",
             qtype_name="PTR", answers=[], rcode_name=""),
        _rec(31, "http", PHONE, "23.9.9.9", 80, method="GET", host="example.org", uri="/",
             status_code=200, user_agent="Dalvik/2.1.0 (Linux; U; Android 14; SM-S911B "
             "Build/UP1A.231005.007)"),
        _dhcp(32, "da:a1:19:00:00:01", PHONE, "Galaxy-S23", "android-dhcp-14"),
        # Something on the network that never says anything about itself.
        _conn(40, QUIET, "192.168.0.1", 53),
    ]  # fmt: skip
    return ("\n".join(lines) + "\n").encode()


def _asset(admin: Client, base: str, name: str, ip: str, kind: str = "unknown") -> str:
    r = admin.post(
        f"{base}/assets",
        json={"name": name, "asset_type": kind, "identifiers": [{"kind": "ipv4", "value": ip}]},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["asset"]["id"])


@requires_db
def test_device_identification_and_review(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    ids = {
        "win": _asset(admin, base, "host-20", WIN),
        "ps5": _asset(admin, base, "host-31", PS5),
        "tv": _asset(admin, base, "living-room", TV),
        "phone": _asset(admin, base, "host-50", PHONE, "mobile_device"),
        "quiet": _asset(admin, base, "host-60", QUIET),
    }
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _records())
    assert inline_worker == ["succeeded"]

    reviewer = member(api, admin, ws, "reviewer")
    assert reviewer.post(f"{base}/device-identifications", json={}).status_code == 403
    r = admin.post(f"{base}/device-identifications", json={})
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["identified"] == 5
    assert datetime.fromisoformat(run["window_end"]) > T0

    items = reviewer.get(f"{base}/device-identifications", params={"limit": 50}).json()["items"]
    by = {i["asset_name"]: i for i in items}
    win, ps5, tv, phone, quiet = (
        by["host-20"],
        by["host-31"],
        by["living-room"],
        by["host-50"],
        by["host-60"],
    )

    assert win["os"] == "Windows" and win["device_class"] == "computer"
    assert win["label"] == "Windows computer" and win["suggested_type"] == "workstation"
    sources = {s["source"] for s in win["attributes"]["signals"]}
    assert {"DHCP vendor class", "HTTP user agent", "DNS lookup", "Answered ports"} <= sources
    assert any(s["evidence_ids"] for s in win["attributes"]["signals"])
    # Values seen are kept as text, with the rule that used them.
    ua = next(s for s in win["attributes"]["signals"] if s["source"] == "HTTP user agent")
    assert ua["observed"] == "Microsoft-CryptoAPI/10.0" and ua["rule"] == "ua.windows_service"

    assert ps5["label"] == "Sony PlayStation 5" and ps5["device_class"] == "game_console"
    assert ps5["vendor"] == "Sony" and ps5["suggested_type"] == "game_console"
    assert any(s["source"] == "MAC vendor" for s in ps5["attributes"]["signals"])
    assert ps5["confidence"] > 0.85

    assert tv["device_class"] == "tv" and tv["vendor"] == "Samsung" and tv["os"] == "Tizen"
    assert (
        tv["model"] == "Q80 Series (55-inch)" and tv["label"] == "Samsung Q80 Series (55-inch) TV"
    )
    assert tv["os_version"] == "Tizen 6.0 (2021 TV model year)"
    assert tv["state"] == "pending" and tv["suggested_type"] == "tv"

    # Already typed by an analyst: shown for reference, nothing to review.
    assert phone["state"] == "informational" and phone["suggested_type"] == ""
    assert phone["os"] == "Android" and phone["vendor"] == "Samsung"
    assert phone["os_version"] == "Android 14" and phone["model"] == "SM-S911B"
    # Asking for Cast devices does not make the phone one.
    assert not any(s["rule"] == "mdns:_googlecast" for s in phone["attributes"]["signals"])
    # A randomized MAC is noted and not looked up.
    assert phone["basis"]["random_macs"] == 1

    assert (
        quiet["label"] == "" and quiet["device_class"] == "" and quiet["state"] == "informational"
    )
    assert quiet["basis"]["missing"]

    # The asset list and the map carry the newest identification, marked inferred.
    assets = admin.get(f"{base}/assets", params={"limit": 50}).json()["items"]
    dev = {a["name"]: a["device"] for a in assets}
    assert dev["host-31"]["label"] == "Sony PlayStation 5" and dev["host-31"]["inferred"] is True
    assert dev["host-31"]["level"] == "high"
    assert dev["host-60"] is None
    # Nothing about the asset changed yet.
    assert admin.get(f"{base}/assets/{ids['ps5']}").json()["asset_type"] == "unknown"

    assert (
        reviewer.post(f"{base}/device-identifications/{ps5['id']}/accept", json={}).status_code
        == 403
    )
    r = admin.post(f"{base}/device-identifications/{ps5['id']}/accept", json={"note": "it is"})
    assert r.status_code == 200 and r.json()["state"] == "accepted"
    assert admin.get(f"{base}/assets/{ids['ps5']}").json()["asset_type"] == "game_console"
    assert (
        admin.post(f"{base}/device-identifications/{ps5['id']}/accept", json={}).status_code == 409
    )

    r = admin.post(f"{base}/device-identifications/{tv['id']}/reject", json={"note": "a monitor"})
    assert r.status_code == 200 and r.json()["state"] == "rejected"
    # Running again does not ask about the rejected type, and supersedes undecided rows.
    r = admin.post(f"{base}/device-identifications", json={"asset_ids": [ids["tv"], ids["win"]]})
    assert r.status_code == 201 and r.json()["identified"] == 2
    latest = admin.get(
        f"{base}/device-identifications", params={"asset_id": ids["tv"], "limit": 1}
    ).json()["items"][0]
    assert latest["state"] == "informational" and latest["basis"]["previously_rejected"] == "tv"
    old_win = admin.get(f"{base}/device-identifications", params={"state": "superseded"}).json()
    assert any(i["id"] == win["id"] for i in old_win["items"])

    actions = [
        e["action"] for e in admin.get(f"{base}/audit", params={"limit": 50}).json()["items"]
    ]
    assert "device_identification.run" in actions
    assert "device_identification.accepted" in actions
    assert "device_identification.rejected" in actions

    # Another workspace cannot see or decide these.
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    obase = f"/api/v1/workspaces/{other['id']}"
    assert admin.get(f"{obase}/device-identifications").json()["total"] == 0
    assert (
        admin.post(f"{obase}/device-identifications/{win['id']}/reject", json={}).status_code == 404
    )
    assert (
        admin.post(f"{obase}/device-identifications", json={"asset_ids": [ids["win"]]}).status_code
        == 404
    )


def test_nmap_service_hints_are_kept(tmp_path: Any) -> None:
    from cartographer.core.parsers import nmap_xml

    xml = tmp_path / "scan.xml"
    xml.write_text(
        '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" version="7.95" start="1">'
        '<host><status state="up" reason="syn-ack"/><address addr="192.168.0.9" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="445"><state state="open"/>'
        '<service name="microsoft-ds" product="Microsoft Windows SMB" ostype="Windows" '
        'method="probed"><cpe>cpe:/o:microsoft:windows</cpe></service></port>'
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
        "</ports></host></nmaprun>"
    )
    host = nmap_xml.parse(xml).hosts[0]
    assert host.data["service_hints"] == [
        {"port": 445, "protocol": "tcp", "ostype": "Windows", "devicetype": "",
         "hostname": "", "cpe": ["cpe:/o:microsoft:windows"]}
    ]  # fmt: skip


def test_rules_without_a_database() -> None:
    from cartographer.core import device_id as d
    from cartographer.core import device_rules as rules
    from cartographer.core import oui

    assert oui.lookup("f4:64:12:00:00:01") is not None
    assert oui.lookup("da:a1:19:00:00:01") is None  # locally administered
    assert oui.locally_administered("da:a1:19:00:00:01")

    f = d.Facts()
    xbox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox Series X) Edge/20"
    d._rule_signals(f, "HTTP user agent", rules.USER_AGENT, xbox, 1, [])
    r = d.identify(f)
    # The Xbox browser says "Windows NT 10.0" too; it is not read as Windows.
    assert r["label"] == "Microsoft Xbox Series X" and r["os"] == "Xbox system software"

    f = d.Facts()
    f.names["brw0080927afbcd"] = "DHCP host name"
    for n in list(f.names):
        d._rule_signals(f, "Host name", rules.HOSTNAME, n, 1, [])
    d._mdns(f, "", ["Brother HL-L2350DW._ipp._tcp.local",
                    "TXT 40 ty=Brother HL-L2350DW series usb_MFG=Brother"], 1, [])  # fmt: skip
    r = d.identify(f)
    assert r["device_class"] == "printer" and r["vendor"] == "Brother"
    assert r["model"] == "Brother HL-L2350DW series"

    # Two makers' signals disagree: both are kept, and the attribute says it is contested.
    f = d.Facts()
    d._rule_signals(f, "Host name", rules.HOSTNAME, "roku-ultra", 1, [])
    d._rule_signals(f, "Host name", rules.HOSTNAME, "chromecast-hall", 1, [])
    vendor = d.identify(f)["attributes"]["values"]["vendor"]
    assert vendor["contested"] and len(vendor["candidates"]) == 2
