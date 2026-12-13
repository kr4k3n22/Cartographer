from pathlib import Path

import pytest

from cartographer.core.evidence import detect_format, safe_filename
from cartographer.core.models import EvidenceFormat
from cartographer.core.parsers import ParseError, inventory_csv, nmap_xml

FIXTURES = Path(__file__).parent / "fixtures"


def test_nmap_parses_hosts_ports_and_os() -> None:
    result = nmap_xml.parse(FIXTURES / "nmap_small.xml")
    assert result.stats["hosts_up"] == 2
    assert result.stats["hosts_skipped"] == 1
    gw, plc = result.hosts
    assert gw.label == "gw.example.test"
    assert ("mac", "00:00:5E:00:53:01") in gw.identifiers
    assert ("fqdn", "gw.example.test") in gw.identifiers
    assert [(s.port, s.state) for s in gw.services] == [(22, "open"), (443, "open")]
    assert gw.services[0].product == "OpenSSH"
    assert gw.data["os_guesses"][0]["accuracy"] == 96
    assert gw.data["port_state_counts"]["closed"] == 997
    assert gw.observed_at is not None and gw.observed_at.year == 2025
    assert plc.label == "192.0.2.5" and plc.services[0].port == 502


def test_nmap_rejects_entities_and_dtds(tmp_path: Path) -> None:
    bomb = tmp_path / "bomb.xml"
    bomb.write_text(
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><nmaprun>&lol2;</nmaprun>'
    )
    with pytest.raises(ParseError, match="unsafe"):
        nmap_xml.parse(bomb)
    xxe = tmp_path / "xxe.xml"
    xxe.write_text(
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        "<nmaprun><host>&x;</host></nmaprun>"
    )
    with pytest.raises(ParseError, match="unsafe"):
        nmap_xml.parse(xxe)


def test_nmap_accepts_the_doctype_nmap_writes(tmp_path: Path) -> None:
    whole = (FIXTURES / "nmap_small.xml").read_text()
    body = whole.split("?>", 1)[1]
    real = tmp_path / "real.xml"
    real.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
        '<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>' + body
    )
    assert len(nmap_xml.parse(real).hosts) == len(nmap_xml.parse(FIXTURES / "nmap_small.xml").hosts)


def test_nmap_rejects_truncated_and_foreign_xml(tmp_path: Path) -> None:
    whole = (FIXTURES / "nmap_small.xml").read_text()
    cut = tmp_path / "cut.xml"
    cut.write_text(whole[: len(whole) // 2])
    with pytest.raises(ParseError, match="Malformed"):
        nmap_xml.parse(cut)
    other = tmp_path / "other.xml"
    other.write_text("<?xml version='1.0'?><svg><host/></svg>")
    with pytest.raises(ParseError, match="Not Nmap XML"):
        nmap_xml.parse(other)


def test_inventory_csv_rows_and_bad_identifiers(tmp_path: Path) -> None:
    f = tmp_path / "inv.csv"
    f.write_text(
        "name,type,ip,mac,segment,criticality\n"
        "dc01,Domain Controller,192.0.2.10,00-00-5e-00-53-10,Servers,high\n"
        "bad,server,999.1.1.1,,,\n"
        ",server,192.0.2.11,,,\n"
    )
    result = inventory_csv.parse(f)
    assert result.stats == {"rows": 3, "hosts": 1, "rows_skipped": 2}
    host = result.hosts[0]
    assert host.data["reported_type"] == "domain_controller"
    assert ("mac", "00:00:5e:00:53:10") in host.identifiers
    assert any("Row 3" in w for w in result.warnings)


def test_detect_format_uses_content() -> None:
    head = (FIXTURES / "nmap_small.xml").read_bytes()[:8192]
    assert detect_format(head, "scan.txt") == EvidenceFormat.NMAP_XML
    assert detect_format(b"name,ip\nx,192.0.2.1\n", "x.txt") == EvidenceFormat.INVENTORY_CSV
    assert detect_format(b"\x89PNG\r\n\x1a\n\x00\x00", "scan.xml") == EvidenceFormat.UNKNOWN
    assert detect_format(b"<html><body>hi</body></html>", "a.xml") == EvidenceFormat.UNKNOWN


def test_safe_filename_strips_paths_and_controls() -> None:
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("C:\\Users\\x\\scan\x00.xml") == "scan.xml"
    assert safe_filename("...") == "upload"
