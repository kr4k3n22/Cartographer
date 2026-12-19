# ruff: noqa: E501  (Sigma rules are kept as they would be written)
import base64
from typing import Any

import pytest
from conftest import Client, member, requires_db
from test_detections import WINDOW, _load

from cartographer.core import sigma

ENCODED = """
title: Encoded PowerShell
id: 5c7a0f4e-3c55-4b1a-9a4e-0d5d7d4f3b11
status: test
author: Analyst One
level: high
tags: [attack.execution, attack.t1059.001, attack.defense-evasion, attack.t1027]
logsource: {product: windows, category: process_creation}
detection:
  selection_img:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: PowerShell.EXE
  selection_cli:
    CommandLine|contains|windash: ' -enc'
  condition: all of selection_*
"""

CERTUTIL = """
title: Certutil download
level: medium
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains|all: ['urlcache', 'http']
  filter:
    ParentImage|endswith: '\\explorer.exe'
  condition: selection and not filter
"""

NETWORK = """
title: Certutil to the internet
logsource: {product: windows, category: network_connection}
detection:
  selection:
    Image|endswith: certutil.exe
    DestinationPort: 80
  internal:
    DestinationIp|cidr: ['10.0.0.0/8', '192.168.0.0/16']
  condition: selection and not internal
"""


def _sql(rule: str) -> str:
    c = sigma.compile_rule(rule)
    return str(c.where.compile(compile_kwargs={"literal_binds": True}))


def test_compiles_metadata_and_conditions() -> None:
    c = sigma.compile_rule(ENCODED)
    assert c.title == "Encoded PowerShell" and c.level == "high" and c.kind == "process_create"
    assert c.techniques == ["T1059.001", "T1027"]
    assert c.fields_used == ["Image", "OriginalFileName", "CommandLine"]
    sql = _sql(ENCODED)
    # windash: each dash form is tried.
    assert "' /enc'" not in sql and "% /enc%" in sql and "% -enc%" in sql
    assert "NOT" in _sql(CERTUTIL).upper()
    assert "<<=" in _sql(NETWORK)


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("title: x\n", "logsource"),
        ("- a\n- b\n", "mapping"),
        (
            "title: x\nlogsource: {product: linux, category: process_creation}\ndetection: {s: {Image: a}, condition: s}",
            "Windows",
        ),
        (
            "title: x\nlogsource: {product: windows, service: security}\ndetection: {s: {EventID: 1}, condition: s}",
            "security",
        ),
        (
            "title: x\nlogsource: {category: image_load}\ndetection: {s: {Image: a}, condition: s}",
            "image_load",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Foo: a}, condition: s}",
            "Field 'Foo'",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image|gt: 3}, condition: s}",
            "Modifier 'gt'",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: [mimikatz], condition: s}",
            "keyword search",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: s | count() > 5}",
            "Aggregations",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: t}",
            "'t'",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: (s}",
            "not closed",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: 2 of s}",
            "'2 of'",
        ),
        (
            "title: x\nlevel: severe\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: s}",
            "Level",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: !!python/object/apply:os.system [id]}, condition: s}",
            "YAML",
        ),
        (
            "title: x\nlogsource: {category: process_creation}\ndetection: {s: {Image: a}, condition: s}\n---\ntitle: y\n",
            "one rule",
        ),
    ],
)
def test_refuses_what_it_cannot_evaluate(source: str, message: str) -> None:
    with pytest.raises(sigma.SigmaError, match=message):
        sigma.compile_rule(source)


def test_value_helpers() -> None:
    assert sigma._like("a*b?c%d_e\\*f") == "a%b_c\\%d\\_e*f"
    assert sigma._windash("x -a") == ["x -a", "x /a", "x \u2013a", "x \u2014a", "x \u2015a"]
    # base64offset forms appear inside the encoding of the value at any offset.
    for prefix in (b"", b"x", b"xy"):
        enc = base64.b64encode(prefix + b"Invoke-Expression").decode()
        assert any(form in enc for form in sigma._base64_offsets(b"Invoke-Expression"))


@requires_db
def test_sigma_rules_run_with_detections(
    api: Any, admin: Client, workspace: dict[str, Any], inline_worker: list[str]
) -> None:
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    analyst = member(api, admin, ws, "analyst")
    reviewer = member(api, admin, ws, "reviewer")
    _load(admin, base)

    # Check and test work without saving; a reviewer may check but not test or save.
    assert reviewer.post(f"{base}/sigma-rules/check", json={"source": CERTUTIL}).status_code == 200
    assert reviewer.post(f"{base}/sigma-rules/test", json={"source": CERTUTIL}).status_code == 403
    assert reviewer.post(f"{base}/sigma-rules", json={"source": CERTUTIL}).status_code == 403
    bad = analyst.post(f"{base}/sigma-rules/check", json={"source": "title: x\n"})
    assert bad.status_code == 422 and "logsource" in bad.json()["detail"]
    bad_rx = CERTUTIL.replace("Image|endswith: '\\certutil.exe'", "Image|re: '(unclosed'")
    r = analyst.post(f"{base}/sigma-rules", json={"source": bad_rx})
    assert r.status_code == 422 and "Regular expression" in r.json()["detail"]

    t = analyst.post(f"{base}/sigma-rules/test", json={"source": CERTUTIL, "days": 92}).json()
    assert t["matches"] == 1 and t["records"] > 1
    assert "-urlcache" in t["sample"][0]["command_line"] and t["sample"][0]["evidence_id"]

    r = analyst.post(f"{base}/sigma-rules", json={"source": CERTUTIL})
    assert r.status_code == 201, r.text
    rule = r.json()
    assert analyst.post(f"{base}/sigma-rules", json={"source": CERTUTIL}).status_code == 409
    net = analyst.post(f"{base}/sigma-rules", json={"source": NETWORK}).json()
    enc = analyst.post(f"{base}/sigma-rules", json={"source": ENCODED}).json()

    rules = {x["id"]: x for x in reviewer.get(f"{base}/detections/rules").json()}
    assert rules[rule["detection_rule"]]["source"] == "sigma"
    assert rules[rule["detection_rule"]]["data_present"]
    assert rules[enc["detection_rule"]]["techniques"] == ["T1059.001", "T1027"]

    page = reviewer.get(f"{base}/detections", params={**WINDOW, "limit": 500}).json()
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for h in page["items"]:
        by_rule.setdefault(h["rule"], []).append(h)
    cert = by_rule[rule["detection_rule"]]
    assert len(cert) == 1 and cert[0]["rule_source"] == "sigma"
    assert cert[0]["title"] == "Certutil download" and cert[0]["record_id"]
    net_hits = by_rule[net["detection_rule"]]
    assert {h["summary"].split(" on ")[0] for h in net_hits} == {"certutil.exe"}
    assert any("198.51.100.7" in h["summary"] or h["address"] for h in net_hits)
    assert all("powershell" in h["image"].lower() for h in by_rule[enc["detection_rule"]])
    assert page["failed_rules"] == {}

    # Built-in rules still run alongside.
    assert "lolbin_command" in by_rule

    # Disable, then the rule no longer runs by default but can be asked for by name.
    upd = analyst.patch(
        f"{base}/sigma-rules/{rule['id']}", json={"version": rule["version"], "enabled": False}
    )
    assert upd.status_code == 200 and upd.json()["enabled"] is False
    page = reviewer.get(f"{base}/detections", params={**WINDOW, "limit": 500}).json()
    assert rule["detection_rule"] not in page["by_rule"]
    only = reviewer.get(
        f"{base}/detections", params={**WINDOW, "rule": rule["detection_rule"]}
    ).json()
    assert only["total"] == 1
    stale = analyst.patch(f"{base}/sigma-rules/{rule['id']}", json={"version": 1, "enabled": True})
    assert stale.status_code == 409

    # Suppressions work on Sigma rules like on built-in ones.
    s = analyst.post(
        f"{base}/baseline-suppressions",
        json={
            "facet": f"rule:{net['detection_rule']}",
            "subject": cert[0]["subject"],
            "reason": "lab",
        },
    )
    assert s.status_code == 201, s.text

    # ATT&CK coverage counts the Sigma rule's techniques.
    cov = reviewer.get(f"{base}/hunting/coverage", params=WINDOW).json()
    t1027 = next(t for t in cov["techniques"] if t["technique"] == "T1027")
    assert any(r["id"] == enc["detection_rule"] for r in t1027["rules"])

    # Audit, delete, and isolation.
    events = admin.get(f"{base}/audit", params={"object_id": rule["id"]}).json()
    actions = [e["action"] for e in (events["items"] if isinstance(events, dict) else events)]
    assert "sigma_rule.created" in actions and "sigma_rule.updated" in actions
    other = admin.post("/api/v1/workspaces", json={"name": "Other"}).json()
    ob = f"/api/v1/workspaces/{other['id']}"
    assert admin.get(f"{ob}/sigma-rules").json() == []
    assert admin.delete(f"{ob}/sigma-rules/{rule['id']}").status_code == 404
    assert analyst.delete(f"{base}/sigma-rules/{rule['id']}").status_code == 204
    assert len(analyst.get(f"{base}/sigma-rules").json()) == 2
