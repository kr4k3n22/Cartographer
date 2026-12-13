import json
import shutil
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import Client, member, requires_db
from test_baselines import TRAIN_END, TRAIN_START, WINDOW_END, WINDOW_START, _conn, _push

pytestmark = requires_db

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def reference_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from cartographer.core.settings import get_settings

    folder = tmp_path / "reference"
    folder.mkdir()
    shutil.copy(FIXTURES / "reference_test.mmdb", folder / "test-asn-country.mmdb")
    (folder / "ip2asn-v4.tsv").write_text(
        "198.51.100.0\t198.51.100.255\t64510\tDE\tExample Replacement Org\n"
        "203.0.113.0\t203.0.113.127\t0\tNone\tNot routed\n",
        encoding="utf-8",
    )
    (folder / "dbip-country-lite.csv").write_text(
        "198.51.100.0,198.51.100.255,FR\nnot-an-ip,1.2.3.4,US\n", encoding="utf-8"
    )
    (folder / "notes.txt").write_text("not a database", encoding="utf-8")
    (folder / "escape.mmdb").symlink_to("/etc/hostname")
    monkeypatch.setattr(get_settings(), "reference_dir", str(folder))
    return folder


@pytest.fixture
def reference_worker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from cartographer.core import ip_reference, jobs
    from cartographer.core.db import new_session

    ran: list[str] = []

    def run(set_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            ran.append(ip_reference.load(db, set_id).status)
        return True

    monkeypatch.setattr(jobs, "enqueue_ip_reference", run)
    return ran


def _ssl(ts: datetime, orig: str, ja3: str, ja4: str, ja3s: str, n: int = 0) -> str:
    return json.dumps(
        {
            "ts": ts.timestamp(),
            "uid": f"S{int(ts.timestamp())}{n}",
            "id.orig_h": orig,
            "id.orig_p": 51000 + n,
            "id.resp_h": "10.0.0.9",
            "id.resp_p": 443,
            "version": "TLSv13",
            "server_name": "intranet.corp.test",
            "established": True,
            "ja3": ja3,
            "ja3s": ja3s,
            "ja4": ja4,
            "ja4s": "t130200_1301_234ea6891581",  # JA4+ (FoxIO licence): never read
        }
    )


JA3_A, JA3_B = "a" * 32, "b" * 32
JA3S_A, JA3S_B = "c" * 32, "d" * 32
JA4_A = "t13d1516h2_8daaf6152771_b186095e22b6"
JA4_B = "t13d1517h2_8daaf6152771_e5627efa2ab1"


def _training() -> bytes:
    lines = []
    for day in range(8):
        ts = TRAIN_START + timedelta(days=day, hours=10)
        lines.append(_conn(ts, "10.0.0.1", "198.51.100.7", 443, n=day))
        lines.append(_conn(ts, "10.0.0.1", "10.0.0.9", 445, n=day))
        lines.append(_ssl(ts, "10.0.0.1", JA3_A, JA4_A, JA3S_A, n=day))
    return ("\n".join(lines) + "\n").encode()


def _window() -> bytes:
    t = WINDOW_START + timedelta(hours=10)
    lines = [
        _conn(t, "10.0.0.1", "198.51.100.9", 443),  # same network as training
        _conn(t, "10.0.0.1", "203.0.113.5", 8443),  # new network and new country
        _conn(t, "10.0.0.1", "192.0.2.10", 443),  # in no loaded network
        _ssl(t, "10.0.0.1", JA3_B, JA4_B, JA3S_B),
        _ssl(t, "10.0.0.1", "not-a-hash", "bogus", "x", n=1),
    ]
    return ("\n".join(lines) + "\n").encode()


def _deviations(client: Client, base: str, bl: str) -> dict[str, Any]:
    r = client.get(
        f"{base}/baselines/{bl}/deviations",
        params={"start": WINDOW_START.isoformat(), "end": WINDOW_END.isoformat()},
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def _baseline(admin: Client, base: str, name: str) -> str:
    r = admin.post(
        f"{base}/baselines",
        json={
            "name": name,
            "train_start": TRAIN_START.isoformat(),
            "train_end": TRAIN_END.isoformat(),
        },
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def test_reference_data_and_fingerprint_facets(
    api: Any,
    admin: Client,
    workspace: dict[str, Any],
    reference_dir: Path,
    reference_worker: list[str],
    inline_worker: list[str],
    monkeypatch: pytest.MonkeyPatch,
    database_url: str,
) -> None:

    from cartographer.core import baseline, jobs
    from cartographer.core.db import new_session

    def run_baseline(baseline_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        with new_session(user_id) as db:
            baseline.compute(db, baseline_id)
        return True

    monkeypatch.setattr(jobs, "enqueue_baseline", run_baseline)
    ws = workspace["id"]
    base = f"/api/v1/workspaces/{ws}"
    src = admin.post(f"{base}/ingest-sources", json={"name": "sensor", "kind": "zeek"}).json()
    _push(admin, src["token"], _training())
    _push(admin, src["token"], _window())
    assert inline_worker == ["succeeded", "succeeded"]

    # Fingerprints: only well-formed JA3, JA3S and JA4 are kept; JA4S is never read.
    analyst = member(api, admin, ws, "analyst")
    events = analyst.get(f"{base}/traffic/events", params={"protocol": "tls", "limit": 50}).json()
    details = [e["detail"] for e in events["items"]]
    assert all("ja4s" not in d for d in details)
    assert any(d.get("ja4") == JA4_B and d.get("ja3s") == JA3S_B for d in details)
    assert not any(
        d.get("ja3") == "not-a-hash" or ("ja4" in d and d["ja4"] == "bogus") for d in details
    )

    # A baseline built before any reference data leaves the ASN and country facets out.
    before = _baseline(admin, base, "No reference data")
    stats = admin.get(f"{base}/baselines/{before}").json()["stats"]
    assert "asn_out" not in stats["entries"] and stats["ip_reference"] == []
    page = _deviations(analyst, base, before)
    assert {"asn_out", "country_out"} <= set(page["skipped_facets"])
    assert not any(d["facet"] in ("asn_out", "country_out") for d in page["items"])
    fingerprints = {(d["facet"], d["subject"], d["value"]) for d in page["items"]}
    assert ("tls_ja3", "10.0.0.1", JA3_B) in fingerprints
    assert ("tls_ja4", "10.0.0.1", JA4_B) in fingerprints
    assert ("tls_ja3s", "10.0.0.9", JA3S_B) in fingerprints
    assert ("tls_ja3", "10.0.0.1", JA3_A) not in fingerprints

    # Only system administrators see or load reference data.
    assert analyst.get("/api/v1/admin/ip-reference").status_code == 403
    assert (
        analyst.post("/api/v1/admin/ip-reference", json={"filename": "x.mmdb"}).status_code == 403
    )
    listing = admin.get("/api/v1/admin/ip-reference").json()
    files = {f["name"]: f["file_format"] for f in listing["files"]}
    assert files == {
        "dbip-country-lite.csv": "dbip_country_csv",
        "ip2asn-v4.tsv": "ip2asn_tsv",
        "notes.txt": None,
        "test-asn-country.mmdb": "mmdb",
    }  # the link is not listed
    for bad in ("../etc/passwd", "escape.mmdb", "notes.txt", "missing.mmdb", ".hidden"):
        r = admin.post("/api/v1/admin/ip-reference", json={"filename": bad})
        assert r.status_code == 422, (bad, r.text)

    r = admin.post(
        "/api/v1/admin/ip-reference",
        json={
            "filename": "test-asn-country.mmdb",
            "attribution": "Test data, documentation ranges",
        },
    )
    assert r.status_code == 202, r.text
    mmdb = r.json()
    assert reference_worker == ["ready"]
    sets = {s["id"]: s for s in admin.get("/api/v1/admin/ip-reference").json()["sets"]}
    loaded = sets[mmdb["id"]]
    assert loaded["status"] == "ready" and loaded["active"] and loaded["networks"] == 3
    assert loaded["provides_asn"] and loaded["provides_country"]

    after = _baseline(admin, base, "With reference data")
    stats = admin.get(f"{base}/baselines/{after}").json()["stats"]
    assert stats["entries"]["asn_out"] == 1 and stats["entries"]["country_out"] == 1
    assert [s["filename"] for s in stats["ip_reference"]] == ["test-asn-country.mmdb"]
    page = _deviations(analyst, base, after)
    ref = [d for d in page["items"] if d["facet"] in ("asn_out", "country_out")]
    assert {(d["facet"], d["value"]) for d in ref} == {
        ("asn_out", "AS64501"),
        ("country_out", "BR"),
    }
    asn = next(d for d in ref if d["facet"] == "asn_out")
    assert "Example Hosting Two" in asn["reason"] and "registered" in asn["reason"]
    assert not page["reference_changed"]

    # A file that covers both kinds replaces the earlier set; the change is flagged.
    r = admin.post("/api/v1/admin/ip-reference", json={"filename": "ip2asn-v4.tsv"})
    assert r.status_code == 202 and reference_worker == ["ready", "ready"]
    sets = {s["filename"]: s for s in admin.get("/api/v1/admin/ip-reference").json()["sets"]}
    assert sets["ip2asn-v4.tsv"]["active"] and not sets["test-asn-country.mmdb"]["active"]
    assert sets["ip2asn-v4.tsv"]["networks"] == 1  # AS 0 rows are skipped
    page = _deviations(analyst, base, after)
    assert page["reference_changed"]
    # 198.51.100.0/24 is now AS64510 / DE, which the baseline does not contain.
    values = {(d["facet"], d["value"]) for d in page["items"]}
    assert ("asn_out", "AS64510") in values and ("country_out", "DE") in values

    # Switching sets is audited; only a loaded set can be switched on.
    r = admin.patch(f"/api/v1/admin/ip-reference/{mmdb['id']}", json={"active": True})
    assert r.status_code == 200 and r.json()["active"]
    country = admin.post("/api/v1/admin/ip-reference", json={"filename": "dbip-country-lite.csv"})
    assert country.status_code == 202
    sets = {s["filename"]: s for s in admin.get("/api/v1/admin/ip-reference").json()["sets"]}
    assert sets["dbip-country-lite.csv"]["provides_country"]
    assert not sets["dbip-country-lite.csv"]["provides_asn"]
    assert sets["test-asn-country.mmdb"]["active"]  # still the only ASN source

    # The database refuses writes from anyone who is not a system administrator.
    from sqlalchemy import insert
    from sqlalchemy.exc import DBAPIError

    from cartographer.core.models import IpReferenceSet

    analyst_id = uuid.UUID(analyst.get("/api/v1/auth/me").json()["user"]["id"])
    with new_session(analyst_id) as db:
        assert db.query(IpReferenceSet).count() == 3  # signed-in users can read
        with pytest.raises(DBAPIError):
            db.execute(
                insert(IpReferenceSet).values(
                    filename="x", file_format="mmdb", sha256="0" * 64, size=1, loaded_by=analyst_id
                )
            )
            db.flush()

    r = admin.delete(f"/api/v1/admin/ip-reference/{mmdb['id']}")
    assert r.status_code == 204
    from sqlalchemy import create_engine, text

    engine = create_engine(database_url.replace("postgresql://", "postgresql+psycopg://", 1))
    with engine.connect() as conn:
        actions = list(
            conn.execute(
                text("SELECT action FROM audit_events WHERE object_type = 'ip_reference_set'")
            ).scalars()
        )
    engine.dispose()
    assert actions.count("ip_reference.loaded") == 3
    assert "ip_reference.updated" in actions and "ip_reference.deleted" in actions
