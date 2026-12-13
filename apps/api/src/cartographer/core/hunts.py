"""Hunt notebooks: turning a hunting view into the rows stored with a saved entry.

A saved view keeps a short text line per row, with counts and evidence links, so the notebook
shows what the analyst saw even after more records arrive. Lines are built here from stored
values; they are plain text and are never rendered as HTML.
"""

from __future__ import annotations

from typing import Any

SNAPSHOT_ROWS = 25
SNAPSHOT_EVIDENCE = 50

VIEW_TITLES = {
    "admin": "Admin protocols",
    "edge": "Edge exposure",
    "rare": "Rare destinations",
    "periodic": "Connections on a steady clock",
    "coverage": "ATT&CK coverage",
}
COVERAGE_TEXT = {
    "rule_with_data": "rule, data present",
    "view_with_data": "hunting view only, data present",
    "no_data": "covered, but no matching data here",
}


def who(w: dict[str, Any]) -> str:
    return f"{w['asset_name']} ({w['address']})" if w.get("asset_name") else str(w["address"])


def _gap(seconds: float) -> str:
    if seconds < 90:
        return f"{round(seconds)} s"
    if seconds < 90 * 60:
        return f"{round(seconds / 60)} min"
    if seconds < 36 * 3600:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.1f} d"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def rows(view: str, data: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """(rows, total) for a view's data, each row {"text", "count", "evidence_ids"}."""
    out: list[dict[str, Any]] = []
    total = 0
    if view == "admin":
        for f in data["fan_out"]:
            out.append(
                {
                    "text": f"{who(f['source'])} reached {f['targets']} hosts over admin protocols",
                    "count": f["targets"],
                    "evidence_ids": [],
                }
            )
        for p in data["pairs"]:
            new = ", new pair" if p["new"] else ""
            outside = ", source is an outside address" if p["source_external"] else ""
            out.append(
                {
                    "text": f"{who(p['source'])} to {who(p['target'])}: {p['protocol']} "
                    f"{p['port']}/tcp, {_plural(p['count'], 'connection')}{new}{outside}",
                    "count": p["count"],
                    "evidence_ids": p["evidence_ids"],
                }
            )
        total = len(data["fan_out"]) + data["total"]
    elif view == "edge":
        for e in data["exposed"]:
            edge = " (edge device)" if e["edge_device"] else ""
            out.append(
                {
                    "text": f"{who(e['host'])}{edge} answered "
                    f"{_plural(e['external_sources'], 'outside source')} on port {e['port']}",
                    "count": e["count"],
                    "evidence_ids": e["evidence_ids"],
                }
            )
        for o in data["edge_outbound"]:
            out.append(
                {
                    "text": f"Edge device {who(o['device'])} started "
                    f"{_plural(o['count'], 'connection')} to {o['destination']}:{o['port']}",
                    "count": o["count"],
                    "evidence_ids": o["evidence_ids"],
                }
            )
        for m in data["edge_management"]:
            out.append(
                {
                    "text": f"{who(m['source'])} reached edge device {who(m['device'])} "
                    f"on management port {m['port']}",
                    "count": m["count"],
                    "evidence_ids": m["evidence_ids"],
                }
            )
        total = len(out)
    elif view == "rare":
        for r in data["rare"]:
            sources = ", ".join(who(s) for s in r["sources"])
            ports = ", ".join(str(p) for p in r["ports"])
            out.append(
                {
                    "text": f"{r['destination']} contacted only by {sources} on port "
                    f"{ports}, {_plural(r['count'], 'connection')}",
                    "count": r["count"],
                    "evidence_ids": r["evidence_ids"],
                }
            )
        total = data["rare_total"]
    elif view == "periodic":
        for p in data["periodic"]:
            out.append(
                {
                    "text": f"{who(p['source'])} to {p['destination']}:{p['port']} every "
                    f"{_gap(p['median_gap_seconds'])}, regularity {p['regularity']:.2f}, "
                    f"{_plural(p['count'], 'connection')}",
                    "count": p["count"],
                    "evidence_ids": p["evidence_ids"],
                }
            )
        total = data["periodic_total"]
    elif view == "coverage":
        for t in data["techniques"]:
            hits = sum(r["hits"] for r in t["rules"])
            matches = f", {_plural(hits, 'rule match')}" if hits else ""
            out.append(
                {
                    "text": f"{t['technique']} {t['name']}: {COVERAGE_TEXT[t['state']]}{matches}",
                    "count": hits,
                    "evidence_ids": [],
                }
            )
        total = len(out)
    else:
        raise ValueError(view)
    return out[:SNAPSHOT_ROWS], total


def snapshot(view: str, data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """The stored snapshot and the evidence it cites (deduplicated, capped)."""
    kept, total = rows(view, data)
    evidence: list[str] = []
    for r in kept:
        for e in r["evidence_ids"]:
            if str(e) not in evidence and len(evidence) < SNAPSHOT_EVIDENCE:
                evidence.append(str(e))
    snap = {
        "rows": [{**r, "evidence_ids": [str(e) for e in r["evidence_ids"]]} for r in kept],
        "total": total,
        "records": int(data.get("records", 0)),
        "truncated": bool(data.get("truncated", False)),
    }
    return snap, evidence
