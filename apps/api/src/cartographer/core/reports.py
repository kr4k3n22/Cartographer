"""Reports (ADR 0027): read the workspace into one structure, then write it as Markdown or as a
STIX 2.1 bundle. The browser renders the same structure for reading and printing to PDF.

Every finding keeps its verification and review state in every format, so a suspected finding
is never presented as confirmed. Text comes from analysts and from imported evidence; Markdown
output escapes it so it cannot add links, images or HTML.
"""

import json
import re
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from cartographer.core import detections, hunting
from cartographer.core.models import (
    AdversaryPath,
    AdversaryPathHop,
    Asset,
    AttackSet,
    Conversation,
    EvidenceItem,
    Finding,
    Hypothesis,
    Indicator,
    InvestigationLink,
    Report,
    User,
    Workspace,
)

# Namespace for STIX ids, so the same object exports with the same id every time.
STIX_NS = uuid.UUID("6f0b4a1e-9b8e-4d0c-a3c2-0e7a4e2b51d7")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
VERIFIED = ("confirmed", "observed")


def technique_names(db: Session) -> dict[str, str]:
    names = {tid: name for tid, (name, _tactic) in hunting.TECHNIQUES.items()}
    for s in db.scalars(select(AttackSet).where(AttackSet.active.is_(True))):
        for t in (s.matrix or {}).get("techniques", []):
            if isinstance(t, dict) and t.get("id") and t.get("name"):
                names[str(t["id"])] = str(t["name"])
    return names


def _window(db: Session, ws: uuid.UUID, days: int) -> tuple[datetime, datetime]:
    latest = db.scalar(select(func.max(Conversation.ts)).where(Conversation.workspace_id == ws))
    end = (latest + timedelta(seconds=1)) if latest else datetime.now(UTC)
    return end - timedelta(days=days), end


def build(db: Session, report: Report) -> dict[str, Any]:
    ws = report.workspace_id
    workspace = db.get(Workspace, ws)
    assert workspace is not None
    q = select(Finding).where(Finding.workspace_id == ws)
    if report.finding_ids:
        q = q.where(Finding.id.in_(report.finding_ids))
    else:
        q = q.where(Finding.verification != "disproven")
    findings = sorted(
        db.scalars(q), key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.created_at)
    )
    ids = [f.id for f in findings]
    links = (
        list(
            db.scalars(
                select(InvestigationLink).where(
                    InvestigationLink.workspace_id == ws,
                    InvestigationLink.source_type == "finding",
                    InvestigationLink.source_id.in_(ids),
                )
            )
        )
        if ids
        else []
    )
    by_type: dict[str, set[uuid.UUID]] = {}
    for link in links:
        by_type.setdefault(link.target_type, set()).add(link.target_id)

    def load(model: Any, kind: str) -> dict[uuid.UUID, Any]:
        wanted = by_type.get(kind, set())
        if not wanted:
            return {}
        rows = db.scalars(select(model).where(model.workspace_id == ws, model.id.in_(wanted)))
        return {r.id: r for r in rows}

    assets = load(Asset, "asset")
    indicators = load(Indicator, "indicator")
    evidence = load(EvidenceItem, "evidence")
    paths = load(AdversaryPath, "path")
    hypotheses_linked = load(Hypothesis, "hypothesis")
    names = technique_names(db)
    reviewer_ids = {f.reviewed_by for f in findings if f.reviewed_by}
    people = (
        dict(db.execute(select(User.id, User.display_name).where(User.id.in_(reviewer_ids))).all())
        if reviewer_ids
        else {}
    )

    out_findings: list[dict[str, Any]] = []
    for f in findings:
        mine = [link for link in links if link.source_id == f.id]

        def targets(kind: str, table: dict[uuid.UUID, Any], mine: list[Any] = mine) -> list[Any]:
            return [table[link.target_id] for link in mine
                    if link.target_type == kind and link.target_id in table]  # fmt: skip

        out_findings.append(
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "verification": f.verification,
                "review_status": f.review_status,
                "confidence": f.confidence.value,
                "reviewed_by": people.get(f.reviewed_by, "") if f.reviewed_by else "",
                "reviewed_at": f.reviewed_at,
                "summary": f.summary,
                "description": f.description,
                "impact": f.impact,
                "remediation": f.remediation,
                "techniques": [{"id": t, "name": names.get(t, "")} for t in f.techniques],
                "assets": [
                    {"id": a.id, "name": a.name, "role": link.role}
                    for link in mine
                    if link.target_type == "asset" and (a := assets.get(link.target_id))
                ],
                "indicators": [
                    {"id": i.id, "type": i.type, "value": i.value, "disposition": i.disposition}
                    for i in targets("indicator", indicators)
                ],
                "evidence": [
                    {"id": e.id, "filename": e.filename, "sha256": e.sha256}
                    for e in targets("evidence", evidence)
                ],
                "evidence_exception": f.evidence_exception,
                "created_at": f.created_at,
            }
        )

    start, end = _window(db, ws, report.days)
    technical = report.template == "technical"
    content: dict[str, Any] = {
        "report": {
            "id": report.id,
            "title": report.title,
            "template": report.template,
            "summary": report.summary,
            "recommendations": report.recommendations,
            "days": report.days,
            "map_id": report.map_id,
            "version": report.version,
            "scope": "selected findings" if report.finding_ids else "all findings not disproven",
        },
        "workspace": {
            "id": ws,
            "name": workspace.name,
            "organization": workspace.organization,
            "handling_marking": workspace.handling_marking,
        },
        "generated_at": datetime.now(UTC),
        "window": {"start": start, "end": end},
        "counts": {
            "findings": len(out_findings),
            "by_severity": dict(Counter(f["severity"] for f in out_findings)),
            "by_verification": dict(Counter(f["verification"] for f in out_findings)),
            "approved": sum(1 for f in out_findings if f["review_status"] == "approved"),
            "assets": len(assets),
        },
        "findings": out_findings,
        "techniques": sorted(
            {t["id"]: t for f in out_findings for t in f["techniques"]}.values(),
            key=lambda t: t["id"],
        ),
        "assets": sorted(
            (
                {
                    "id": a.id,
                    "name": a.name,
                    "asset_type": a.asset_type,
                    "criticality": a.criticality,
                    "assessment_state": a.assessment_state,
                }
                for a in assets.values()
            ),
            key=lambda a: a["name"],
        ),
        "indicators": [],
        "hypotheses": [],
        "paths": [],
        "detections": [],
    }
    if technical:
        content["indicators"] = sorted(
            (
                {
                    "id": i.id,
                    "type": i.type,
                    "value": i.value,
                    "disposition": i.disposition,
                    "confidence": i.confidence.value,
                    "source": i.source,
                    "description": i.description,
                }
                for i in indicators.values()
            ),
            key=lambda i: (i["type"], i["value"]),
        )
        open_hyp = db.scalars(
            select(Hypothesis).where(
                Hypothesis.workspace_id == ws, Hypothesis.status.in_(("open", "supported"))
            )
        )
        hyps = {h.id: h for h in open_hyp} | hypotheses_linked
        content["hypotheses"] = [
            {"id": h.id, "statement": h.statement, "status": h.status,
             "needed_collection": h.needed_collection}
            for h in sorted(hyps.values(), key=lambda h: h.created_at)
        ]  # fmt: skip
        hop_rows = (
            list(
                db.scalars(
                    select(AdversaryPathHop)
                    .where(AdversaryPathHop.path_id.in_(list(paths)))
                    .order_by(AdversaryPathHop.seq)
                )
            )
            if paths
            else []
        )
        asset_names = dict(
            db.execute(
                select(Asset.id, Asset.name).where(
                    Asset.id.in_(
                        {h.source_asset_id for h in hop_rows}
                        | {h.target_asset_id for h in hop_rows}
                    )
                )
            ).all()
        ) if hop_rows else {}  # fmt: skip
        content["paths"] = [
            {
                "id": p.id,
                "name": p.name,
                "status": p.status.value,
                "hops": [
                    {
                        "seq": h.seq,
                        "source": asset_names.get(h.source_asset_id, ""),
                        "target": asset_names.get(h.target_asset_id, ""),
                        "technique": h.technique,
                        "verification": h.verification.value,
                        "occurred_at": h.occurred_at,
                    }
                    for h in hop_rows
                    if h.path_id == p.id
                ],
            }
            for p in paths.values()
        ]
        hits, _ = detections.run(db, ws, start, end, None)
        counted = Counter((h.rule, h.title) for h in hits if h.suppressed_by is None)
        content["detections"] = [
            {"rule": r, "title": t, "matches": n} for (r, t), n in counted.most_common(20)
        ]
    return content


# --- Markdown -----------------------------------------------------------------------------------

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|>~])")


def md(text: Any) -> str:
    """Escape text so a Markdown viewer shows it literally: no links, images or emphasis, and
    angle brackets as entities so no HTML is rendered."""
    s = str(text if text is not None else "")
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", s)


def _ts(value: datetime | None) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if value else ""


def _para(text: str) -> str:
    return "\n".join(md(line) for line in text.strip().splitlines())


def markdown(c: dict[str, Any]) -> str:
    r = c["report"]
    w = c["workspace"]
    lines = [f"# {md(r['title'])}", ""]
    if w["handling_marking"]:
        lines += [f"**{md(w['handling_marking'])}**", ""]
    lines += [
        f"Workspace: {md(w['name'])}"
        + (f" ({md(w['organization'])})" if w["organization"] else ""),
        f"Template: {r['template']}. Scope: {r['scope']}.",
        f"Generated {_ts(c['generated_at'])}. Records window {_ts(c['window']['start'])} to "
        f"{_ts(c['window']['end'])}.",
        "",
        "Findings keep their verification state. Only findings marked confirmed or observed are "
        "established; suspected, inferred and unresolved findings are leads.",
        "",
    ]
    if r["summary"].strip():
        lines += ["## Summary", "", _para(r["summary"]), ""]
    counts = c["counts"]
    lines += [
        "## At a glance",
        "",
        f"- Findings: {counts['findings']} ({counts['approved']} approved in review)",
        "- By severity: "
        + (", ".join(f"{k} {v}" for k, v in sorted(counts["by_severity"].items(),
                     key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))) or "none"),
        "- By verification: "
        + (", ".join(f"{k} {v}" for k, v in sorted(counts["by_verification"].items())) or "none"),
        f"- Assets named in findings: {counts['assets']}",
        "",
    ]  # fmt: skip
    lines += ["## Findings", ""]
    if not c["findings"]:
        lines += ["No findings in scope.", ""]
    for n, f in enumerate(c["findings"], 1):
        lines += [
            f"### {n}. {md(f['title'])}",
            "",
            f"Severity {f['severity']}, verification **{f['verification']}**, confidence "
            f"{f['confidence']}, review {f['review_status'].replace('_', ' ')}"
            + (f" by {md(f['reviewed_by'])} {_ts(f['reviewed_at'])}" if f["reviewed_by"] else "")
            + ".",
            "",
        ]
        if f["summary"]:
            lines += [_para(f["summary"]), ""]
        if r["template"] == "technical" and f["description"]:
            lines += [_para(f["description"]), ""]
        if f["impact"]:
            lines += ["Impact: " + _para(f["impact"]), ""]
        if f["remediation"]:
            lines += ["Remediation: " + _para(f["remediation"]), ""]
        if f["techniques"]:
            lines += ["ATT&CK: " + ", ".join(
                f"{t['id']}" + (f" {md(t['name'])}" if t["name"] else "") for t in f["techniques"]
            ), ""]  # fmt: skip
        if f["assets"]:
            named = ", ".join(f"{md(a['name'])} ({a['role']})" for a in f["assets"])
            lines += [f"Assets: {named}", ""]
        if r["template"] == "technical":
            if f["indicators"]:
                lines += (
                    ["Indicators:", ""]
                    + [
                        f"- {i['type']} `{i['value'].replace('`', '')}` ({i['disposition']})"
                        for i in f["indicators"]
                    ]
                    + [""]
                )
            if f["evidence"]:
                lines += (
                    ["Evidence:", ""]
                    + [f"- {md(e['filename'])}, SHA-256 `{e['sha256']}`" for e in f["evidence"]]
                    + [""]
                )
            elif f["evidence_exception"]:
                lines += ["No evidence linked: " + _para(f["evidence_exception"]), ""]
    if c["techniques"]:
        lines += ["## ATT&CK techniques", ""]
        lines += [f"- {t['id']} {md(t['name'])}".rstrip() for t in c["techniques"]] + [""]
    if r["template"] == "technical":
        if c["paths"]:
            lines += [
                "## Adversary paths",
                "",
                "Paths are analyst assertions; each hop keeps its own verification.",
                "",
            ]
            for p in c["paths"]:
                lines += [f"### {md(p['name'])} ({p['status']})", ""]
                lines += [
                    f"{h['seq']}. {md(h['source'])} to {md(h['target'])}"
                    + (f", {h['technique']}" if h["technique"] else "")
                    + f", {h['verification']}"
                    + (f", {_ts(h['occurred_at'])}" if h["occurred_at"] else "")
                    for h in p["hops"]
                ] + [""]  # fmt: skip
        if c["hypotheses"]:
            lines += (
                ["## Open hypotheses", ""]
                + [f"- {md(h['statement'])} ({h['status']})" for h in c["hypotheses"]]
                + [""]
            )
        if c["detections"]:
            lines += ["## Detection matches in the window", "",
                      "Rule matches are leads, not verdicts.", ""] + [
                f"- {md(d['title'])}: {d['matches']}" for d in c["detections"]
            ] + [""]  # fmt: skip
    if r["recommendations"].strip():
        lines += ["## Recommendations", "", _para(r["recommendations"]), ""]
    lines += ["---", "", "Produced with Cartographer. MITRE ATT&CK is a registered trademark of "
              "The MITRE Corporation.", ""]  # fmt: skip
    return "\n".join(lines)


# --- STIX 2.1 -----------------------------------------------------------------------------------

_PATTERNS = {
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "domain": "domain-name:value",
    "url": "url:value",
    "email": "email-addr:value",
    "md5": "file:hashes.MD5",
    "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
    "filename": "file:name",
}
_CONFIDENCE = {"high": 85, "medium": 50, "low": 15, "unknown": None}


def _sid(kind: str, key: Any) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NS, f'{kind}:{key}')}"


def _stix_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _pattern_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def stix(c: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A STIX 2.1 bundle and notes on what could not be expressed."""
    notes: list[str] = []
    now = _stix_time(c["generated_at"])
    ws = c["workspace"]
    author = _sid("identity", ws["id"])
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": author,
            "created": now,
            "modified": now,
            "name": ws["organization"] or ws["name"],
            "identity_class": "organization",
        }
    ]

    def base(kind: str, key: Any, created: datetime | None = None) -> dict[str, Any]:
        t = _stix_time(created) if created else now
        return {"type": kind, "spec_version": "2.1", "id": _sid(kind, key), "created": t,
                "modified": now, "created_by_ref": author}  # fmt: skip

    refs: list[str] = []
    techniques: dict[str, str] = {}
    for t in c["techniques"]:
        ap = base("attack-pattern", t["id"])
        ap.update(
            name=t["name"] or t["id"],
            external_references=[{"source_name": "mitre-attack", "external_id": t["id"]}],
        )
        objects.append(ap)
        techniques[t["id"]] = ap["id"]
        refs.append(ap["id"])
    indicator_ids: dict[Any, str] = {}
    for f in c["findings"]:
        for i in f["indicators"]:
            if i["id"] in indicator_ids:
                continue
            path = _PATTERNS.get(i["type"])
            if path is None:
                notes.append(f"Indicator type {i['type']} has no STIX pattern and was left out.")
                continue
            ind = base("indicator", i["id"])
            ind.update(
                name=f"{i['type']} {i['value']}"[:250],
                pattern=f"[{path} = '{_pattern_value(i['value'])}']",
                pattern_type="stix",
                valid_from=now,
                indicator_types=["malicious-activity"]
                if i["disposition"] == "malicious"
                else ["anomalous-activity"],
            )
            objects.append(ind)
            indicator_ids[i["id"]] = ind["id"]
            refs.append(ind["id"])
    for f in c["findings"]:
        note = base("note", f["id"], f["created_at"])
        mine = [indicator_ids[i["id"]] for i in f["indicators"] if i["id"] in indicator_ids]
        mine += [techniques[t["id"]] for t in f["techniques"] if t["id"] in techniques]
        note.update(
            abstract=f["title"][:300],
            content=(
                f"Finding. Severity {f['severity']}; verification {f['verification']}; "
                f"review {f['review_status']}.\n\n{f['summary']}"
            ).strip(),
            object_refs=mine or [author],
            labels=[f"verification:{f['verification']}", f"severity:{f['severity']}"],
        )
        conf = _CONFIDENCE.get(f["confidence"])
        if conf is not None:
            note["confidence"] = conf
        objects.append(note)
        refs.append(note["id"])
        for ref in mine:
            if not ref.startswith("indicator--"):
                continue
            for t in f["techniques"]:
                if t["id"] in techniques:
                    rel = base("relationship", f"{ref}>{t['id']}")
                    rel.update(relationship_type="indicates", source_ref=ref,
                               target_ref=techniques[t["id"]])  # fmt: skip
                    if rel["id"] not in refs:
                        objects.append(rel)
                        refs.append(rel["id"])
    report = base("report", c["report"]["id"])
    report.update(
        name=c["report"]["title"],
        description=c["report"]["summary"] or "Report produced with Cartographer.",
        published=now,
        report_types=["threat-report"],
        object_refs=refs or [author],
    )
    objects.append(report)
    if c["findings"] and any(f["verification"] not in VERIFIED for f in c["findings"]):
        notes.append("Some findings are not confirmed; their notes carry the verification label.")
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return json.loads(json.dumps(bundle, default=str)), notes
