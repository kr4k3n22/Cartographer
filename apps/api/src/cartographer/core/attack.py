"""Operator-loaded MITRE ATT&CK data.

The operator places a STIX 2.1 bundle from MITRE (for example enterprise-attack.json or
ics-attack.json) in the reference folder and a system administrator loads it. Only tactic and
technique IDs, names, tactic membership, sub-technique parents and platforms are kept; the
descriptions, references and other objects in the bundle are dropped. Cartographer never
downloads ATT&CK data.

The bundle is untrusted input: every value is checked against the shape ATT&CK uses and cut to
a fixed length, and nothing from it is executed or rendered as HTML.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cartographer.core import vulns
from cartographer.core.ip_reference import ReferenceError, reference_dir, resolve

MAX_BUNDLE_BYTES = 300 * 1024**2
DOMAINS = {
    "mitre-attack": "enterprise",
    "mitre-ics-attack": "ics",
    "mitre-mobile-attack": "mobile",
}
DOMAIN_NAMES = {"enterprise": "enterprise-attack", "ics": "ics-attack", "mobile": "mobile-attack"}
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")
SHORTNAME = re.compile(r"^[a-z0-9-]{1,64}$")
PLATFORM = re.compile(r"^[A-Za-z0-9 ./()-]{1,40}$")
ATTRIBUTION = (
    "MITRE ATT&CK data, (c) The MITRE Corporation, used under the ATT&CK terms of use. "
    "Loaded by the operator from a local file."
)


@dataclass
class Bundle:
    domain: str
    name: str
    version: str
    modified: str
    tactics: list[dict[str, str]]
    techniques: list[dict[str, Any]]


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def _external(obj: dict[str, Any], pattern: re.Pattern[str]) -> tuple[str, str] | None:
    """The ATT&CK ID and the source name it was listed under (``mitre-attack`` in current
    bundles for every domain)."""
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        source, ext = ref.get("source_name"), ref.get("external_id")
        if source in DOMAINS and isinstance(ext, str) and pattern.match(ext):
            return ext, source
    return None


def list_bundles() -> list[tuple[str, int]]:
    """JSON files directly in the reference folder."""
    root = reference_dir()
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.iterdir(), key=lambda p: p.name):
        if p.name.lower().endswith(".json") and not p.name.startswith("."):
            # NVD and KEV files are vulnerability data (core/vulns.py), not ATT&CK bundles.
            if p.is_file() and not p.is_symlink() and vulns.kind_of(p) is None:
                out.append((p.name, p.stat().st_size))
    return out


def resolve_bundle(filename: str) -> Path:
    path = resolve(filename)
    if not path.name.lower().endswith(".json"):
        raise ReferenceError("An ATT&CK bundle is a .json file.")
    if path.stat().st_size > MAX_BUNDLE_BYTES:
        raise ReferenceError("The file is larger than 300 MiB.")
    return path


def parse(data: bytes | str) -> Bundle:
    """Reads tactics and techniques from a STIX bundle. Revoked and deprecated objects are left
    out. Raises ReferenceError when the file is not an ATT&CK bundle."""
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError) as e:
        raise ReferenceError("The file is not valid JSON.") from e
    objects = doc.get("objects") if isinstance(doc, dict) else None
    if not isinstance(objects, list):
        raise ReferenceError("Not a STIX bundle: no objects list.")

    tactics_by_ref: dict[str, dict[str, str]] = {}
    techniques: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    domains: set[str] = set()
    name = version = modified = ""
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            name = _text(obj.get("name"), 100)
            version = _text(obj.get("x_mitre_version"), 20)
            modified = _text(obj.get("modified"), 40)
        elif kind == "x-mitre-matrix":
            refs = obj.get("tactic_refs")
            if isinstance(refs, list) and not order:
                order = [r for r in refs if isinstance(r, str)]
        elif kind == "x-mitre-tactic":
            ext = _external(obj, TACTIC_ID)
            short = obj.get("x_mitre_shortname")
            if ext and isinstance(short, str) and SHORTNAME.match(short):
                tactics_by_ref[str(obj.get("id"))] = {
                    "id": ext[0],
                    "name": _text(obj.get("name"), 100) or ext[0],
                    "shortname": short,
                }
        elif kind == "attack-pattern":
            ext = _external(obj, TECHNIQUE_ID)
            if not ext:
                continue
            phases = [
                p
                for p in (obj.get("kill_chain_phases") or [])
                if isinstance(p, dict)
                and p.get("kill_chain_name") in DOMAINS
                and isinstance(p.get("phase_name"), str)
                and SHORTNAME.match(p["phase_name"])
            ]
            # The kill chain name is what tells the domains apart; every ID is listed under
            # source "mitre-attack".
            domains.update(DOMAINS[p["kill_chain_name"]] for p in phases)
            in_tactics = sorted({p["phase_name"] for p in phases})
            platforms = obj.get("x_mitre_platforms")
            techniques[ext[0]] = {
                "id": ext[0],
                "name": _text(obj.get("name"), 150) or ext[0],
                "tactics": in_tactics,
                "parent": ext[0].split(".")[0] if "." in ext[0] else None,
                "platforms": sorted(
                    {p for p in (platforms if isinstance(platforms, list) else [])
                     if isinstance(p, str) and PLATFORM.match(p)}
                )[:20],
            }  # fmt: skip
    if len(domains) != 1:
        raise ReferenceError(
            "Not a single-domain ATT&CK bundle. Load enterprise-attack.json, ics-attack.json or "
            "mobile-attack.json from MITRE as they are published."
        )
    if not tactics_by_ref or not techniques:
        raise ReferenceError("The bundle has no tactics or no techniques.")
    ordered = [tactics_by_ref[r] for r in order if r in tactics_by_ref]
    ordered += [t for r, t in tactics_by_ref.items() if r not in order]
    shortnames = {t["shortname"] for t in ordered}
    for t in techniques.values():
        t["tactics"] = [s for s in t["tactics"] if s in shortnames]
    return Bundle(
        domain=domains.pop(),
        name=name or "MITRE ATT&CK",
        version=version,
        modified=modified,
        tactics=ordered,
        techniques=sorted(techniques.values(), key=lambda t: t["id"]),
    )


def navigator_layer(
    *,
    name: str,
    description: str,
    domain: str,
    attack_version: str,
    scores: dict[str, tuple[int, str]],
    legend: list[tuple[str, str]],
    colors: dict[str, str] | None = None,
) -> dict[str, Any]:
    """An ATT&CK Navigator layer (format 4.5). ``scores`` maps a technique ID to a score and a
    comment; ``colors`` sets a fixed colour per technique instead of the gradient."""
    top = max((s for s, _ in scores.values()), default=1) or 1
    techniques = []
    for tid, (score, comment) in sorted(scores.items()):
        entry: dict[str, Any] = {
            "techniqueID": tid,
            "score": score,
            "comment": comment[:500],
            "enabled": True,
            "showSubtechniques": "." in tid,
        }
        if colors and tid in colors:
            entry["color"] = colors[tid]
        techniques.append(entry)
    return {
        "name": name[:100],
        "versions": {"attack": attack_version or "", "navigator": "5.1.0", "layer": "4.5"},
        "domain": DOMAIN_NAMES.get(domain, "enterprise-attack"),
        "description": description[:1000],
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#e8833a"], "minValue": 0, "maxValue": top},
        "legendItems": [{"label": label, "color": color} for label, color in legend],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "metadata": [{"name": "generated by", "value": "Cartographer"}],
    }
