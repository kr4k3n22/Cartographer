"""BloodHound collector output (SharpHound JSON, versions 4 to 6) as identity evidence.

One file holds one object type: users, groups, computers or domains. Only identities and the
relationships that describe potential access are kept: group membership, local administrator,
remote desktop, PowerShell remoting and DCOM rights, and sessions SharpHound saw. These say what
an account could do according to directory and host configuration at collection time; they are
not observed use, and Cartographer shows them as potential access.

The file is untrusted input: it is parsed as JSON only, values are cut to fixed lengths, and
unknown keys are ignored.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cartographer.core.parsers import ParseError, cap

VERSION = "bloodhound/1"
MAX_OBJECTS = 500_000
OBJECT_TYPES = {"users": "user", "groups": "group", "computers": "computer", "domains": "domain"}
# SharpHound list name on a computer -> edge kind from the member to the computer.
RIGHTS = {
    "LocalAdmins": "AdminTo",
    "RemoteDesktopUsers": "CanRDP",
    "PSRemoteUsers": "CanPSRemote",
    "DcomUsers": "ExecuteDCOM",
}
SESSION_LISTS = ("Sessions", "PrivilegedSessions", "RegistrySessions")
EDGE_KINDS = ("MemberOf", *RIGHTS.values(), "HasSession")


def sniff(head: bytes) -> bool:
    text = head.lstrip(b"\xef\xbb\xbf").lstrip()
    return (
        text.startswith(b"{")
        and b'"ObjectIdentifier"' in head
        and b'"Properties"' in head
        and (b'"data"' in head or b'"meta"' in head)
    )


@dataclass
class Identity:
    sid: str
    object_type: str
    name: str
    domain: str
    sam: str = ""
    enabled: bool | None = None
    admin_count: bool | None = None


@dataclass
class Parsed:
    file_type: str
    objects: list[Identity] = field(default_factory=list)
    # (kind, source sid, target sid)
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _results(value: Any) -> list[dict[str, Any]]:
    """v5 and v6 wrap lists as {"Results": [...], "Collected": bool}; v4 uses a plain list."""
    if isinstance(value, dict):
        value = value.get("Results")
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, dict)]


def _member_sid(entry: dict[str, Any]) -> str:
    return cap(str(entry.get("ObjectIdentifier") or entry.get("MemberId") or ""), 200).upper()


def _bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def parse(path: Path) -> Parsed:
    try:
        with path.open("rb") as f:
            doc = json.load(f)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ParseError(f"Not valid JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise ParseError("Not a BloodHound collector file: no 'data' list.")
    raw_meta = doc.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_type = str(meta.get("type") or "").lower()
    if raw_type not in OBJECT_TYPES:
        raise ParseError(
            f"BloodHound file type '{raw_type or '(none)'}' is not read. "
            "Load the users, groups, computers and domains files."
        )
    data = doc["data"]
    if len(data) > MAX_OBJECTS:
        raise ParseError(f"More than {MAX_OBJECTS} objects in one file.")
    out = Parsed(file_type=raw_type)
    kind = OBJECT_TYPES[raw_type]
    skipped = 0
    for obj in data:
        if not isinstance(obj, dict):
            skipped += 1
            continue
        sid = cap(str(obj.get("ObjectIdentifier") or ""), 200).upper()
        raw_props = obj.get("Properties")
        props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
        name = cap(str(props.get("name") or ""), 300)
        if not sid or not name:
            skipped += 1
            continue
        out.objects.append(
            Identity(
                sid=sid,
                object_type=kind,
                name=name,
                domain=cap(str(props.get("domain") or ""), 253).lower(),
                sam=cap(str(props.get("samaccountname") or ""), 256).lower(),
                enabled=_bool(props.get("enabled")),
                admin_count=_bool(props.get("admincount")),
            )
        )
        if kind == "group":
            for m in _results(obj.get("Members")):
                member = _member_sid(m)
                if member:
                    out.edges.append(("MemberOf", member, sid))
        # Users and computers can also carry their primary group.
        primary = cap(str(obj.get("PrimaryGroupSID") or ""), 200).upper()
        if primary and kind in ("user", "computer"):
            out.edges.append(("MemberOf", sid, primary))
        if kind == "computer":
            for list_name, edge in RIGHTS.items():
                for m in _results(obj.get(list_name)):
                    member = _member_sid(m)
                    if member:
                        out.edges.append((edge, member, sid))
            for list_name in SESSION_LISTS:
                for s in _results(obj.get(list_name)):
                    user = cap(str(s.get("UserSID") or s.get("UserId") or ""), 200).upper()
                    if user:
                        out.edges.append(("HasSession", sid, user))
    if skipped:
        out.warnings.append(f"{skipped} objects without an identifier or name were skipped.")
    out.edges = list(dict.fromkeys(out.edges))
    return out
