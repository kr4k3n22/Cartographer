"""Sigma rules written by analysts, compiled to parameterized SQL over stored Sysmon records.

A rule is parsed with ``yaml.safe_load`` and checked against the subset of Sigma that
Cartographer can evaluate faithfully: Windows Sysmon log sources, field matches with the common
value modifiers, and boolean conditions over named selections. Anything outside that subset is
refused with a message that names the part, so a rule never runs with a silently different
meaning. Values become bound parameters; nothing from a rule is executed or put into SQL text.
"""

import base64
import ipaddress
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import yaml
from sqlalchemy import Text, and_, case, cast, false, func, literal, not_, or_
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.sql.elements import ColumnElement

from cartographer.core.models import EndpointEvent

MAX_SOURCE = 64 * 1024
MAX_VALUES = 500
MAX_VALUE_LENGTH = 2000
MAX_REGEX_LENGTH = 500

# Sigma log source category -> the stored record kind.
CATEGORIES: dict[str, str] = {
    "process_creation": "process_create",
    "network_connection": "network_connect",
    "process_access": "process_access",
    "file_event": "file_create",
    "registry_set": "registry_set",
    "registry_event": "registry_set",
    "dns_query": "dns_query",
}

# Which stored records a category sees. File and registry events are only kept for credential
# stores and a few persistence keys (see the Sysmon parser), so rules on them see that subset.
CATEGORY_NOTES: dict[str, str] = {
    "file_event": "Only file creations under credential-store paths are stored.",
    "registry_set": "Only registry writes to the keys Cartographer watches are stored.",
    "registry_event": "Only registry writes to the keys Cartographer watches are stored.",
}

LEVELS = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "high",
}

_E = EndpointEvent


def _extra(key: str) -> ColumnElement[Any]:
    return func.coalesce(_E.extra[key].astext, "")


def _text(col: Any) -> ColumnElement[Any]:
    return func.coalesce(cast(col, Text), "")


_COMMON: dict[str, Callable[[], Any]] = {
    "image": lambda: _E.image,
    "user": lambda: _E.user_name,
    "computer": lambda: _E.computer,
    "processguid": lambda: _E.process_guid,
}

FIELDS: dict[str, dict[str, Callable[[], Any]]] = {
    "process_creation": {
        **_COMMON,
        "commandline": lambda: _E.command_line,
        "parentimage": lambda: _E.parent_image,
        "parentcommandline": lambda: _E.parent_command_line,
        "parentprocessguid": lambda: _E.parent_process_guid,
        "hashes": lambda: _E.hashes,
        "originalfilename": lambda: _extra("original_file_name"),
        "integritylevel": lambda: _extra("integrity_level"),
        "currentdirectory": lambda: _extra("current_directory"),
        "logonid": lambda: _extra("logon_id"),
        "processid": lambda: _extra("process_id"),
    },
    "network_connection": {
        **_COMMON,
        "sourceip": lambda: _E.orig_h,
        "sourceport": lambda: _text(_E.orig_p),
        "destinationip": lambda: _E.resp_h,
        "destinationport": lambda: _text(_E.resp_p),
        "protocol": lambda: _E.proto,
        "initiated": lambda: _extra("initiated"),
        "destinationhostname": lambda: _extra("destination_hostname"),
        "sourcehostname": lambda: _extra("source_hostname"),
    },
    "process_access": {
        "sourceimage": lambda: _E.image,
        "sourceuser": lambda: _E.user_name,
        "sourceprocessguid": lambda: _E.process_guid,
        "computer": lambda: _E.computer,
        "targetimage": lambda: _E.target,
        "grantedaccess": lambda: _E.granted_access,
        "calltrace": lambda: _extra("call_trace"),
        "targetuser": lambda: _extra("target_user"),
    },
    "file_event": {**_COMMON, "targetfilename": lambda: _E.target},
    "registry_set": {
        **_COMMON,
        "targetobject": lambda: _E.target,
        "details": lambda: _extra("details"),
        "eventtype": lambda: _extra("event_type"),
    },
    "dns_query": {
        **_COMMON,
        "queryname": lambda: _E.target,
        "querystatus": lambda: _extra("status"),
    },
}
FIELDS["registry_event"] = FIELDS["registry_set"]

_SUPPORTED_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "windash",
    "base64", "base64offset", "wide", "utf16le", "exists",
}  # fmt: skip


class SigmaError(ValueError):
    """The rule is not valid Sigma, or uses something Cartographer cannot evaluate."""


@dataclass
class Compiled:
    title: str
    rule_uid: str
    description: str
    author: str
    status: str
    sigma_level: str
    level: str
    category: str
    kind: str
    techniques: list[str]
    tags: list[str]
    references: list[str]
    falsepositives: list[str]
    where: ColumnElement[bool]
    fields_used: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _str_list(value: Any, name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str | int | float) for v in value):
        return [str(v) for v in value]
    raise SigmaError(f"'{name}' must be text or a list of text.")


_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def techniques_from_tags(tags: list[str]) -> list[str]:
    out: list[str] = []
    for t in tags:
        m = _TECHNIQUE.match(t.strip())
        if m and m.group(1).upper() not in out:
            out.append(m.group(1).upper())
    return out


# --- values -------------------------------------------------------------------------------------


def _like(value: str) -> str:
    """Sigma wildcards to a LIKE pattern: * and ? are wildcards, a backslash escapes them."""
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            nxt = value[i + 1]
            out.append("\\\\" if nxt == "\\" else nxt)
            i += 2
            continue
        if ch == "*":
            out.append("%")
        elif ch == "?":
            out.append("_")
        elif ch in "%_\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


def _windash(value: str) -> list[str]:
    """Variants of a value with each option dash written as -, /, en, em or horizontal bar."""
    if not re.search(r"(^|\s)-", value):
        return [value]
    out = []
    for dash in _DASHES:
        out.append(re.sub(r"(^|\s)-", lambda m: m.group(1) + dash, value))  # noqa: B023
    return out


def _base64_offsets(data: bytes) -> list[str]:
    """The three base64 forms of ``data`` at each byte offset, trimmed to the stable middle."""
    out = []
    for i in range(3):
        enc = base64.b64encode(b"\x00" * i + data).decode()
        start = (0, 2, 3)[i]
        end_trim = (0, 3, 2)[(len(data) + i) % 3]
        out.append(enc[start : len(enc) - end_trim] if end_trim else enc[start:])
    return out


def _encode(value: str, mods: list[str]) -> list[str]:
    data: bytes | None = None
    if "wide" in mods or "utf16le" in mods:
        data = value.encode("utf-16-le")
    if "base64offset" in mods:
        return _base64_offsets(data if data is not None else value.encode())
    if "base64" in mods:
        return [base64.b64encode(data if data is not None else value.encode()).decode()]
    if data is not None:
        raise SigmaError("The 'wide' modifier is only supported together with base64.")
    return [value]


def _scalar(value: Any, where: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str):
        if len(value) > MAX_VALUE_LENGTH:
            raise SigmaError(f"A value in {where} is longer than {MAX_VALUE_LENGTH} characters.")
        return value
    raise SigmaError(f"Values in {where} must be text, numbers, true/false or null.")


def _field_match(
    category: str, key: str, raw: Any, regexes: list[str], used: list[str]
) -> ColumnElement[bool]:
    name, *mods = key.split("|")
    fields = FIELDS[category]
    getter = fields.get(name.lower())
    if getter is None:
        known = ", ".join(sorted({k for k in fields}))
        raise SigmaError(
            f"Field '{name}' is not available for {category} records. Available: {known}."
        )
    for m in mods:
        if m not in _SUPPORTED_MODIFIERS:
            raise SigmaError(f"Modifier '{m}' on '{name}' is not supported.")
    if name not in used:
        used.append(name)
    col: ColumnElement[Any] = getter()
    values = raw if isinstance(raw, list) else [raw]
    if len(values) > MAX_VALUES:
        raise SigmaError(f"'{name}' lists more than {MAX_VALUES} values.")
    if not values:
        raise SigmaError(f"'{name}' has an empty list of values.")

    if "exists" in mods:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise SigmaError(f"'{name}|exists' takes true or false.")
        return col != "" if values[0] else col == ""

    parts: list[ColumnElement[bool]] = []
    for v in values:
        s = _scalar(v, f"'{name}'")
        if s is None:
            parts.append(col == "")
            continue
        if "re" in mods:
            if len(s) > MAX_REGEX_LENGTH:
                raise SigmaError(f"A regular expression on '{name}' is too long.")
            regexes.append(s)
            # PostgreSQL ARE options: i is case-insensitive, w lets ^ and $ match at line
            # breaks. A dot already matches a line break, which is what Sigma's s asks for.
            flags = ("i" if "i" in mods else "") + ("w" if "m" in mods else "")
            pattern = f"(?{flags}){s}" if flags else s
            parts.append(col.op("~")(literal(pattern)))
            continue
        if "cidr" in mods:
            parts.append(_cidr(col, s, name))
            continue
        variants = _windash(s) if "windash" in mods else [s]
        expanded = [e for x in variants for e in _encode(x, mods)]
        alts = []
        for e in expanded:
            pat = _like(e)
            if "contains" in mods or "base64offset" in mods:
                pat = f"%{pat}%"
            elif "startswith" in mods:
                pat = f"{pat}%"
            elif "endswith" in mods:
                pat = f"%{pat}"
            if "base64" in mods or "base64offset" in mods:
                alts.append(col.like(pat, escape="\\"))
            else:
                alts.append(col.ilike(pat, escape="\\"))
        parts.append(or_(*alts) if len(alts) > 1 else alts[0])
    if "all" in mods:
        return and_(*parts)
    return or_(*parts) if len(parts) > 1 else parts[0]


def _cidr(col: ColumnElement[Any], value: str, name: str) -> ColumnElement[bool]:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise SigmaError(f"'{value}' on '{name}' is not a network.") from exc
    # Only well-formed addresses are cast, so a bad stored value cannot fail the query.
    shaped = col.op("~")(literal(r"^[0-9A-Fa-f:.]+$"))
    inside = cast(col, INET).op("<<=")(cast(literal(str(net)), CIDR))
    return case((shaped, inside), else_=false())


def _selection(
    category: str, name: str, body: Any, regexes: list[str], used: list[str]
) -> ColumnElement[bool]:
    if isinstance(body, dict):
        if not body:
            raise SigmaError(f"Selection '{name}' is empty.")
        return and_(*[_field_match(category, str(k), v, regexes, used) for k, v in body.items()])
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        return or_(*[_selection(category, name, x, regexes, used) for x in body])
    raise SigmaError(
        f"Selection '{name}' is a keyword search. Name the field to match instead "
        "(for example CommandLine|contains)."
    )


# --- condition ----------------------------------------------------------------------------------

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokens(condition: str) -> list[str]:
    if "|" in condition or re.search(r"\bnear\b", condition, re.IGNORECASE):
        raise SigmaError("Aggregations in the condition (count, near) are not supported.")
    out = []
    pos = 0
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            raise SigmaError(f"Cannot read the condition near '{condition[pos : pos + 20]}'.")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(condition) and condition[pos].isspace():
            pos += 1
    return out


class _Parser:
    def __init__(self, tokens: list[str], selections: dict[str, ColumnElement[bool]]):
        self.t = tokens
        self.i = 0
        self.sel = selections
        self.used: set[str] = set()

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaError("The condition ends too early.")
        self.i += 1
        return tok

    def parse(self) -> ColumnElement[bool]:
        expr = self.or_()
        if self.peek() is not None:
            raise SigmaError(f"Unexpected '{self.peek()}' in the condition.")
        return expr

    def or_(self) -> ColumnElement[bool]:
        parts = [self.and_()]
        while (self.peek() or "").lower() == "or":
            self.take()
            parts.append(self.and_())
        return or_(*parts) if len(parts) > 1 else parts[0]

    def and_(self) -> ColumnElement[bool]:
        parts = [self.not_()]
        while (self.peek() or "").lower() == "and":
            self.take()
            parts.append(self.not_())
        return and_(*parts) if len(parts) > 1 else parts[0]

    def not_(self) -> ColumnElement[bool]:
        if (self.peek() or "").lower() == "not":
            self.take()
            return not_(self.not_())
        return self.atom()

    def atom(self) -> ColumnElement[bool]:
        tok = self.take()
        if tok == "(":
            expr = self.or_()
            if self.peek() != ")":
                raise SigmaError("A parenthesis in the condition is not closed.")
            self.take()
            return expr
        if tok == ")":
            raise SigmaError("Unexpected ')' in the condition.")
        if (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            names = self._match(target)
            self.used.update(names)
            exprs = [self.sel[n] for n in names]
            if tok.lower() == "all":
                return and_(*exprs) if len(exprs) > 1 else exprs[0]
            if tok == "1" or tok.lower() == "any":
                return or_(*exprs) if len(exprs) > 1 else exprs[0]
            raise SigmaError(f"'{tok} of' is not supported; use '1 of' or 'all of'.")
        if tok.lower() in ("and", "or", "not", "of", "them"):
            raise SigmaError(f"Unexpected '{tok}' in the condition.")
        if "*" in tok:
            raise SigmaError(f"Use '1 of {tok}' or 'all of {tok}' for a wildcard name.")
        if tok not in self.sel:
            raise SigmaError(f"The condition names '{tok}', which is not in the detection.")
        self.used.add(tok)
        return self.sel[tok]

    def _match(self, target: str) -> list[str]:
        if target.lower() == "them":
            names = [n for n in self.sel if not n.startswith("_")]
        else:
            rx = re.compile("^" + re.escape(target).replace(r"\*", ".*") + "$")
            names = [n for n in self.sel if rx.match(n)]
        if not names:
            raise SigmaError(f"No selection matches '{target}' in the condition.")
        return names


# --- whole rule ---------------------------------------------------------------------------------


def compile_rule(source: str) -> Compiled:
    if len(source.encode()) > MAX_SOURCE:
        raise SigmaError("A rule can be at most 64 KiB.")
    try:
        docs = list(yaml.safe_load_all(source))
    except yaml.YAMLError as exc:
        raise SigmaError(f"Not valid YAML: {str(exc).splitlines()[0]}") from exc
    docs = [d for d in docs if d is not None]
    if len(docs) != 1:
        raise SigmaError("Paste one rule at a time. Rule collections are not supported.")
    doc = docs[0]
    if not isinstance(doc, dict):
        raise SigmaError("A Sigma rule is a YAML mapping with title, logsource and detection.")

    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaError("The rule needs a title.")
    logsource = doc.get("logsource")
    if not isinstance(logsource, dict):
        raise SigmaError("The rule needs a logsource.")
    product = str(logsource.get("product") or "").lower()
    category = str(logsource.get("category") or "").lower()
    service = str(logsource.get("service") or "").lower()
    if product and product != "windows":
        raise SigmaError(f"Only Windows Sysmon rules can run here, not product '{product}'.")
    if service and service != "sysmon":
        raise SigmaError(
            f"Service '{service}' is not stored. Use a Sysmon category such as process_creation."
        )
    if category not in CATEGORIES:
        raise SigmaError(
            f"Category '{category or '(none)'}' is not supported. Supported: "
            + ", ".join(CATEGORIES)
            + "."
        )

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("The rule needs a detection with a condition.")
    if "timeframe" in detection:
        raise SigmaError("Timeframes (correlation rules) are not supported.")
    regexes: list[str] = []
    used: list[str] = []
    selections = {
        str(name): _selection(category, str(name), body, regexes, used)
        for name, body in detection.items()
        if name != "condition"
    }
    if not selections:
        raise SigmaError("The detection has no selections.")
    cond = detection["condition"]
    conditions = cond if isinstance(cond, list) else [cond]
    if not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
        raise SigmaError("The condition must be text.")
    exprs = [_Parser(_tokens(c), selections).parse() for c in conditions]
    where = or_(*exprs) if len(exprs) > 1 else exprs[0]

    sigma_level = str(doc.get("level") or "medium").lower()
    if sigma_level not in LEVELS:
        raise SigmaError(f"Level '{sigma_level}' is not a Sigma level.")
    tags = _str_list(doc.get("tags"), "tags")
    rule_uid = str(doc.get("id") or "")
    if rule_uid:
        try:
            uuid.UUID(rule_uid)
        except ValueError as exc:
            raise SigmaError("The rule id must be a UUID.") from exc
    notes = [CATEGORY_NOTES[category]] if category in CATEGORY_NOTES else []
    return Compiled(
        title=title.strip()[:300],
        rule_uid=rule_uid,
        description=str(doc.get("description") or "")[:4000],
        author=str(doc.get("author") or "")[:300],
        status=str(doc.get("status") or "")[:32],
        sigma_level=sigma_level,
        level=LEVELS[sigma_level],
        category=category,
        kind=CATEGORIES[category],
        techniques=techniques_from_tags(tags),
        tags=tags[:50],
        references=_str_list(doc.get("references"), "references")[:20],
        falsepositives=_str_list(doc.get("falsepositives"), "falsepositives")[:20],
        where=where,
        fields_used=used,
        regexes=regexes,
        notes=notes,
    )
