"""Deterministic detections for living-off-the-land activity.

Each rule reads stored endpoint events (Sysmon) or protocol events (Zeek) in a time window and
reports the records that match, with the MITRE ATT&CK techniques the behaviour is commonly
associated with. A hit says "these records match this pattern"; whether it is malicious is for
an analyst to decide, so hits are labelled as inferred and always carry their evidence.
"""

import ipaddress
import re
import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from cartographer.core import sigma
from cartographer.core.models import (
    Asset,
    AssetIdentifier,
    BaselineSuppression,
    EndpointEvent,
    IdentifierKind,
    ProtocolEvent,
    SigmaRule,
)

MAX_HITS_PER_RULE = 2000
MAX_SCAN_PER_RULE = 50_000


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    techniques: tuple[str, ...]
    level: str
    needs: str
    description: str
    # "builtin" for the fixed rules, "sigma" for rules analysts added (ADR 0025).
    source: str = "builtin"
    # Stored record kinds a Sigma rule reads, to say whether the workspace has that data.
    kinds: tuple[str, ...] = ()
    sigma_source: str = ""


RULES: dict[str, Rule] = {
    r.id: r
    for r in (
        Rule(
            "lolbin_network",
            "Built-in Windows tool made a network connection",
            ("T1105", "T1218"),
            "medium",
            "Sysmon event 3",
            "A signed system binary that rarely needs the network (certutil, bitsadmin, mshta, "
            "rundll32, regsvr32 and similar) connected out. High when the destination is "
            "outside private address space.",
        ),
        Rule(
            "lolbin_command",
            "Built-in tool run with download or execution arguments",
            ("T1105", "T1218", "T1059.001", "T1027"),
            "high",
            "Sysmon event 1",
            "Command lines such as certutil -urlcache or -decode, bitsadmin /transfer, mshta or "
            "regsvr32 with a URL, rundll32 with javascript:, PowerShell with an encoded command "
            "or a download cradle, and wmic process call create.",
        ),
        Rule(
            "office_child_shell",
            "Office application started a shell or script host",
            ("T1204.002", "T1566.001", "T1059"),
            "high",
            "Sysmon event 1",
            "Word, Excel, PowerPoint, Outlook, OneNote, Access or Publisher started cmd, "
            "PowerShell, a script host or a proxy-execution binary.",
        ),
        Rule(
            "server_child_shell",
            "Server process started a shell",
            ("T1505.003", "T1059"),
            "high",
            "Sysmon event 1",
            "A web, database or application server process (w3wp, sqlservr, httpd, nginx, "
            "tomcat, java, php-cgi) started cmd or PowerShell, as a web shell would.",
        ),
        Rule(
            "lsass_access",
            "Process opened LSASS memory",
            ("T1003.001",),
            "high",
            "Sysmon event 10",
            "A process outside a short list of expected system components opened lsass.exe "
            "with rights that allow reading its memory.",
        ),
        Rule(
            "credential_store_copy",
            "Credential store copied or exported",
            ("T1003.002", "T1003.003"),
            "high",
            "Sysmon events 1 and 11",
            "An ntds.dit or SAM/SYSTEM/SECURITY hive file was written, or ntdsutil ifm, reg "
            "save of those hives, or a volume shadow copy was created from the command line.",
        ),
        Rule(
            "dcsync",
            "Directory replication requested by a non-DC",
            ("T1003.006",),
            "high",
            "Zeek dce_rpc.log",
            "DRSGetNCChanges or DRSReplicaSync over the drsuapi interface from an address that "
            "the inventory does not record as a domain controller.",
        ),
        Rule(
            "kerberoasting",
            "Many RC4 service tickets requested by one account",
            ("T1558.003",),
            "high",
            "Zeek kerberos.log",
            "One client requested RC4-encrypted service tickets (TGS) for five or more "
            "different services in the window.",
        ),
        Rule(
            "port_proxy",
            "Port forwarding configured on a Windows host",
            ("T1090.001",),
            "high",
            "Sysmon events 1 and 13",
            "A netsh interface portproxy rule was added, or the PortProxy registry key changed.",
        ),
        Rule(
            "ssh_tunnel",
            "SSH client started with port forwarding",
            ("T1572", "T1090"),
            "medium",
            "Sysmon event 1",
            "ssh or plink was started with -R, -L or -D (remote, local or dynamic forwarding).",
        ),
        Rule(
            "remote_service",
            "Service or scheduled task created over the network",
            ("T1569.002", "T1053.005", "T1021.002"),
            "medium",
            "Zeek dce_rpc.log",
            "CreateService over svcctl, or a task registered over atsvc or the task scheduler "
            "interface, as PsExec-style tools and remote task creation do.",
        ),
    )
}

LOLBINS = {
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "wmic.exe", "cscript.exe", "wscript.exe", "msbuild.exe", "installutil.exe",
    "regasm.exe", "regsvcs.exe", "cmstp.exe", "forfiles.exe", "hh.exe", "odbcconf.exe",
    "finger.exe", "esentutl.exe", "expand.exe", "msxsl.exe", "ieexec.exe", "presentationhost.exe",
    "control.exe", "mavinject.exe", "bash.exe", "certreq.exe", "desktopimgdownldr.exe",
}  # fmt: skip
SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msbuild.exe",
}  # fmt: skip
OFFICE = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
    "mspub.exe", "visio.exe",
}  # fmt: skip
SERVERS = {
    "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "tomcat8.exe",
    "tomcat9.exe", "java.exe", "javaw.exe", "php-cgi.exe", "node.exe", "umworkerprocess.exe",
}  # fmt: skip
LSASS_EXPECTED = {
    "csrss.exe", "wininit.exe", "services.exe", "lsm.exe", "msmpeng.exe", "mssense.exe",
    "wmiprvse.exe", "lsaiso.exe", "svchost.exe",
}  # fmt: skip

_LOLBIN_ARGS = [
    ("certutil.exe", re.compile(r"(?i)[-/](urlcache|decode|decodehex|split|verifyctl)\b")),
    ("bitsadmin.exe", re.compile(r"(?i)/(transfer|addfile|setnotifycmdline)\b")),
    ("mshta.exe", re.compile(r"(?i)(https?://|javascript:|vbscript:)")),
    ("regsvr32.exe", re.compile(r"(?i)/i:\s*https?://|scrobj\.dll")),
    ("rundll32.exe", re.compile(r"(?i)javascript:|url\.dll,\s*(openurl|fileprotocolhandler)")),
    ("wmic.exe", re.compile(r"(?i)process\s+call\s+create|/node:|/format:\s*https?://")),
    ("msiexec.exe", re.compile(r"(?i)/(i|q)\S*\s+https?://")),
    ("powershell.exe", re.compile(
        r"(?i)\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s|downloadstring|"
        r"downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression|net\.webclient|"
        r"frombase64string|-w(indowstyle)?\s+hidden")),
    ("pwsh.exe", re.compile(
        r"(?i)\s-(e|en|enc|encodedcommand)\s|downloadstring|invoke-webrequest|\biex\b")),
]  # fmt: skip
_CRED_COMMANDS = re.compile(
    r"(?i)ntdsutil.*\b(ifm|create\s+full)\b|reg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b|"
    r"vssadmin(\.exe)?\s+create\s+shadow|wmic\s+shadowcopy\s+call\s+create|"
    r"esentutl.*ntds\.dit|copy\s+.*\\(ntds\.dit|config\\sam)\b"
)
_PORTPROXY_COMMAND = re.compile(r"(?i)netsh(\.exe)?\s+(interface|int)\s+portproxy\s+(add|set)")
_SSH_FORWARD = re.compile(r"(?i)(^|\s)-[a-z]*[rld]\s*\S*\d")
_LSASS_READ_BITS = 0x0010  # PROCESS_VM_READ

_DRS_OPS = {"drsgetncchanges", "drsreplicasync"}
_SERVICE_OPS = {
    ("svcctl", "createservicew"), ("svcctl", "createservicea"), ("svcctl", "createservicewow64w"),
    ("atsvc", "netrjobadd"), ("itaskschedulerservice", "schrpcregistertask"),
}  # fmt: skip


@dataclass
class Hit:
    rule: str
    ts: datetime
    subject: str
    summary: str
    level: str
    evidence_id: uuid.UUID | None
    record_kind: str
    record_id: uuid.UUID | None
    computer: str = ""
    address: str = ""
    image: str = ""
    command_line: str = ""
    parent_image: str = ""
    parent_command_line: str = ""
    user_name: str = ""
    process_guid: str = ""
    count: int = 1
    last_ts: datetime | None = None
    related: list[uuid.UUID] = field(default_factory=list)
    suppressed_by: uuid.UUID | None = None
    title: str = ""
    techniques: list[str] = field(default_factory=list)


def base_name(path: str) -> str:
    return re.split(r"[\\/]", path or "")[-1].lower()


# Address space that stays inside an organisation. Python's ``is_private`` also covers
# documentation and benchmarking ranges, which should never be a legitimate destination,
# so the ranges are listed here instead.
_INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
        "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]  # fmt: skip


def _is_external(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not any(addr.version == n.version and addr in n for n in _INTERNAL_NETS)


def _endpoint_hit(rule: str, e: EndpointEvent, summary: str, level: str | None = None) -> Hit:
    return Hit(
        rule=rule,
        ts=e.ts,
        subject=e.computer,
        summary=summary,
        level=level or RULES[rule].level,
        evidence_id=e.evidence_id,
        record_kind="endpoint_event",
        record_id=e.id,
        computer=e.computer,
        address=e.orig_h if e.kind == "network_connect" else "",
        image=e.image,
        command_line=e.command_line,
        parent_image=e.parent_image,
        parent_command_line=e.parent_command_line,
        user_name=e.user_name,
        process_guid=e.process_guid,
    )


def _image_in(names: Iterable[str]) -> Any:
    """SQL prefilter: the image path ends with one of these file names."""
    return or_(*[func.lower(EndpointEvent.image).like(f"%{n}") for n in names])


def _parent_in(names: Iterable[str]) -> Any:
    return or_(*[func.lower(EndpointEvent.parent_image).like(f"%{n}") for n in names])


@dataclass
class Context:
    db: Session
    ws: uuid.UUID
    start: datetime
    end: datetime

    def endpoint(self, kind: str, *where: Any) -> list[EndpointEvent]:
        return list(
            self.db.scalars(
                select(EndpointEvent)
                .where(
                    EndpointEvent.workspace_id == self.ws,
                    EndpointEvent.ts >= self.start,
                    EndpointEvent.ts < self.end,
                    EndpointEvent.kind == kind,
                    *where,
                )
                .order_by(EndpointEvent.ts)
                .limit(MAX_SCAN_PER_RULE)
            )
        )

    def protocol(self, protocol: str, *where: Any) -> list[ProtocolEvent]:
        return list(
            self.db.scalars(
                select(ProtocolEvent)
                .where(
                    ProtocolEvent.workspace_id == self.ws,
                    ProtocolEvent.ts >= self.start,
                    ProtocolEvent.ts < self.end,
                    ProtocolEvent.protocol == protocol,
                    *where,
                )
                .order_by(ProtocolEvent.ts)
                .limit(MAX_SCAN_PER_RULE)
            )
        )


def _lolbin_network(c: Context) -> list[Hit]:
    hits = []
    for e in c.endpoint("network_connect", _image_in(LOLBINS)):
        name = base_name(e.image)
        if name not in LOLBINS or e.extra.get("initiated") is False:
            continue
        external = _is_external(e.resp_h)
        dest = f"{e.resp_h}:{e.resp_p}/{e.proto}" if e.resp_p is not None else e.resp_h
        host = e.extra.get("destination_hostname") or ""
        hits.append(
            _endpoint_hit(
                "lolbin_network",
                e,
                f"{name} connected to {dest}{f' ({host})' if host else ''}"
                f"{', outside private address space' if external else ''}",
                "high" if external else "medium",
            )
        )
    return hits


def _lolbin_command(c: Context) -> list[Hit]:
    names = [n for n, _ in _LOLBIN_ARGS]
    hits = []
    for e in c.endpoint("process_create", _image_in(names)):
        name = base_name(e.image)
        for binary, pattern in _LOLBIN_ARGS:
            if name == binary:
                found = list(
                    dict.fromkeys(m.group(0).strip() for m in pattern.finditer(e.command_line))
                )
                if found:
                    shown = ", ".join(f"“{f}”" for f in found)
                    hits.append(_endpoint_hit("lolbin_command", e, f"{name} run with {shown}"))
                break
    return hits


def _child_shell(rule: str, parents: set[str], label: str) -> Callable[[Context], list[Hit]]:
    def run(c: Context) -> list[Hit]:
        hits = []
        for e in c.endpoint("process_create", _parent_in(parents), _image_in(SHELLS)):
            parent, child = base_name(e.parent_image), base_name(e.image)
            if parent in parents and child in SHELLS:
                hits.append(_endpoint_hit(rule, e, f"{label} {parent} started {child}"))
        return hits

    return run


def _lsass_access(c: Context) -> list[Hit]:
    hits = []
    for e in c.endpoint("process_access", func.lower(EndpointEvent.target).like("%lsass.exe")):
        source = base_name(e.image)
        if source in LSASS_EXPECTED:
            continue
        try:
            mask = int(e.granted_access, 16)
        except ValueError:
            mask = 0
        if mask and not mask & _LSASS_READ_BITS:
            continue
        hits.append(
            _endpoint_hit(
                "lsass_access",
                e,
                f"{source or 'unknown process'} opened lsass.exe with access "
                f"{e.granted_access or 'not recorded'}",
            )
        )
    return hits


def _credential_store(c: Context) -> list[Hit]:
    hits = [
        _endpoint_hit(
            "credential_store_copy", e, f"{base_name(e.image) or 'a process'} wrote {e.target}"
        )
        for e in c.endpoint("file_create")
    ]
    for e in c.endpoint(
        "process_create",
        or_(
            func.lower(EndpointEvent.command_line).like("%ntdsutil%"),
            func.lower(EndpointEvent.command_line).like("%reg%save%"),
            func.lower(EndpointEvent.command_line).like("%shadow%"),
            func.lower(EndpointEvent.command_line).like("%ntds.dit%"),
            func.lower(EndpointEvent.command_line).like("%config\\sam%"),
        ),
    ):
        m = _CRED_COMMANDS.search(e.command_line)
        if m:
            hits.append(
                _endpoint_hit("credential_store_copy", e, f"command line “{m.group(0).strip()}”")
            )
    return hits


def _port_proxy(c: Context) -> list[Hit]:
    hits = [
        _endpoint_hit(
            "port_proxy",
            e,
            f"{base_name(e.image) or 'a process'} set {e.target}"
            f"{' to ' + str(e.extra.get('details')) if e.extra.get('details') else ''}",
        )
        for e in c.endpoint("registry_set", func.lower(EndpointEvent.target).like("%portproxy%"))
    ]
    for e in c.endpoint(
        "process_create", func.lower(EndpointEvent.command_line).like("%portproxy%")
    ):
        m = _PORTPROXY_COMMAND.search(e.command_line)
        if m:
            hits.append(_endpoint_hit("port_proxy", e, f"command line “{e.command_line[:200]}”"))
    return hits


def _ssh_tunnel(c: Context) -> list[Hit]:
    hits = []
    for e in c.endpoint("process_create", _image_in(("ssh.exe", "plink.exe", "/ssh"))):
        name = base_name(e.image)
        if name not in ("ssh.exe", "plink.exe", "ssh"):
            continue
        args = e.command_line.split(None, 1)[1] if " " in e.command_line else ""
        if _SSH_FORWARD.search(f" {args}"):
            hits.append(
                _endpoint_hit("ssh_tunnel", e, f"{name} started with forwarding: {args[:200]}")
            )
    return hits


def _dc_addresses(c: Context) -> set[str]:
    rows = c.db.scalars(
        select(AssetIdentifier.value)
        .join(Asset, Asset.id == AssetIdentifier.asset_id)
        .where(
            Asset.workspace_id == c.ws,
            Asset.asset_type == "domain_controller",
            AssetIdentifier.kind.in_((IdentifierKind.IPV4, IdentifierKind.IPV6)),
            AssetIdentifier.valid_to.is_(None),
        )
    )
    return set(rows)


def _protocol_hit(rule: str, e: ProtocolEvent, summary: str) -> Hit:
    return Hit(
        rule=rule,
        ts=e.ts,
        subject=e.orig_h,
        summary=summary,
        level=RULES[rule].level,
        evidence_id=e.evidence_id,
        record_kind="protocol_event",
        record_id=e.id,
        address=e.orig_h,
    )


def _dcsync(c: Context) -> list[Hit]:
    dcs = _dc_addresses(c)
    hits = []
    for e in c.protocol(
        "dce_rpc", func.lower(ProtocolEvent.detail["endpoint"].astext) == "drsuapi"
    ):
        op = str(e.detail.get("operation", "")).lower()
        if op in _DRS_OPS and e.orig_h not in dcs:
            hits.append(
                _protocol_hit(
                    "dcsync",
                    e,
                    f"{e.orig_h} called {e.detail.get('operation')} on {e.resp_h}"
                    + ("" if dcs else " (no domain controllers are recorded in the inventory)"),
                )
            )
    return hits


def _kerberoasting(c: Context) -> list[Hit]:
    by_client: dict[str, list[ProtocolEvent]] = defaultdict(list)
    for e in c.protocol(
        "kerberos",
        func.upper(ProtocolEvent.detail["request_type"].astext) == "TGS",
        func.lower(ProtocolEvent.detail["cipher"].astext).like("%rc4%"),
    ):
        client = str(e.detail.get("client") or e.orig_h).lower()
        by_client[client].append(e)
    hits = []
    for client, events in by_client.items():
        services = {str(e.detail.get("service", "")).lower() for e in events} - {""}
        if len(services) < 5:
            continue
        first = events[0]
        hit = _protocol_hit(
            "kerberoasting",
            first,
            f"{client} requested RC4 service tickets for {len(services)} services from "
            f"{first.orig_h}: {', '.join(sorted(services)[:6])}{'…' if len(services) > 6 else ''}",
        )
        hit.subject = client
        hit.user_name = client
        hit.count = len(events)
        hit.last_ts = events[-1].ts
        hit.related = [e.id for e in events[1:50]]
        hits.append(hit)
    return hits


def _remote_service(c: Context) -> list[Hit]:
    hits = []
    for e in c.protocol(
        "dce_rpc",
        func.lower(ProtocolEvent.detail["endpoint"].astext).in_(
            ["svcctl", "atsvc", "itaskschedulerservice"]
        ),
    ):
        key = (
            str(e.detail.get("endpoint", "")).lower(),
            str(e.detail.get("operation", "")).lower(),
        )
        if key in _SERVICE_OPS:
            hits.append(
                _protocol_hit(
                    "remote_service",
                    e,
                    f"{e.orig_h} called {e.detail.get('operation')} ({e.detail.get('endpoint')}) "
                    f"on {e.resp_h}",
                )
            )
    return hits


RUNNERS: dict[str, Callable[[Context], list[Hit]]] = {
    "lolbin_network": _lolbin_network,
    "lolbin_command": _lolbin_command,
    "office_child_shell": _child_shell("office_child_shell", OFFICE, "Office application"),
    "server_child_shell": _child_shell("server_child_shell", SERVERS, "Server process"),
    "lsass_access": _lsass_access,
    "credential_store_copy": _credential_store,
    "dcsync": _dcsync,
    "kerberoasting": _kerberoasting,
    "port_proxy": _port_proxy,
    "ssh_tunnel": _ssh_tunnel,
    "remote_service": _remote_service,
}


def suppression_facet(rule: str) -> str:
    return f"rule:{rule}"


def _suppressed(hit: Hit, rules: list[BaselineSuppression]) -> uuid.UUID | None:
    facet = suppression_facet(hit.rule)
    image = base_name(hit.image)
    for r in rules:
        if r.facet != facet:
            continue
        if r.subject and r.subject.lower() != hit.subject.lower():
            continue
        if r.value and r.value.lower() != image:
            continue
        return r.id
    return None


SIGMA_PREFIX = "sigma:"
SIGMA_TIMEOUT_MS = 10_000


def rules_for(db: Session, ws: uuid.UUID, include_disabled: bool = False) -> dict[str, Rule]:
    """The built-in rules followed by the workspace's Sigma rules (enabled ones by default)."""
    q = select(SigmaRule).where(SigmaRule.workspace_id == ws).order_by(SigmaRule.created_at)
    if not include_disabled:
        q = q.where(SigmaRule.enabled.is_(True))
    out = dict(RULES)
    for r in db.scalars(q):
        out[f"{SIGMA_PREFIX}{r.id}"] = Rule(
            f"{SIGMA_PREFIX}{r.id}",
            r.title,
            tuple(r.techniques),
            r.level,
            f"Sysmon {r.category}",
            r.description,
            source="sigma",
            kinds=(sigma.CATEGORIES.get(r.category, ""),),
            sigma_source=r.source,
        )
    return out


def _sigma_hits(c: Context, rule: Rule, compiled: sigma.Compiled) -> list[Hit]:
    """Run one compiled Sigma rule. A statement timeout stops a slow rule without ending the
    caller's transaction."""
    previous = c.db.scalar(text("SELECT current_setting('statement_timeout')"))
    # On an error the savepoint is rolled back, which also undoes the local setting.
    with c.db.begin_nested():
        c.db.execute(
            text("SELECT set_config('statement_timeout', :ms, true)"),
            {"ms": str(SIGMA_TIMEOUT_MS)},
        )
        events = c.endpoint(compiled.kind, compiled.where)
        c.db.execute(text("SELECT set_config('statement_timeout', :v, true)"), {"v": previous})
    hits = []
    for e in events:
        what = base_name(e.image) or base_name(e.target) or e.kind
        detail = e.command_line or e.target or e.resp_h
        summary = f"{what} on {e.computer or 'unknown host'}" + (
            f": {detail[:300]}" if detail else ""
        )
        hits.append(_endpoint_hit(rule.id, e, summary, level=rule.level))
    return hits


def run(
    db: Session,
    ws: uuid.UUID,
    start: datetime,
    end: datetime,
    rules: Iterable[str] | None = None,
) -> tuple[list[Hit], dict[str, Any]]:
    """Run the chosen rules (all built-in and enabled Sigma rules by default) over
    [start, end)."""
    ctx = Context(db, ws, start, end)
    table = rules_for(db, ws, include_disabled=rules is not None)
    hits: list[Hit] = []
    truncated: list[str] = []
    failed: dict[str, str] = {}
    for rule_id in rules or table:
        rule = table.get(rule_id)
        if rule is None:
            continue
        if rule.source == "sigma":
            try:
                found = _sigma_hits(ctx, rule, sigma.compile_rule(rule.sigma_source))
            except sigma.SigmaError as exc:
                failed[rule_id] = str(exc)
                continue
            except DBAPIError as exc:
                failed[rule_id] = (
                    "Stopped after 10 seconds."
                    if "statement timeout" in str(exc.orig)
                    else "The database refused the rule: " + str(exc.orig).splitlines()[0]
                )
                continue
        else:
            found = RUNNERS[rule_id](ctx)
        if len(found) > MAX_HITS_PER_RULE:
            truncated.append(rule_id)
            found = found[:MAX_HITS_PER_RULE]
        for h in found:
            h.title = rule.title
            h.techniques = list(rule.techniques)
        hits.extend(found)
    now = datetime.now(UTC)
    suppressions = list(
        db.scalars(
            select(BaselineSuppression).where(
                BaselineSuppression.workspace_id == ws,
                BaselineSuppression.facet.like("rule:%"),
                or_(BaselineSuppression.expires_at.is_(None), BaselineSuppression.expires_at > now),
            )
        )
    )
    for h in hits:
        h.suppressed_by = _suppressed(h, suppressions)
    order = {"high": 0, "medium": 1, "low": 2}
    hits.sort(key=lambda h: (order.get(h.level, 3), h.ts))
    return hits, {"truncated_rules": truncated, "failed_rules": failed, "rules": table}


# --- process chains -----------------------------------------------------------------------------


def process_tree(db: Session, ws: uuid.UUID, guid: str, depth: int = 8) -> dict[str, Any]:
    """The process-create event for a Sysmon process GUID, its ancestors (as far as their
    creation events were collected), its children, and everything it did."""

    def created(g: str) -> EndpointEvent | None:
        return db.scalars(
            select(EndpointEvent)
            .where(
                EndpointEvent.workspace_id == ws,
                EndpointEvent.kind == "process_create",
                EndpointEvent.process_guid == g,
            )
            .order_by(EndpointEvent.ts)
            .limit(1)
        ).first()

    process = created(guid)
    ancestors: list[EndpointEvent] = []
    parent_guid = process.parent_process_guid if process else ""
    seen = {guid}
    missing_parent = False
    while parent_guid and parent_guid not in seen and len(ancestors) < depth:
        seen.add(parent_guid)
        parent = created(parent_guid)
        if parent is None:
            missing_parent = True
            break
        ancestors.append(parent)
        parent_guid = parent.parent_process_guid
    children = list(
        db.scalars(
            select(EndpointEvent)
            .where(
                EndpointEvent.workspace_id == ws,
                EndpointEvent.kind == "process_create",
                EndpointEvent.parent_process_guid == guid,
            )
            .order_by(EndpointEvent.ts)
            .limit(200)
        )
    )
    activity = list(
        db.scalars(
            select(EndpointEvent)
            .where(
                EndpointEvent.workspace_id == ws,
                EndpointEvent.process_guid == guid,
                and_(EndpointEvent.kind != "process_create"),
            )
            .order_by(EndpointEvent.ts)
            .limit(500)
        )
    )
    return {
        "process": process,
        "ancestors": list(reversed(ancestors)),
        "missing_parent": missing_parent,
        "children": children,
        "activity": activity,
    }
