"""Export templates: queries an analyst runs in their own log platform to produce a CSV that a
built-in import profile reads without remapping.

Cartographer never runs these queries or connects to Splunk. They are text to copy, adapt
(index names, sourcetypes, time range) and run with the analyst's own access. Field names
follow Splunk's Common Information Model where one applies; the Zeek templates use the field
names Zeek writes, which Splunk keeps when it extracts Zeek JSON.
"""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Template:
    id: str
    title: str
    source: str
    purpose: str
    query: str
    profile: str
    notes: str


TEMPLATES: tuple[Template, ...] = (
    Template(
        id="spl_cim_traffic_pairs",
        title="Communicating pairs (CIM Network_Traffic, aggregated)",
        source="Splunk",
        purpose="Who talked to whom on which port over a period, with counts and volume.",
        query=(
            "| tstats summariesonly=false count sum(All_Traffic.bytes_out) as bytes_out\n"
            "    sum(All_Traffic.bytes_in) as bytes_in min(_time) as firstTime\n"
            "    max(_time) as lastTime\n"
            "  from datamodel=Network_Traffic where earliest=-7d@d latest=now\n"
            "  by All_Traffic.src_ip All_Traffic.dest_ip All_Traffic.dest_port\n"
            "    All_Traffic.transport All_Traffic.app\n"
            "| rename All_Traffic.* as *\n"
            "| table firstTime lastTime src_ip dest_ip dest_port transport app count\n"
            "    bytes_out bytes_in"
        ),
        profile="splunk_cim_traffic",
        notes=(
            "Each row stands for 'count' events and is stored once with that count. Source "
            "ports are not kept by this aggregation. Needs the Network_Traffic data model to "
            "be populated; with summariesonly=false it also reads unaccelerated data."
        ),
    ),
    Template(
        id="spl_cim_traffic_daily",
        title="Communicating pairs per day (CIM Network_Traffic)",
        source="Splunk",
        purpose="Day-by-day pairs, for comparing time windows and spotting new pairs.",
        query=(
            "| tstats summariesonly=false count sum(All_Traffic.bytes_out) as bytes_out\n"
            "    sum(All_Traffic.bytes_in) as bytes_in\n"
            "  from datamodel=Network_Traffic where earliest=-30d@d latest=@d\n"
            "  by _time span=1d All_Traffic.src_ip All_Traffic.dest_ip\n"
            "    All_Traffic.dest_port All_Traffic.transport\n"
            "| rename All_Traffic.* as *\n"
            "| table _time src_ip dest_ip dest_port transport count bytes_out bytes_in"
        ),
        profile="splunk_cim_traffic",
        notes="_time is the start of each day. One row per pair per day.",
    ),
    Template(
        id="spl_cim_traffic_events",
        title="Individual traffic events (CIM)",
        source="Splunk",
        purpose="Raw firewall or flow events for a short window around an incident.",
        query=(
            "search tag=network tag=communicate earliest=-24h latest=now\n"
            "| table _time src_ip src_port dest_ip dest_port transport app action\n"
            "    bytes_out bytes_in packets_out packets_in duration session_id"
        ),
        profile="splunk_cim_traffic",
        notes=(
            "Add index= and sourcetype= terms for your environment. Large windows produce "
            "large files; aggregate instead where you can. Blocked connections are imported "
            "as sessions too; the 'action' column is not read."
        ),
    ),
    Template(
        id="spl_zeek_conn",
        title="Zeek connection logs indexed in Splunk",
        source="Splunk",
        purpose="Zeek conn records from a sensor whose logs went to Splunk.",
        query=(
            "search index=zeek (sourcetype=bro:conn:json OR sourcetype=zeek:conn:json\n"
            "    OR sourcetype=zeek_conn) earliest=-24h latest=now\n"
            "| table ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration\n"
            "    orig_bytes resp_bytes orig_pkts resp_pkts conn_state"
        ),
        profile="splunk_zeek_conn",
        notes=(
            "Index and sourcetype names differ between deployments. If you also have the raw "
            "conn.log files, upload those instead: they carry more fields. If you upload both, "
            "mark the export as derived from the logs so connections are not counted twice."
        ),
    ),
    Template(
        id="spl_zeek_conn_pairs",
        title="Zeek connections aggregated by pair",
        source="Splunk",
        purpose="A compact summary of Zeek conn data over a long period.",
        query=(
            "search index=zeek (sourcetype=bro:conn:json OR sourcetype=zeek:conn:json)\n"
            "    earliest=-30d@d latest=now\n"
            "| stats count min(ts) as firstTime max(ts) as lastTime sum(orig_bytes) as\n"
            "    bytes_out sum(resp_bytes) as bytes_in by id.orig_h id.resp_h id.resp_p proto\n"
            "| rename id.orig_h as src_ip id.resp_h as dest_ip id.resp_p as dest_port\n"
            "    proto as transport\n"
            "| table firstTime lastTime src_ip dest_ip dest_port transport count bytes_out\n"
            "    bytes_in"
        ),
        profile="splunk_cim_traffic",
        notes="Renamed to CIM field names so the CIM profile reads it.",
    ),
)


def as_dicts() -> list[dict[str, Any]]:
    return [asdict(t) for t in TEMPLATES]
