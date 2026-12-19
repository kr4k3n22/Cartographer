"""Matching an endpoint's record of a connection to the network sensor's record of it (ADR 0031).

Sysmon event 3 says which process on a host made or accepted a connection. Zeek (or a capture,
or a flow export) says what went over the wire. When both saw the same connection, Cartographer
stores two rows in `conversations`. This module links them: the Sysmon row gets
`matched_conversation_id` pointing at the sensor's row, with the difference in start time.

A pair is matched only when all of these hold:

- same protocol, the same two addresses and the same two ports (the source port makes this
  specific: an ephemeral port is reused only after minutes),
- start times within CARTOGRAPHER_FLOW_MATCH_SECONDS of each other,
- the sensor's row is a single connection, not an aggregated export row,
- there is exactly one candidate on each side, and neither row is matched already.

Anything else is left unmatched rather than guessed. Behind NAT, or where the sensor does not
see the host's traffic, nothing matches and both records stay as they are.

The link is an inference, and every view that uses it says so.
"""

import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session

from cartographer.core.models import EvidenceFormat, EvidenceItem
from cartographer.core.settings import get_settings

# Formats whose connections come from a network sensor rather than an endpoint.
NETWORK = (EvidenceFormat.PCAP, EvidenceFormat.ZEEK_LOG, EvidenceFormat.FLOW_CSV)

# {new} is the side whose evidence just arrived; the other side is searched across the
# workspace. Run once as recorded and once with the ends swapped, since an endpoint may log an
# inbound connection with its own address first.
_MATCH = """
WITH cand AS (
    SELECT s.id AS sid, z.id AS zid,
           round(extract(epoch FROM (s.ts - z.ts)) * 1000)::int AS delta
    FROM conversations s
    JOIN evidence_items se ON se.id = s.evidence_id AND se.detected_format = 'sysmon'
    JOIN conversations z
      ON z.workspace_id = s.workspace_id
     AND z.proto = s.proto
     AND {join}
     AND z.ts BETWEEN s.ts - (:w * interval '1 second') AND s.ts + (:w * interval '1 second')
    JOIN evidence_items ze ON ze.id = z.evidence_id AND ze.detected_format <> 'sysmon'
    WHERE {new}.evidence_id = :ev
      AND s.workspace_id = :ws
      AND s.matched_conversation_id IS NULL
      AND s.orig_p > 0 AND s.resp_p > 0
      AND z.record_count = 1
      AND NOT EXISTS (SELECT 1 FROM conversations x WHERE x.matched_conversation_id = z.id)
), uniq AS (
    SELECT sid, zid, delta FROM (
        SELECT sid, zid, delta,
               count(*) OVER (PARTITION BY sid) AS ns,
               count(*) OVER (PARTITION BY zid) AS nz
        FROM cand
    ) c WHERE ns = 1 AND nz = 1
)
UPDATE conversations SET matched_conversation_id = uniq.zid, match_delta_ms = uniq.delta
FROM uniq WHERE conversations.id = uniq.sid
"""
_SAME = (
    "z.orig_h = s.orig_h AND z.orig_p = s.orig_p AND z.resp_h = s.resp_h AND z.resp_p = s.resp_p"
)
_SWAPPED = (
    "z.orig_h = s.resp_h AND z.orig_p = s.resp_p AND z.resp_h = s.orig_h AND z.resp_p = s.orig_p"
)


def match_evidence(db: Session, item: EvidenceItem, parser: EvidenceFormat) -> int:
    """Match the connections of one newly imported evidence item, read with `parser`. Returns
    how many pairs were linked. Runs in the caller's transaction and under its row-level
    security."""
    if parser == EvidenceFormat.SYSMON:
        new = "s"
    elif parser in NETWORK:
        new = "z"
    else:
        return 0
    window = get_settings().flow_match_seconds
    total = 0
    for join in (_SAME, _SWAPPED):
        result = db.execute(
            text(_MATCH.format(join=join, new=new)),
            {"ev": item.id, "ws": item.workspace_id, "w": window},
        )
        total += int(getattr(result, "rowcount", 0) or 0)
    return total


def matched_count(db: Session, workspace_id: uuid.UUID) -> int:
    return int(
        db.execute(
            text(
                "SELECT count(*) FROM conversations WHERE workspace_id = :ws "
                "AND matched_conversation_id IS NOT NULL"
            ),
            {"ws": workspace_id},
        ).scalar()
        or 0
    )
