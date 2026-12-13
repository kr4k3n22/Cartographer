# ADR 0007: Live ingestion from Zeek and Sysmon forwarders

- Status: accepted for the live ingestion PR (2026-12-13)

## Context

Until now every log reached Cartographer as a file an analyst uploaded. Sites that run Zeek
sensors or Sysmon on Windows hosts want those logs to arrive as they are written, so the map and
the Traffic views stay current. Later work (baselines, living-off-the-land detections and hunting
views) depends on Sysmon process creation, process access and network events, so the pipeline
has to carry more than connections.

The core rules still apply: everything shown must trace back to stored evidence, imported data is
untrusted, workspace isolation is enforced in the database, every change is audited, and the core
must work with no outbound network access.

## Decisions

**Forwarders push over HTTP.** A forwarder (Vector, Fluent Bit, Logstash, NXLog or anything that
can POST) sends batches to `POST /api/v1/ingest` with `Authorization: Bearer <token>`. A batch is
newline-delimited JSON or a JSON array, plain or gzip (`Content-Encoding: gzip`). Cartographer
does not pull from sensors, run agents, or open any outbound connection, so the offline rule
holds and no new container or network route is needed. Syslog and Kafka listeners were left out:
both need a new listening service and give no way to authenticate each sender.

**One token per source, stored as a hash.** A workspace administrator creates a live source with
a name and a kind (Zeek or Sysmon). The token (`cgi_` plus 32 random bytes, URL-safe) is shown
once. Only its SHA-256 and the first eight characters are stored. Replacing the token invalidates
the old one at once; revoking the source rejects its token and deactivates its account. Batches
already received stay as evidence.

**Each source acts as its own service account.** Creating a source also creates a user with
`is_service` set, an unusable password hash and analyst membership in that one workspace. Batches
are stored and parsed as that user, so the existing row-level security, the uploader field on
evidence and the audit trail all work unchanged, and a source can never write outside its
workspace. Service accounts cannot sign in, have their password reset, be edited on the Users
page, or have their membership changed or removed; they are managed only through their source.

**Token lookup runs before any user is known.** Row-level security needs a user id, but the
request only carries a token. A `SECURITY DEFINER` function, `ingest_source_for_token(hash)`,
returns the source, workspace and service user for an unrevoked token and nothing else. Only the
application role may call it. Everything after the lookup runs under the service user's RLS
context.

**Every batch is evidence.** The request body is written to the write-once evidence store with
its SHA-256, named after the source and the time it arrived, and linked to the source
(`evidence_items.ingest_source_id`). An import job is queued like an upload. A retry of the same
bytes is answered with the existing evidence id and `"duplicate": true` and is not parsed twice.
Live batches are left out of the Evidence tab list (they would bury uploaded files) and are listed
per source on the Live sources page instead. The Traffic views treat all batches of a source as
one source with a batch count.

**Limits.** A batch must declare `Content-Length` and may be at most 8 MiB as sent
(`CARTOGRAPHER_INGEST_MAX_BATCH_BYTES`, capped at 9 MiB so it stays under the web proxy's 10 MB
body limit). Unknown encodings are refused with 415, gzip without gzip content with 422, and an
empty body with 422.

**Sysmon parser.** A new parser reads Sysmon events from Winlogbeat (ECS), Windows event JSON
(`Event.System` / `EventData`, including PowerShell exports in UTF-16), flat NXLog or Splunk
records, and Fluent Bit `winevtlog` records whose fields are in a `Message` text block. It keeps:

| Event | Stored as | Why |
| --- | --- | --- |
| 1 process create | endpoint event | process chains, LOLBin use |
| 3 network connect | connection + endpoint event | map edges with the process behind them |
| 10 process access | endpoint event | LSASS and other credential access |
| 11 file create | endpoint event, only `ntds.dit` and SAM/SYSTEM/SECURITY hive copies | credential theft |
| 13 registry set | endpoint event, only PortProxy and Run keys | proxying and persistence |
| 22 DNS query | DNS event + endpoint event | names for addresses |

Other event ids and other channels are counted and skipped. The computer that logged an event is
treated as the local end of a connection (source if `Initiated` is true, destination otherwise),
and is proposed for review as a host name the host reported about itself.

**New Zeek logs.** `kerberos.log`, `dce_rpc.log`, `rdp.log` and `ssh.log` are read into protocol
events, for both uploads and live batches, because the planned admin-protocol baselines and
credential detections need them. JSON records wrapped in a `message` or `log` string (as Vector,
Fluent Bit and Logstash send them) are unwrapped.

**Endpoint events get their own table.** Process and registry fields do not fit the protocol
event shape, and later detections need to query process GUIDs and parent chains with indexes.
`endpoint_events` is workspace-scoped with forced RLS and the same workspace check trigger as
other evidence-derived tables. Command lines, paths and registry values are stored and shown as
text only.

**No repeated proposals.** A live source sends the same hosts again and again. A host proposal
whose identifiers are already in a proposal from the same source is skipped and counted
(`hosts_already_proposed`), so the Review tab is not flooded. Connections and events are still
stored for every batch.

## Consequences

- Forwarders need network reach to the web origin, and operators have to keep tokens secret on
  the sensor. A leaked token lets someone add evidence to one workspace as that source, which is
  visible (every batch is evidence with an audit event) and is stopped by replacing the token.
- There is no rate limit per source yet. A misbehaving forwarder can fill the evidence store; the
  batch counters on the Live sources page make that visible. Rate limits and quotas are left for
  M8 hardening.
- Each batch is parsed on its own. A Zeek connection split across two batches is stored as two
  records, as Zeek logs it.
- Sysmon gives no service names, so live Sysmon batches do not propose services; only Zeek does.
- Sysmon event 3 `Initiated` is trusted to decide which end is local. Some forwarders drop it; the
  parser then assumes the logging host started the connection.

## Alternatives considered

- **Pull from Zeek sensors over SSH or SMB.** Needs credentials for every sensor stored in
  Cartographer and outbound connections from the backend. Rejected.
- **Syslog listener.** No sender authentication without mutual TLS, and a new listening service
  in the backend network. Deferred; a forwarder can turn syslog into HTTP batches.
- **Store live events without evidence records.** Cheaper, but breaks the rule that every
  observation traces back to stored, hashed evidence. Rejected.
- **API keys on normal user accounts.** Would tie a sensor to a person and let a leaked key act
  with that person's full rights. Rejected in favour of one service account per source.
