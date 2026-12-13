import { describe, expect, it } from "vitest";
import {
  aiHost,
  aiPending,
  byTactic,
  huntState,
  parseTechniques,
  gapText,
  whoText,
  type CoverageRow,
  scorePercent,
  signalBasis,
  accountSource,
  referenceProvides,
  hitSuppression,
  isRuleFacet,
  baseName,
  CONN_STATE,
  deviationText,
  hourOfWeek,
  endpointSummary,
  forwarderExamples,
  noteByline,
  FORMAT_LABEL,
  formatBytes,
  movedSummary,
  notRestoredText,
  resolveProfile,
  scanStatusText,
  serviceText,
  splitTargets,
  type AssetNote,
  type EndpointEvent,
  type ImportProfile,
  type ServiceObservation,
} from "./api";

const svc = (over: Partial<ServiceObservation>): ServiceObservation => ({
  id: "s",
  host_observation_id: "h",
  evidence_id: "e",
  asset_id: null,
  observed_at: null,
  protocol: "tcp",
  port: 22,
  state: "open",
  service_name: "ssh",
  product: "",
  version: "",
  extra_info: "",
  method: "",
  ...over,
});

describe("formatBytes", () => {
  it("uses binary units", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MiB");
    expect(formatBytes(300 * 1024 * 1024)).toBe("300 MiB");
  });
});

describe("serviceText", () => {
  it("shows product and version only when present", () => {
    expect(serviceText(svc({}))).toBe("22/tcp ssh");
    expect(serviceText(svc({ product: "OpenSSH", version: "9.6" }))).toBe("22/tcp ssh (OpenSSH 9.6)");
    expect(serviceText(svc({ service_name: "", port: 9999 }))).toBe("9999/tcp unknown");
  });
});

describe("packet capture labels", () => {
  it("describes every Zeek state that counts as an answered service", () => {
    for (const state of ["SF", "S1", "S2", "S3", "RSTO", "RSTR"]) {
      expect(CONN_STATE[state]).toMatch(/established|completed/);
    }
    expect(CONN_STATE.REJ).toBe("rejected");
    expect(FORMAT_LABEL.pcap).toBe("Packet capture");
  });
});

const cim: ImportProfile = {
  id: "splunk_cim_traffic",
  name: "CIM",
  description: "",
  builtin: true,
  mapping: { ts: ["firstTime", "_time"], src_ip: ["src_ip", "src"], dst_ip: ["dest_ip", "dest"], count: ["count"] },
};

describe("resolveProfile", () => {
  it("matches column names without regard to case and keeps the file's spelling", () => {
    expect(resolveProfile(["FirstTime", "src", "DEST_IP", "count"], cim, ["ts", "src_ip", "dst_ip"])).toEqual({
      ts: "FirstTime",
      src_ip: "src",
      dst_ip: "DEST_IP",
      count: "count",
    });
  });
  it("returns null when a required field has no column", () => {
    expect(resolveProfile(["_time", "src"], cim, ["ts", "src_ip", "dst_ip"])).toBeNull();
  });
});

describe("resolution summaries", () => {
  it("counts what a merge moved, singular where it should be", () => {
    expect(movedSummary({ identifiers: 3, relationships_removed: 1, tags_added: 2, observations: 0 })).toBe(
      "3 identifiers, 1 relationship removed, 2 tags added",
    );
    expect(movedSummary({})).toBe("nothing besides the record itself");
  });
  it("explains rows an undo left in place", () => {
    expect(notRestoredText({})).toBe("");
    expect(notRestoredText({ identifiers: ["a", "b"], map_nodes: ["c"] })).toBe(
      "Left in place because later changes touched them: 2 identifiers, 1 map position.",
    );
  });
});

const ev = (over: Partial<EndpointEvent>): EndpointEvent => ({
  id: "e",
  evidence_id: "v",
  ts: "2026-12-13T00:00:00Z",
  computer: "ws-07",
  event_id: 3,
  kind: "network_connect",
  process_guid: "",
  parent_process_guid: "",
  image: "C:\\Windows\\System32\\certutil.exe",
  command_line: "",
  parent_image: "",
  parent_command_line: "",
  user_name: "",
  target: "",
  granted_access: "",
  hashes: "",
  orig_h: "10.0.0.7",
  orig_p: 50000,
  resp_h: "203.0.113.9",
  resp_p: 443,
  proto: "tcp",
  extra: {},
  ...over,
});

describe("endpoint events", () => {
  it("takes the file name from Windows and POSIX paths", () => {
    expect(baseName("C:\\Windows\\System32\\lsass.exe")).toBe("lsass.exe");
    expect(baseName("/usr/bin/ssh")).toBe("ssh");
    expect(baseName("cmd.exe")).toBe("cmd.exe");
  });

  it("describes connections from the logging host's side", () => {
    expect(endpointSummary(ev({ extra: { initiated: true, destination_hostname: "cdn.example" } }))).toBe(
      "connected to 203.0.113.9:443/tcp (cdn.example)",
    );
    expect(endpointSummary(ev({ extra: { initiated: false } }))).toBe("accepted from 10.0.0.7:50000/tcp");
  });

  it("describes process access, DNS and registry events", () => {
    expect(
      endpointSummary(ev({ kind: "process_access", target: "C:\\Windows\\System32\\lsass.exe", granted_access: "0x1010" })),
    ).toBe("opened lsass.exe with access 0x1010");
    expect(endpointSummary(ev({ kind: "dns_query", target: "example.test", extra: { answers: ["192.0.2.1"] } }))).toBe(
      "looked up example.test: 192.0.2.1",
    );
    expect(endpointSummary(ev({ kind: "registry_set", target: "HKLM\\X", extra: { details: "1" } }))).toBe(
      "set HKLM\\X to 1",
    );
  });
});

describe("forwarder examples", () => {
  it("puts the URL and token into the Vector config for Zeek", () => {
    const [vector, curl] = forwarderExamples("zeek", "https://carto.example", "cgi_abc");
    expect(vector?.text).toContain('uri = "https://carto.example/api/v1/ingest"');
    expect(vector?.text).toContain('auth.token = "cgi_abc"');
    expect(curl?.text).toContain("Authorization: Bearer cgi_abc");
  });

  it("splits host and port for Fluent Bit and only turns on TLS for https", () => {
    const [fb] = forwarderExamples("sysmon", "http://10.0.0.5:8080", "cgi_abc");
    expect(fb?.text).toContain("Host        10.0.0.5");
    expect(fb?.text).toContain("Port        8080");
    expect(fb?.text).toContain("tls         Off");
    expect(fb?.text).not.toContain("tls.verify");
    const [secure] = forwarderExamples("sysmon", "https://carto.example", "cgi_abc");
    expect(secure?.text).toContain("Port        443");
    expect(secure?.text).toContain("tls.verify  On");
  });
});

describe("note byline", () => {
  const note: AssetNote = {
    id: "n",
    asset_id: "a",
    asset_name: "",
    body: "text",
    pinned: false,
    created_at: "T1",
    created_by: "u1",
    created_by_name: "Alex",
    updated_at: null,
    updated_by: null,
    updated_by_name: "",
    version: 1,
    revisions: 0,
    can_edit: false,
  };
  const when = (ts: string) => ts;
  it("names the author and time", () => {
    expect(noteByline(note, when)).toBe("Alex, T1");
  });
  it("names whoever changed it, unless it was the author", () => {
    expect(noteByline({ ...note, updated_at: "T2", updated_by: "u1" }, when)).toBe("Alex, T1 (changed T2)");
    expect(noteByline({ ...note, updated_at: "T2", updated_by: "u2", updated_by_name: "Sam" }, when)).toBe(
      "Alex, T1 (changed by Sam T2)",
    );
  });
});

describe("baseline wording", () => {
  it("turns hour-of-week numbers into days and hours", () => {
    expect(hourOfWeek("0")).toBe("Mon 00:00 UTC");
    expect(hourOfWeek("51")).toBe("Wed 03:00 UTC");
    expect(hourOfWeek("167")).toBe("Sun 23:00 UTC");
    expect(hourOfWeek("200")).toBe("200");
    expect(hourOfWeek("51", { minutes: -300, abbr: "EST" })).toBe("Wed 03:00 UTC (Tue 22:00 EST)");
    expect(hourOfWeek("0", { minutes: -300, abbr: "EST" })).toBe("Mon 00:00 UTC (Sun 19:00 EST)");
    expect(hourOfWeek("167", { minutes: 330, abbr: "UTC+05:30" })).toBe("Sun 23:00 UTC (Mon 04:30 UTC+05:30)");
    expect(hourOfWeek("5", { minutes: 0, abbr: "UTC" })).toBe("Mon 05:00 UTC");
  });
  it("writes a deviation as a sentence", () => {
    expect(deviationText({ facet: "port_out", subject: "10.0.0.1", value: "4444/tcp" })).toBe(
      "10.0.0.1 used outbound port 4444/tcp",
    );
    expect(deviationText({ facet: "new_host", subject: "10.0.0.77", value: "" })).toBe(
      "10.0.0.77 was not seen in training",
    );
    expect(deviationText({ facet: "hour", subject: "10.0.0.1", value: "51" })).toBe(
      "10.0.0.1 was active at Wed 03:00 UTC",
    );
  });
});

describe("reference data", () => {
  it("names what a loaded set provides", () => {
    expect(referenceProvides({ provides_asn: true, provides_country: true })).toBe("ASN and country");
    expect(referenceProvides({ provides_asn: false, provides_country: true })).toBe("country");
    expect(referenceProvides({ provides_asn: false, provides_country: false })).toBe("nothing usable");
  });
});

describe("device profile", () => {
  it("says how an account was seen without claiming a logon", () => {
    expect(accountSource({ source: "kerberos", detail: "2 services" })).toBe(
      "requested Kerberos tickets from this device's address (2 services)",
    );
    expect(accountSource({ source: "sysmon", detail: "dns_query, process_create" })).toBe(
      "named in Sysmon events from this computer (dns query, process create)",
    );
  });
});

describe("detection suppressions", () => {
  const hit = { rule: "lsass_access", subject: "WS-07.corp.test", image: "C:\\Temp\\Tool.EXE" };
  it("hides one process on one host", () => {
    expect(hitSuppression(hit, "exact", " backup agent ")).toEqual({
      facet: "rule:lsass_access",
      subject: "WS-07.corp.test",
      value: "tool.exe",
      reason: "backup agent",
    });
  });
  it("hides a host or a process name on its own", () => {
    expect(hitSuppression(hit, "subject", "x")).toMatchObject({ subject: "WS-07.corp.test", value: "" });
    expect(hitSuppression(hit, "process", "x")).toMatchObject({ subject: "", value: "tool.exe" });
  });
  it("keeps the host for hits with no process", () => {
    const net = { rule: "dcsync", subject: "10.20.1.30", image: "" };
    expect(hitSuppression(net, "process", "x")).toMatchObject({ subject: "10.20.1.30", value: "" });
  });
  it("tells rule suppressions from baseline ones", () => {
    expect(isRuleFacet("rule:dcsync")).toBe(true);
    expect(isRuleFacet("peer_out")).toBe(false);
  });
});

describe("role assessments", () => {
  it("formats scores and signal bases", () => {
    expect(scorePercent(0.716)).toBe("72%");
    expect(scorePercent(1.2)).toBe("100%");
    expect(signalBasis({ kind: "service", clients: 13, records: 1 })).toBe("13 clients, 1 session");
    expect(signalBasis({ kind: "protocol", clients: 0, records: 12 })).toBe("12 records");
    expect(signalBasis({ kind: "scan", clients: 0, records: 0 })).toBe("seen open in a scan, not in traffic");
  });
});

describe("hunting helpers", () => {
  it("formats gaps", () => {
    expect(gapText(30)).toBe("30 s");
    expect(gapText(900)).toBe("15 min");
    expect(gapText(9000)).toBe("2.5 h");
    expect(gapText(3 * 86400)).toBe("3 d");
  });
  it("names hosts", () => {
    expect(whoText({ address: "10.0.0.1", asset_id: null, asset_name: null, asset_type: null })).toBe("10.0.0.1");
    expect(whoText({ address: "10.0.0.1", asset_id: "a", asset_name: "fw", asset_type: "firewall" })).toBe("fw (10.0.0.1)");
  });
  it("groups techniques by tactic in order", () => {
    const row = (technique: string, tactic: string): CoverageRow =>
      ({ technique, tactic, name: "", state: "no_data", rules: [], views: [] });
    const groups = byTactic([row("T1", "Execution"), row("T2", "Execution"), row("T3", "Exfiltration")]);
    expect(groups.map(([t, rs]) => [t, rs.length])).toEqual([["Execution", 2], ["Exfiltration", 1]]);
  });
});

describe("hunt helpers", () => {
  it("parses technique lists", () => {
    expect(parseTechniques("t1021.001, T1071 T1071;T10 lateral")).toEqual({ ok: ["T1021.001", "T1071"], bad: ["T10", "lateral"] });
    expect(parseTechniques("")).toEqual({ ok: [], bad: [] });
  });
  it("describes state", () => {
    expect(huntState({ status: "open", outcome: null, concluded_by_name: "" })).toBe("Open");
    expect(huntState({ status: "concluded", outcome: "escalated", concluded_by_name: "Dana" })).toBe("Escalated, concluded by Dana");
  });
});

describe("discovery helpers", () => {
  it("splits targets typed in any common way and drops repeats", () => {
    expect(splitTargets("10.0.0.1, 10.0.0.0/24\n10.0.0.1;  192.0.2.5 ")).toEqual(["10.0.0.1", "10.0.0.0/24", "192.0.2.5"]);
    expect(splitTargets("  ")).toEqual([]);
  });
  it("describes scan states", () => {
    expect(scanStatusText({ status: "running", cancel_requested: true, import_status: null })).toBe("Stopping");
    expect(scanStatusText({ status: "succeeded", cancel_requested: false, import_status: "running" })).toBe("Done, parsing results");
    expect(scanStatusText({ status: "succeeded", cancel_requested: false, import_status: "succeeded" })).toBe("Done");
    expect(scanStatusText({ status: "queued", cancel_requested: false, import_status: null })).toBe("Waiting for the scanner");
  });
});

describe("AI helpers", () => {
  it("labels a provider by its host", () => {
    expect(aiHost("http://cartographer-ollama:11434/v1")).toBe("cartographer-ollama");
    expect(aiHost("https://api.example.com/v1")).toBe("api.example.com");
    expect(aiHost("not a url")).toBe("not a url");
  });
  it("treats queued and running requests as pending", () => {
    expect(aiPending({ status: "queued" })).toBe(true);
    expect(aiPending({ status: "running" })).toBe(true);
    expect(aiPending({ status: "failed" })).toBe(false);
    expect(aiPending({ status: "succeeded" })).toBe(false);
  });
});
