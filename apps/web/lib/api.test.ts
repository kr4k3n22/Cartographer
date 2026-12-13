import { describe, expect, it } from "vitest";
import {
  CONN_STATE,
  FORMAT_LABEL,
  formatBytes,
  movedSummary,
  notRestoredText,
  resolveProfile,
  serviceText,
  utcFromInput,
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

describe("utcFromInput", () => {
  it("reads a datetime-local value as UTC", () => {
    expect(utcFromInput("2025-12-12T08:30")).toBe("2025-12-12T08:30:00Z");
    expect(utcFromInput("")).toBe("");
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
