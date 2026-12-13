import { describe, expect, it } from "vitest";
import { CONN_STATE, FORMAT_LABEL, formatBytes, serviceText, type ServiceObservation } from "./api";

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
