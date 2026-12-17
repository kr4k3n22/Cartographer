import { describe, expect, it } from "vitest";
import { counts, figure, filterIdentities, type Identity, type IdentityHost } from "./identity";

const host = (name: string, observed: boolean, potential: boolean): IdentityHost => ({
  host: name, is_address: false, asset_id: null, asset_name: "", observed, potential, access: [],
});
const person = (key: string, hosts: IdentityHost[], names: string[] = []): Identity => ({
  key, user: key, domain: "corp", names: names.map((name) => ({ name, sources: ["sysmon"] })), join: "same_name",
  notes: [], sid: "", enabled: null, admin_count: null, groups: [], hosts,
});

describe("identity helpers", () => {
  const alice = person("corp\\alice", [host("a", true, false), host("b", true, true), host("c", false, true)], ["CORP\\alice"]);
  const bob = person("corp\\bob", [host("a", true, false)]);

  it("counts observed, potential and potential-only hosts", () => {
    expect(counts(alice)).toEqual({ observed: 2, potential: 2, potentialOnly: 1 });
  });

  it("filters by name and by kind of access", () => {
    expect(filterIdentities([alice, bob], "ALICE", "all").map((i) => i.key)).toEqual(["corp\\alice"]);
    expect(filterIdentities([alice, bob], "", "potential_only").map((i) => i.key)).toEqual(["corp\\alice"]);
    expect(filterIdentities([alice, bob], "", "observed")).toHaveLength(2);
  });

  it("puts observed hosts first and centres the account", () => {
    const f = figure([host("z", false, true), host("b", true, false), host("a", true, false)]);
    expect(f.rows.map((r) => r.host.host)).toEqual(["a", "b", "z"]);
    expect(f.accountY).toBeGreaterThan(f.rows[0]!.y);
    expect(f.accountY).toBeLessThan(f.rows[2]!.y);
  });
});
