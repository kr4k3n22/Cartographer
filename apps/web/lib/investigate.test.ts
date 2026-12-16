import { describe, expect, it } from "vitest";
import { actionText, confirmBlockers, linkCount, roleCount } from "./api";

const counts = { supporting_evidence: 2, affected_asset: 3, related_asset: 1, contradicting_indicator: 1 };

describe("link counts", () => {
  it("sums by target, optionally by role", () => {
    expect(linkCount(counts, "asset")).toBe(4);
    expect(linkCount(counts, "asset", "affected")).toBe(3);
    expect(linkCount(counts, "evidence", "supporting")).toBe(2);
    expect(linkCount(counts, "path")).toBe(0);
  });
  it("sums by role across targets", () => {
    expect(roleCount(counts, "supporting")).toBe(2);
    expect(roleCount(counts, "contradicting")).toBe(1);
    expect(roleCount({}, "related")).toBe(0);
  });
});

describe("confirmBlockers", () => {
  it("needs approval and evidence", () => {
    expect(confirmBlockers({ review_status: "draft", evidence_exception: "", counts: {} })).toHaveLength(2);
  });
  it("accepts a written exception instead of evidence", () => {
    expect(confirmBlockers({ review_status: "approved", evidence_exception: "Phone report", counts: {} })).toEqual([]);
    expect(confirmBlockers({ review_status: "approved", evidence_exception: "  ", counts: {} })).toHaveLength(1);
  });
  it("is clear once approved with supporting evidence", () => {
    expect(confirmBlockers({ review_status: "approved", evidence_exception: "", counts })).toEqual([]);
  });
});

describe("actionText", () => {
  it("names audit actions in words", () => {
    expect(actionText("finding.review.approve")).toBe("Approved");
    expect(actionText("link.created")).toBe("Link added");
    expect(actionText("hypothesis.converted")).toBe("Turned into a finding");
    expect(actionText("indicator.something_else")).toBe("something else");
  });
});
