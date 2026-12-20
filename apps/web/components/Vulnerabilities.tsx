"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { api, type AssetVulns, type SoftwareItem, type VulnMatch, type VulnStatus } from "@/lib/api";

// Known vulnerabilities matched by version (ADR 0035). Every match is a lead to check, not a
// finding: the version may carry a backported fix, and some CVEs need conditions we cannot see.

export function softwareName(s: SoftwareItem): string {
  return `${s.vendor.replace(/_/g, " ")} ${s.product.replace(/_/g, " ")} ${s.version}`;
}

export function NoData({ status }: { status: VulnStatus }) {
  if (status.nvd_sets > 0) return null;
  return (
    <p className="muted" style={{ margin: 0 }}>
      No CVE data is loaded. A system administrator can load NVD feeds and the CISA KEV catalog from the reference folder on
      the <Link href="/reference">Reference data</Link> page.
    </p>
  );
}

export function Severity({ m }: { m: VulnMatch }) {
  if (m.cvss_score === null) return <span className="muted">no score</span>;
  return (
    <span className={`sev sev-${m.severity || "none"}`} title={`CVSS ${m.cvss_version} base score`}>
      {m.cvss_score.toFixed(1)} {m.severity}
    </span>
  );
}

export function MatchRow({ m, software }: { m: VulnMatch; software?: SoftwareItem | undefined }) {
  return (
    <tr>
      <td className="mono sev">
        {m.cve_id}
        {m.kev && <span className="kev-tag" title="Listed in CISA's Known Exploited Vulnerabilities catalog">KEV</span>}
      </td>
      <td><Severity m={m} /></td>
      <td>
        {m.summary || <span className="muted">No description in the loaded data.</span>}
        <div className="muted">
          {software ? `${softwareName(software)}: ` : ""}{m.matched_by}
          {m.conditional && ". Applies only with another product or platform present, which is not checked"}
          {m.all_versions && ". The record lists no version bounds"}
        </div>
        {m.kev && (
          <div>
            CISA added it on {m.kev.date_added} (federal due date {m.kev.due_date}
            {m.kev.ransomware === "Known" ? ", known ransomware use" : ""}). Required action: {m.kev.required_action}
          </div>
        )}
      </td>
    </tr>
  );
}

export function AssetVulnerabilities({ workspaceId, assetId }: { workspaceId: string; assetId: string }) {
  const [all, setAll] = useState(false);
  const q = useQuery({
    queryKey: ["vulnerabilities", workspaceId, "asset", assetId],
    queryFn: () => api<AssetVulns>(`/workspaces/${workspaceId}/assets/${assetId}/vulnerabilities`),
  });
  const d = q.data;
  if (q.error) return <p className="error small" role="alert">{q.error.message}</p>;
  if (!d) return <p className="muted small">Loading…</p>;
  const shown = all ? d.matches : d.matches.slice(0, 8);
  return (
    <div className="stack small">
      <NoData status={d.status} />
      {d.software.length === 0 ? (
        <p className="muted" style={{ margin: 0 }}>
          No software versions recorded. A service version scan, Zeek SSH banners, or an identified iOS version give one.
        </p>
      ) : (
        <table className="data small">
          <thead><tr><th>Software and version</th><th>Seen in</th></tr></thead>
          <tbody>
            {d.software.map((s) => (
              <tr key={`${s.vendor}:${s.product}:${s.version}`}>
                <td className="mono">
                  {softwareName(s)}
                  {s.inferred && <span className="muted"> (inferred)</span>}
                </td>
                <td>
                  {s.sources.map((src, i) => (
                    <div key={i} title={src.evidence_id ? `Evidence ${src.evidence_id}` : undefined}>
                      {src.source}: <span className="mono">{src.observed}</span>
                    </div>
                  ))}
                  {s.backport_possible && (
                    <div className="muted">A distribution package: fixes are often backported without changing this version.</div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d.status.nvd_sets > 0 && d.software.length > 0 && (
        d.matches.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>No CVE in the loaded data lists these versions.</p>
        ) : (
          <>
            <p style={{ margin: 0 }}>
              {d.matches.length} CVE{d.matches.length === 1 ? "" : "s"} list a version recorded here
              {d.matches.some((m) => m.kev) ? `, ${d.matches.filter((m) => m.kev).length} of them known to be exploited` : ""}.
              These are possible matches by version, to confirm on the host.
            </p>
            <table className="data small">
              <tbody>
                {shown.map((m) => <MatchRow key={m.cve_id} m={m} software={d.software[m.software]} />)}
              </tbody>
            </table>
            {d.matches.length > shown.length && (
              <div><button onClick={() => setAll(true)}>Show all {d.matches.length}</button></div>
            )}
          </>
        )
      )}
      {d.status.nvd_sets > 0 && <p className="muted" style={{ margin: 0 }}>{d.status.notice}</p>}
    </div>
  );
}
