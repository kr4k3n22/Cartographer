"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { Fragment, useState } from "react";
import { MatchRow, NoData } from "@/components/Vulnerabilities";
import { api, type WorkspaceVulns } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

export default function VulnerabilitiesPage() {
  const ws = useWorkspace();
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["vulnerabilities", ws.id],
    queryFn: () => api<WorkspaceVulns>(`/workspaces/${ws.id}/vulnerabilities`),
  });
  const d = q.data;
  const withMatches = d?.rows.filter((r) => r.matches > 0) ?? [];
  return (
    <main className="pad stack">
      <h1 style={{ marginBottom: 0 }}>Known vulnerabilities</h1>
      <p className="muted" style={{ margin: 0 }}>
        Software versions recorded for each asset (scan banners and CPEs, Zeek SSH banners, an identified iOS version),
        checked against the CVE and KEV data loaded on this server. A match means the version is listed as affected. It
        does not confirm the host is vulnerable: Linux distributions backport fixes without changing the version, and
        some CVEs need a configuration Cartographer cannot see. Confirm on the host before you act.
      </p>
      {q.error && <p className="error" role="alert">{q.error.message}</p>}
      {d && <NoData status={d.status} />}
      {d && (
        <p className="small muted" style={{ margin: 0 }}>
          {d.assets_checked} assets checked, {d.rows.length} with a recorded version, {withMatches.length} with a match.
          {d.status.nvd_sets > 0 && ` Data: ${d.status.nvd_records.toLocaleString()} CVEs in ${d.status.nvd_sets} NVD file${d.status.nvd_sets === 1 ? "" : "s"}`}
          {d.status.kev_sets > 0 ? `, ${d.status.kev_records.toLocaleString()} KEV entries.` : d.status.nvd_sets > 0 ? ", no KEV catalog loaded." : ""}
        </p>
      )}
      {d && d.rows.length > 0 && (
        <table className="data">
          <thead>
            <tr><th>Asset</th><th>Versions</th><th>Matches</th><th>Known exploited</th><th>Highest score</th></tr>
          </thead>
          <tbody>
            {d.rows.map((r) => (
              <Fragment key={r.asset_id}>
                <tr onClick={() => setOpen(open === r.asset_id ? null : r.asset_id)} style={{ cursor: r.matches ? "pointer" : undefined }}>
                  <td><Link href={`/w/${ws.id}/assets?asset=${r.asset_id}`} onClick={(e) => e.stopPropagation()}>{r.asset_name}</Link></td>
                  <td>{r.software}</td>
                  <td>{r.matches}</td>
                  <td>{r.kev ? <span className="kev-tag">{r.kev} KEV</span> : <span className="muted">none</span>}</td>
                  <td>{r.top_score !== null ? r.top_score.toFixed(1) : <span className="muted">none</span>}</td>
                </tr>
                {open === r.asset_id && r.top.length > 0 && (
                  <tr>
                    <td colSpan={5}>
                      <table className="data small">
                        <tbody>{r.top.map((m) => <MatchRow key={m.cve_id} m={m} />)}</tbody>
                      </table>
                      {r.matches > r.top.length && (
                        <p className="small" style={{ margin: 0 }}>
                          <Link href={`/w/${ws.id}/assets?asset=${r.asset_id}`}>All {r.matches} on the asset page</Link>
                        </p>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
      {d && d.status.nvd_sets > 0 && <p className="small muted" style={{ margin: 0 }}>{d.status.notice}</p>}
    </main>
  );
}
