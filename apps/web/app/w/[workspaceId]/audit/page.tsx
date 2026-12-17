"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, type AuditEvent, type Page } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

const PAGE = 100;

function changed(e: AuditEvent): string {
  if (!e.prior || !e.new) return "";
  const keys = Object.keys(e.new).filter(
    (k) => !["version", "updated_at", "updated_by"].includes(k) && JSON.stringify(e.prior?.[k]) !== JSON.stringify(e.new?.[k]),
  );
  return keys.join(", ");
}

export default function AuditPage() {
  const ws = useWorkspace();
  const [offset, setOffset] = useState(0);
  const events = useQuery({
    queryKey: ["audit", ws.id, "all", offset],
    queryFn: () => api<Page<AuditEvent>>(`/workspaces/${ws.id}/audit`, { query: { offset, limit: PAGE } }),
  });
  return (
    <main className="pad">
      <h1>Audit log</h1>
      <p className="muted small">Append-only record of every change in this workspace.</p>
      <table className="data small">
        <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Object</th><th>Fields changed</th><th>Outcome</th></tr></thead>
        <tbody>
          {events.data?.items.map((e) => (
            <tr key={e.id}>
              <td><Time value={e.occurred_at} /></td>
              <td>{e.username}</td>
              <td className="mono">{e.action}</td>
              <td>{e.object_type} <span className="muted mono">{e.object_id?.slice(0, 8)}</span></td>
              <td>{changed(e)}</td>
              <td>{e.outcome}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {events.data && events.data.total > PAGE && (
        <div className="row" style={{ marginTop: 8 }}>
          <button disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>Newer</button>
          <button disabled={offset + PAGE >= events.data.total} onClick={() => setOffset(offset + PAGE)}>Older</button>
        </div>
      )}
    </main>
  );
}
