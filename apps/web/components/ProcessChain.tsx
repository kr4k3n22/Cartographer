"use client";

import { useQuery } from "@tanstack/react-query";
import { api, baseName, endpointSummary, ENDPOINT_KIND_LABEL, type EndpointEvent, type ProcessTree } from "@/lib/api";
import { Time } from "@/components/Time";
import { ExplainCommand } from "@/components/AiAnswer";


function ProcessLine({ e, depth, current }: { e: EndpointEvent; depth: number; current?: boolean }) {
  return (
    <li style={{ paddingLeft: depth * 16 }} className={current ? "selected" : ""}>
      <span className="mono">{baseName(e.image) || "unknown image"}</span>{" "}
      <span className="small muted"><Time value={e.ts} />{e.user_name ? `, ${e.user_name}` : ""}</span>
      {e.command_line && (
        <div style={{ paddingLeft: 16 }}>
          <code className="small" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{e.command_line}</code>
        </div>
      )}
    </li>
  );
}

/**
 * The process-create events that lead to a Sysmon process GUID, what it started and what it did.
 * Only collected events are shown; a gap is stated, never filled in.
 */
export function ProcessChain({ base, guid, onClose }: { base: string; guid: string; onClose?: () => void }) {
  const tree = useQuery({
    queryKey: ["process-tree", base, guid],
    queryFn: () => api<ProcessTree>(`${base}/traffic/process-tree`, { query: { process_guid: guid } }),
  });
  const t = tree.data;
  return (
    <section className="card stack small" aria-label="Process chain" style={{ marginTop: 8 }}>
      <div className="row">
        <strong className="grow">Process chain for <code>{guid}</code></strong>
        {onClose && <button type="button" onClick={onClose}>Close</button>}
      </div>
      {tree.error && <p className="error" role="alert">{tree.error.message}</p>}
      {t && !t.process && (
        <p className="muted">
          No process creation event was collected for this process, so its parent and command line are unknown.
        </p>
      )}
      {t && (
        <>
          <ul className="plain">
            {t.missing_parent && (
              <li className="muted">The parent above this point was not collected.</li>
            )}
            {t.ancestors.map((a, i) => <ProcessLine key={a.id} e={a} depth={i} />)}
            {t.process && <ProcessLine e={t.process} depth={t.ancestors.length} current />}
            {t.children.map((c) => <ProcessLine key={c.id} e={c} depth={t.ancestors.length + 1} />)}
          </ul>
          {t.process && <ExplainCommand base={base} eventId={t.process.id} />}
          {t.children.length === 200 && <p className="muted">Only the first 200 child processes are shown.</p>}
          <h4 style={{ margin: 0 }}>What this process did</h4>
          {t.activity.length === 0 ? (
            <p className="muted">No other events were collected for this process.</p>
          ) : (
            <table className="grid">
              <thead><tr><th>Time</th><th>Event</th><th>What happened</th></tr></thead>
              <tbody>
                {t.activity.map((e) => (
                  <tr key={e.id}>
                    <td><Time value={e.ts} /></td>
                    <td><span className="badge">{ENDPOINT_KIND_LABEL[e.kind]}</span></td>
                    <td>{endpointSummary(e)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {t.activity.length === 500 && <p className="muted">Only the first 500 events are shown.</p>}
          <p className="muted" style={{ margin: 0 }}>
            Built from Sysmon process GUIDs as the hosts logged them. Command lines are text from the evidence and are
            never run.
          </p>
        </>
      )}
    </section>
  );
}
