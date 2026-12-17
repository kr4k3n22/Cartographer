"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { accountSource, api, FACET_TEXT, hourOfWeek, type DeviceProfile as Profile } from "@/lib/api";
import { Time } from "@/components/Time";
import { useTime } from "@/lib/timezone";


const SHOWN = 8;

/** One device's part of the newest baseline, and the accounts records tie to it. */
export function DeviceProfile({ workspaceId, assetId }: { workspaceId: string; assetId: string }) {
  const t = useTime();
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const profile = useQuery({
    queryKey: ["device-profile", workspaceId, assetId],
    queryFn: () => api<Profile>(`/workspaces/${workspaceId}/assets/${assetId}/profile`),
  });
  const p = profile.data;
  if (profile.error) return <p className="error small">{profile.error.message}</p>;
  if (!p) return null;
  const people = p.accounts.filter((a) => !a.system);
  const system = p.accounts.filter((a) => a.system);
  return (
    <div className="stack small">
      <h4 style={{ margin: 0 }}>Accounts seen on this device</h4>
      <p className="muted" style={{ margin: 0 }}>
        {p.names.length ? `From Sysmon events logged by ${p.names.join(", ")}` : "No host name is recorded for this device, so Sysmon events cannot be matched to it"}
        {p.addresses.length ? `, and Kerberos requests from ${p.addresses.join(", ")}.` : ". No address is recorded, so Kerberos requests cannot be matched."}{" "}
        These show an account was used here, not that someone was signed in at the time.
      </p>
      {p.accounts.length === 0 && (
        <p className="muted" style={{ margin: 0 }}>
          None in the records. Accounts appear once Sysmon or Zeek Kerberos data names this device.
        </p>
      )}
      {people.length > 0 && (
        <table className="data">
          <thead><tr><th>Account</th><th>How it was seen</th><th>Records</th><th>Last seen</th></tr></thead>
          <tbody>
            {people.map((a) => (
              <tr key={`${a.source}|${a.account}`}>
                <td className="mono">{a.account}</td>
                <td>{accountSource(a)}</td>
                <td>{a.count.toLocaleString()}</td>
                <td title={`First seen ${t.fmt(a.first_seen)}`}>
                  <Time value={a.last_seen} />
                  {a.evidence_ids[0] && (
                    <div><Link href={`/w/${workspaceId}/traffic?evidence=${a.evidence_ids[0]}`}>evidence</Link></div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {system.length > 0 && (
        <p className="muted" style={{ margin: 0 }}>
          Built-in and computer accounts: {system.map((a) => a.account).join(", ")}.
        </p>
      )}

      <h4 style={{ margin: "8px 0 0" }}>Baseline for this device</h4>
      {!p.baseline && (
        <p className="muted" style={{ margin: 0 }}>
          No baseline has been built in this workspace yet. Build one on the{" "}
          <Link href={`/w/${workspaceId}/baselines`}>Baselines</Link> tab.
        </p>
      )}
      {p.baseline && (
        <>
          <p className="muted" style={{ margin: 0 }}>
            From <Link href={`/w/${workspaceId}/baselines`}>{p.baseline.name}</Link>, trained{" "}
            <Time date value={p.baseline.train_start} /> to <Time date value={p.baseline.train_end} />.
          </p>
          {Object.keys(p.facets).length === 0 && (
            <p className="muted" style={{ margin: 0 }}>This device did nothing the baseline recorded in its training window.</p>
          )}
          {Object.entries(p.facets).map(([facet, f]) => {
            const [, verb] = FACET_TEXT[facet] ?? ["", facet];
            const items = open[facet] ? f.items : f.items.slice(0, SHOWN);
            const accountsHere = facet === "account_host";
            return (
              <div key={facet}>
                <strong>{accountsHere ? "Accounts that ran processes here" : verb}</strong>{" "}
                <span className="muted">({f.total.toLocaleString()})</span>
                <ul className="plain mono">
                  {items.map((e) => (
                    <li key={`${e.subject}|${e.value}`}>
                      {accountsHere ? e.subject : facet === "hour" ? hourOfWeek(e.value, t.offset) : e.value}{" "}
                      <span className="muted">×{e.count.toLocaleString()}</span>
                    </li>
                  ))}
                </ul>
                {f.items.length > SHOWN && (
                  <button className="link" onClick={() => setOpen({ ...open, [facet]: !open[facet] })}>
                    {open[facet] ? "Show fewer" : `Show ${f.items.length - SHOWN} more`}
                  </button>
                )}
                {f.total > f.items.length && open[facet] && (
                  <span className="muted"> The {f.items.length} most frequent are shown.</span>
                )}
              </div>
            );
          })}
        </>
      )}
    </div>
  );
}
