"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, parseTechniques, roleCount, type Hypothesis, type HypothesisStatus } from "@/lib/api";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";
import { HypothesisStatusBadge } from "@/components/investigate/parts";

const TABS: [HypothesisStatus | "", string][] = [
  ["", "All"], ["open", "Open"], ["supported", "Supported"], ["refuted", "Refuted"],
  ["inconclusive", "Inconclusive"], ["converted", "Became findings"],
];

export default function HypothesesPage() {
  const ws = useWorkspace();
  const router = useRouter();
  const qc = useQueryClient();
  const [url, setUrl] = useUrlState({ state: "" }, { state: ["open", "supported", "refuted", "inconclusive", "converted"] });
  const tab = url.state as HypothesisStatus | "";
  const setTab = (v: HypothesisStatus | "") => setUrl({ state: v });
  const [error, setError] = useState("");
  const list = useQuery({
    queryKey: ["hypotheses", ws.id],
    queryFn: () => api<Hypothesis[]>(`/workspaces/${ws.id}/hypotheses`),
  });
  const create = useMutation({
    mutationFn: (body: Record<string, unknown>) => api<Hypothesis>(`/workspaces/${ws.id}/hypotheses`, { method: "POST", body }),
    onSuccess: (h) => {
      void qc.invalidateQueries({ queryKey: ["hypotheses", ws.id] });
      router.push(`/w/${ws.id}/hypotheses/${h.id}`);
    },
    onError: (e) => setError(e.message),
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget);
    const techniques = parseTechniques(String(d.get("techniques") ?? ""));
    if (techniques.bad.length) return setError(`Not ATT&CK technique IDs: ${techniques.bad.join(", ")}.`);
    setError("");
    create.mutate({
      statement: String(d.get("statement") ?? ""),
      needed_collection: String(d.get("needed_collection") ?? ""),
      techniques: techniques.ok,
    });
  }
  const items = (list.data ?? []).filter((h) => !tab || h.status === tab);

  return (
    <main className="pad">
      <h1>Hypotheses</h1>
      <p className="muted" style={{ maxWidth: 900 }}>
        A hypothesis is an idea you are testing, not a conclusion. Link what supports it and what contradicts it, note
        the collection you still need, and close it as supported, refuted or inconclusive. A lead analyst can turn a
        supported one into a draft finding.
      </p>
      <nav className="tabs" aria-label="Filter hypotheses" style={{ marginBottom: 10 }}>
        {TABS.map(([v, text]) => (
          <button key={v} type="button" className={tab === v ? "active" : ""} aria-pressed={tab === v} onClick={() => setTab(v)}>{text}</button>
        ))}
      </nav>
      {list.error && <p className="error">{list.error.message}</p>}
      {list.data && items.length === 0 && <p className="muted">{tab ? "None in this state." : "No hypotheses yet."}</p>}
      {items.length > 0 && (
        <table className="data">
          <thead>
            <tr><th>Hypothesis</th><th>State</th><th>Confidence</th><th>Techniques</th>
              <th title="Supporting links">For</th><th title="Contradicting links">Against</th><th>Opened</th></tr>
          </thead>
          <tbody>
            {items.map((h) => (
              <tr key={h.id}>
                <td style={{ maxWidth: 520 }}><Link href={`/w/${ws.id}/hypotheses/${h.id}`}>{h.statement}</Link></td>
                <td><HypothesisStatusBadge value={h.status} /></td>
                <td className="small">{h.confidence}</td>
                <td className="mono small">{h.techniques.join(", ")}</td>
                <td className="mono">{roleCount(h.counts, "supporting")}</td>
                <td className="mono">{roleCount(h.counts, "contradicting")}</td>
                <td className="small">{h.created_by_name}, <Time value={h.created_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {ws.canEdit && (
        <>
          <h2>New hypothesis</h2>
          <form className="card stack" style={{ maxWidth: 680 }} onSubmit={submit}>
            <label className="field">Statement
              <textarea name="statement" required rows={3} maxLength={5000}
                placeholder="An operator workstation is being used to reach the PLC network over RDP." />
            </label>
            <label className="field">Collection still needed (optional)
              <textarea name="needed_collection" rows={2} maxLength={5000} placeholder="Sysmon from the jump host; firewall logs for the OT boundary." />
            </label>
            <label className="field">ATT&CK techniques (optional)<input name="techniques" placeholder="T1021.001" /></label>
            {error && <p className="error" role="alert">{error}</p>}
            <div><button className="primary" disabled={create.isPending}>Add hypothesis</button></div>
          </form>
        </>
      )}
    </main>
  );
}
