"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRef, useState } from "react";
import { Time } from "@/components/Time";
import { api } from "@/lib/api";
import {
  categoryText,
  fileProblem,
  isDirty,
  sortRules,
  type SigmaCheck,
  type SigmaRule,
  type SigmaTestResult,
} from "@/lib/sigma";
import { useWorkspace } from "@/lib/workspace";

function CheckSummary({ c }: { c: SigmaCheck }) {
  return (
    <dl className="facts small">
      <dt>Title</dt><dd>{c.title}</dd>
      <dt>Reads</dt><dd>{categoryText(c.category)}</dd>
      <dt>Level</dt>
      <dd>
        <span className={`badge level-${c.level}`}>{c.level}</span>
        {c.sigma_level !== c.level && <span className="muted"> (Sigma level {c.sigma_level})</span>}
      </dd>
      <dt>ATT&amp;CK</dt><dd className="mono">{c.techniques.join(", ") || <span className="muted">no technique tags</span>}</dd>
      <dt>Fields</dt><dd className="mono">{c.fields.join(", ")}</dd>
      {c.author && (<><dt>Author</dt><dd>{c.author}</dd></>)}
      {c.sigma_status && (<><dt>Status</dt><dd>{c.sigma_status}</dd></>)}
      {c.falsepositives.length > 0 && (<><dt>False positives</dt><dd>{c.falsepositives.join("; ")}</dd></>)}
      {c.references.length > 0 && (
        <>
          <dt>References</dt>
          {/* Shown as text, not links: a rule is untrusted input. */}
          <dd className="mono" style={{ wordBreak: "break-all", whiteSpace: "pre-line" }}>{c.references.join("\n")}</dd>
        </>
      )}
      {c.notes.length > 0 && (<><dt>Note</dt><dd>{c.notes.join(" ")}</dd></>)}
    </dl>
  );
}

function TestResult({ r, wsId }: { r: SigmaTestResult; wsId: string }) {
  return (
    <section className="stack small" aria-label="Test result" style={{ gap: 6 }}>
      <p style={{ margin: 0 }}>
        <strong>{r.matches.toLocaleString()}</strong> of {r.records.toLocaleString()} records match ({categoryText(r.check.category)}),
        from <Time value={r.start} /> to <Time value={r.end} />.
        {r.limited && " The scan stopped at its limit, so there may be more."}
      </p>
      {r.sample.length > 0 && (
        <table className="data small">
          <thead><tr><th>Time</th><th>Host</th><th>What matched</th><th>Evidence</th></tr></thead>
          <tbody>
            {r.sample.map((s, i) => (
              <tr key={s.record_id ?? i}>
                <td><Time value={s.ts} /></td>
                <td className="mono" style={{ whiteSpace: "nowrap" }}>{s.computer}</td>
                <td className="mono" style={{ wordBreak: "break-word" }}>{s.summary}</td>
                <td>
                  {s.evidence_id ? (
                    <Link href={`/w/${wsId}/traffic?view=endpoint&evidence=${s.evidence_id}`}>{s.evidence_id.slice(0, 8)}</Link>
                  ) : <span className="muted">none</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {r.matches > r.sample.length && <p className="muted" style={{ margin: 0 }}>Showing the first {r.sample.length}.</p>}
    </section>
  );
}

export default function SigmaRulesPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [days, setDays] = useState(7);
  const [error, setError] = useState("");
  const [check, setCheck] = useState<SigmaCheck | null>(null);
  const [test, setTest] = useState<SigmaTestResult | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const rules = useQuery({ queryKey: ["sigma-rules", ws.id], queryFn: () => api<SigmaRule[]>(`${base}/sigma-rules`) });
  const selected = rules.data?.find((r) => r.id === selectedId) ?? null;
  const dirty = isDirty(selected, draft);

  const reset = () => { setError(""); setCheck(null); setTest(null); };
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["sigma-rules", ws.id] });
    void qc.invalidateQueries({ queryKey: ["detection-rules", ws.id] });
    void qc.invalidateQueries({ queryKey: ["detections", ws.id] });
  };
  const onErr = (e: Error) => { setError(e.message); };

  const doCheck = useMutation({
    mutationFn: () => api<SigmaCheck>(`${base}/sigma-rules/check`, { method: "POST", body: { source: draft } }),
    onSuccess: (c) => { setError(""); setCheck(c); },
    onError: (e) => { setCheck(null); onErr(e); },
  });
  const doTest = useMutation({
    mutationFn: () => api<SigmaTestResult>(`${base}/sigma-rules/test`, { method: "POST", body: { source: draft, days } }),
    onSuccess: (r) => { setError(""); setTest(r); setCheck(r.check); },
    onError: (e) => { setTest(null); onErr(e); },
  });
  const save = useMutation({
    mutationFn: () =>
      selected
        ? api<SigmaRule>(`${base}/sigma-rules/${selected.id}`, { method: "PATCH", body: { version: selected.version, source: draft } })
        : api<SigmaRule>(`${base}/sigma-rules`, { method: "POST", body: { source: draft } }),
    onSuccess: (r) => { setError(""); setSelectedId(r.id); setDraft(r.source); refresh(); },
    onError: onErr,
  });
  const toggle = useMutation({
    mutationFn: (r: SigmaRule) =>
      api<SigmaRule>(`${base}/sigma-rules/${r.id}`, { method: "PATCH", body: { version: r.version, enabled: !r.enabled } }),
    onSuccess: refresh,
    onError: onErr,
  });
  const remove = useMutation({
    mutationFn: (r: SigmaRule) => api(`${base}/sigma-rules/${r.id}`, { method: "DELETE" }),
    onSuccess: () => { setSelectedId(null); setDraft(""); reset(); refresh(); },
    onError: onErr,
  });

  function open(r: SigmaRule | null) {
    if (dirty && !window.confirm("Discard the unsaved changes in the editor?")) return;
    setSelectedId(r?.id ?? null);
    setDraft(r?.source ?? "");
    reset();
  }

  function load(f: File | undefined) {
    if (!f) return;
    const problem = fileProblem(f.name, f.size);
    if (problem) { setError(problem); return; }
    void f.text().then((text) => { setDraft(text); reset(); });
  }

  const list = sortRules(rules.data ?? []);
  const busy = doCheck.isPending || doTest.isPending || save.isPending;

  return (
    <main className="pad stack">
      <h1 style={{ marginBottom: 0 }}>Sigma rules</h1>
      <p className="muted" style={{ margin: 0, maxWidth: 820 }}>
        Detections you write or bring in Sigma format. They are checked and run on the server over the Sysmon records in
        this workspace, next to the built-in rules on the <Link href={`/w/${ws.id}/detections`}>Detections</Link> page, and
        count toward ATT&amp;CK coverage. Supported: Windows Sysmon process, network, process access, file, registry and DNS
        categories; field matches with contains, startswith, endswith, all, re, cidr, windash, base64, base64offset, wide
        and exists; and conditions with and, or, not, parentheses and 1 of or all of. Keyword searches, aggregations and
        correlation rules are refused with a reason.
      </p>

      <div className="sig-layout">
        <section className="stack" aria-label="Saved rules" style={{ gap: 6 }}>
          <div className="row">
            <h2 className="grow" style={{ margin: 0 }}>Saved</h2>
            {ws.canEdit && <button type="button" onClick={() => open(null)}>New rule</button>}
          </div>
          {rules.data?.length === 0 && <p className="small muted">No Sigma rules in this workspace yet.</p>}
          <ul className="plain sig-list">
            {list.map((r) => (
              <li key={r.id} className={r.id === selectedId ? "selected" : ""}>
                <button type="button" className="sig-item" onClick={() => open(r)}>
                  <span className="row" style={{ gap: 6 }}>
                    <span className={`badge level-${r.level}`}>{r.level}</span>
                    <strong className="grow">{r.title}</strong>
                  </span>
                  <span className="small muted">
                    {categoryText(r.category)}
                    {r.techniques.length > 0 && <> · <span className="mono">{r.techniques.join(", ")}</span></>}
                  </span>
                  {!r.enabled && <span className="small muted">Turned off</span>}
                  {r.error && <span className="small error">Cannot run: {r.error}</span>}
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="stack" aria-label="Rule editor" style={{ gap: 8 }}>
          <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
            <h2 className="grow" style={{ margin: 0 }}>{selected ? selected.title : "New rule"}</h2>
            {selected && ws.canEdit && (
              <>
                <button type="button" disabled={toggle.isPending} onClick={() => toggle.mutate(selected)}>
                  {selected.enabled ? "Turn off" : "Turn on"}
                </button>
                <button
                  type="button"
                  className="danger"
                  onClick={() => { if (window.confirm(`Delete the rule "${selected.title}"?`)) remove.mutate(selected); }}
                >
                  Delete
                </button>
              </>
            )}
          </div>
          {selected && (
            <p className="small muted" style={{ margin: 0 }}>
              Added by {selected.created_by_name || "unknown"} <Time value={selected.created_at} />
              {selected.updated_at && <>, last changed by {selected.updated_by_name || "unknown"} <Time value={selected.updated_at} /></>}.
              Version {selected.version}.
            </p>
          )}
          <textarea
            className="sig-editor mono"
            aria-label="Sigma rule YAML"
            spellCheck={false}
            value={draft}
            readOnly={!ws.canEdit}
            onChange={(e) => { setDraft(e.target.value); setTest(null); }}
            placeholder={"title: ...\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '\\\\example.exe'\n  condition: selection"}
            rows={22}
          />
          <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
            <button type="button" disabled={!draft.trim() || busy} onClick={() => doCheck.mutate()}>Check</button>
            {ws.canEdit && (
              <>
                <label className="field inline">
                  Test over the last
                  <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                    {[1, 7, 30, 92].map((d) => <option key={d} value={d}>{d === 1 ? "day" : `${d} days`}</option>)}
                  </select>
                </label>
                <button type="button" disabled={!draft.trim() || busy} onClick={() => doTest.mutate()}>
                  {doTest.isPending ? "Testing…" : "Test"}
                </button>
                <button type="button" className="primary" disabled={!draft.trim() || !dirty || busy} onClick={() => save.mutate()}>
                  {selected ? "Save changes" : "Save rule"}
                </button>
                <input
                  ref={file}
                  type="file"
                  accept=".yml,.yaml"
                  hidden
                  onChange={(e) => { load(e.target.files?.[0]); e.target.value = ""; }}
                />
                <button type="button" className="ghost" onClick={() => file.current?.click()}>Load a .yml file</button>
              </>
            )}
            {dirty && selected && <span className="small muted">Unsaved changes</span>}
          </div>
          {selected?.error && !dirty && <p className="error small" role="alert">This rule cannot run: {selected.error}</p>}
          {error && <p className="error small" role="alert">{error}</p>}
          {check && !error && (
            <div className="card stack" style={{ gap: 6 }}>
              <p className="small ok" style={{ margin: 0 }}>The rule is valid and can run here.</p>
              <CheckSummary c={check} />
            </div>
          )}
          {test && <TestResult r={test} wsId={ws.id} />}
          <p className="small muted" style={{ margin: 0 }}>
            A match means the records fit the rule; it does not mean an attack happened. Rule text is kept as written and
            shown as text. References are not turned into links.
          </p>
        </section>
      </div>
    </main>
  );
}
