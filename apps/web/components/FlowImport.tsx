"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, resolveProfile, type CsvColumns, type Evidence, type ImportJob, type ImportProfile } from "@/lib/api";

export function FlowImport({ workspaceId, item, onDone }: { workspaceId: string; item: Evidence; onDone: () => void }) {
  const base = `/workspaces/${workspaceId}`;
  const columns = useQuery({
    queryKey: ["csv-columns", item.id],
    queryFn: () => api<CsvColumns>(`${base}/evidence/${item.id}/columns`),
  });
  const profiles = useQuery({
    queryKey: ["import-profiles", workspaceId],
    queryFn: () => api<ImportProfile[]>(`${base}/import-profiles`),
  });
  const [choice, setChoice] = useState<string>("");
  const [custom, setCustom] = useState<Record<string, string>>({});
  const [name, setName] = useState("");
  const [error, setError] = useState("");

  const run = useMutation({
    mutationFn: async (picked: string) => {
      let profile = picked;
      if (picked === "custom") {
        const mapping = Object.fromEntries(Object.entries(custom).filter(([, v]) => v));
        const saved = await api<ImportProfile>(`${base}/import-profiles`, {
          method: "POST",
          body: { name, mapping },
        });
        profile = saved.id;
      }
      return api<ImportJob>(`${base}/evidence/${item.id}/parse`, {
        method: "POST",
        body: { format: "flow_csv", profile },
      });
    },
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });

  if (columns.error) return <p className="error">{columns.error.message}</p>;
  if (!columns.data || !profiles.data) return <p className="muted small">Reading the header row…</p>;
  const cols = columns.data;
  const fits = new Map(profiles.data.map((p) => [p.id, resolveProfile(cols.columns, p, cols.required)]));
  const selected = choice || cols.detected_profile || profiles.data.find((p) => fits.get(p.id))?.id || "custom";
  const preview = selected === "custom" ? null : fits.get(selected);

  function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (selected === "custom") {
      const missing = cols.required.filter((f) => !custom[f]);
      if (missing.length) {
        setError(`Choose a column for: ${missing.map((f) => cols.fields[f] ?? f).join(", ")}.`);
        return;
      }
      if (!name.trim()) {
        setError("Give the mapping a name so it can be reused.");
        return;
      }
    }
    run.mutate(selected);
  }

  return (
    <form className="card stack" onSubmit={submit} aria-label="Import as flows">
      <strong>Import {item.filename} as flow records</strong>
      <p className="small muted">
        Columns in this file: <span className="mono">{cols.columns.join(", ") || "none"}</span>
      </p>
      <label className="field">Mapping
        <select value={selected} onChange={(e) => setChoice(e.target.value)}>
          {profiles.data.map((p) => (
            <option key={p.id} value={p.id} disabled={!fits.get(p.id)}>
              {p.name}{p.builtin ? "" : " (saved)"}{fits.get(p.id) ? "" : " (columns missing)"}
            </option>
          ))}
          <option value="custom">New mapping…</option>
        </select>
      </label>
      {preview && (
        <dl className="facts small">
          {Object.entries(preview).map(([field, column]) => (
            <div key={field} style={{ display: "contents" }}>
              <dt>{cols.fields[field] ?? field}</dt>
              <dd className="mono">{column}</dd>
            </div>
          ))}
        </dl>
      )}
      {selected === "custom" && (
        <>
          <dl className="facts small">
            {Object.entries(cols.fields).map(([field, text]) => (
              <div key={field} style={{ display: "contents" }}>
                <dt>
                  <label htmlFor={`map-${field}`}>{text}{cols.required.includes(field) ? " *" : ""}</label>
                </dt>
                <dd>
                  <select
                    id={`map-${field}`}
                    value={custom[field] ?? ""}
                    onChange={(e) => setCustom({ ...custom, [field]: e.target.value })}
                  >
                    <option value="">not in this file</option>
                    {cols.columns.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </dd>
              </div>
            ))}
          </dl>
          <label className="field">Save this mapping as
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={200} placeholder="Plant firewall export" />
          </label>
        </>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={run.isPending}>{run.isPending ? "Queuing…" : "Import"}</button>
        <button type="button" onClick={onDone}>Cancel</button>
      </div>
    </form>
  );
}
