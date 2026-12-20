"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { AssetPanel, SourceBadge } from "@/components/DetailPanels";
import { api, label, type AssetSummary, type CsvResult, type Page, type Segment } from "@/lib/api";
import { DeviceTag } from "@/components/DeviceIdentity";
import { useWorkspace } from "@/lib/workspace";

const PAGE = 100;

export default function AssetsPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}`;
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState("name");
  const params = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("asset"));
  // The command palette links here with ?asset=<id>; follow it when it changes.
  const urlAsset = params.get("asset");
  const [lastUrlAsset, setLastUrlAsset] = useState(urlAsset);
  if (urlAsset !== lastUrlAsset) {
    setLastUrlAsset(urlAsset);
    if (urlAsset) setSelected(urlAsset);
  }
  const [csv, setCsv] = useState("");
  const [preview, setPreview] = useState<CsvResult | null>(null);
  const [error, setError] = useState("");

  const assets = useQuery({
    queryKey: ["assets", ws.id, "table", q, offset, sort],
    queryFn: () => api<Page<AssetSummary>>(`${base}/assets`, { query: { q, offset, limit: PAGE, sort } }),
  });
  const segments = useQuery({ queryKey: ["segments", ws.id], queryFn: () => api<Segment[]>(`${base}/segments`) });
  const segName = new Map((segments.data ?? []).map((s) => [s.id, s.name]));

  const runImport = useMutation({
    mutationFn: (dry_run: boolean) =>
      api<CsvResult>(`${base}/assets/import`, { method: "POST", body: { csv_text: csv, dry_run } }),
    onSuccess: (result) => {
      setPreview(result);
      if (!result.dry_run) {
        void qc.invalidateQueries({ queryKey: ["assets", ws.id] });
        setCsv("");
      }
    },
    onError: (e) => setError(e.message),
  });

  function sortBy(column: string) {
    setSort(sort === column ? `-${column}` : column);
    setOffset(0);
  }

  return (
    <div className="workbench" style={{ gridTemplateColumns: "1fr 360px" }}>
      <section className="pad" style={{ overflow: "auto" }}>
        <div className="row">
          <h1 className="grow" style={{ margin: 0 }}>Assets</h1>
          <input placeholder="Search name or identifier" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} />
          <a href={`/api/v1${base}/assets.csv`}>Export CSV</a>
        </div>
        <p className="muted small">{assets.data ? `${assets.data.total} assets` : "Loading…"}</p>
        <table className="data">
          <thead>
            <tr>
              <th><button onClick={() => sortBy("name")} style={{ border: 0, background: "none", padding: 0, fontWeight: 600 }}>Name</button></th>
              <th><button onClick={() => sortBy("asset_type")} style={{ border: 0, background: "none", padding: 0, fontWeight: 600 }}>Type</button></th>
              <th title="Inferred from records, not confirmed">Device (inferred)</th>
              <th>IP</th><th>Segments</th><th>Assessment</th>
              <th><button onClick={() => sortBy("criticality")} style={{ border: 0, background: "none", padding: 0, fontWeight: 600 }}>Criticality</button></th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {assets.data?.items.map((a) => (
              <tr key={a.id} className={selected === a.id ? "selected" : ""} onClick={() => setSelected(a.id)} style={{ cursor: "pointer" }}>
                <td>{a.name}</td>
                <td>{label(a.asset_type)}</td>
                <td><DeviceTag device={a.device} /></td>
                <td className="mono">{a.primary_ip ?? ""}</td>
                <td>{a.segment_ids.map((id) => segName.get(id)).filter(Boolean).join(", ")}</td>
                <td>{label(a.assessment_state)}</td>
                <td>{a.criticality}</td>
                <td><SourceBadge source={a.source_kind} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {assets.data && assets.data.total > PAGE && (
          <div className="row" style={{ marginTop: 8 }}>
            <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
            <span className="muted">{offset + 1}–{Math.min(offset + PAGE, assets.data.total)} of {assets.data.total}</span>
            <button disabled={offset + PAGE >= assets.data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          </div>
        )}

        {ws.canEdit && (
          <>
            <h2>Import inventory CSV</h2>
            <p className="muted small">
              Header row required. Columns: name, type, ip, mac, hostname, fqdn, segment, criticality, tags,
              description. Separate multiple values with a semicolon. Segments must exist first. Rows that look like
              existing assets are flagged, never merged.
            </p>
            <div className="row">
              <input type="file" accept=".csv,text/csv" onChange={async (e) => {
                const file = e.target.files?.[0];
                if (file) { setCsv(await file.text()); setPreview(null); }
              }} />
            </div>
            <textarea rows={6} className="mono small" value={csv} onChange={(e) => { setCsv(e.target.value); setPreview(null); }}
              placeholder="name,type,ip,hostname&#10;dc01,domain_controller,10.10.20.10,DC01" />
            <div className="row">
              <button disabled={!csv || runImport.isPending} onClick={() => { setError(""); runImport.mutate(true); }}>Preview</button>
              <button className="primary" disabled={!preview?.dry_run || preview.rows.length === preview.errors || runImport.isPending}
                onClick={() => runImport.mutate(false)}>
                Import {preview?.dry_run ? preview.rows.length - preview.errors : ""} valid rows
              </button>
              {error && <span className="error">{error}</span>}
            </div>
            {preview && (
              <>
                <p className={preview.errors ? "warn" : "ok"}>
                  {preview.dry_run ? "Preview: nothing written yet. " : `Imported ${preview.created} assets. `}
                  {preview.errors} rows rejected, {preview.warnings} with warnings.
                </p>
                <table className="data small">
                  <thead><tr><th>Row</th><th>Name</th><th>Result</th><th>Messages</th></tr></thead>
                  <tbody>
                    {preview.rows.map((r) => (
                      <tr key={r.row}>
                        <td>{r.row}</td><td>{r.name}</td>
                        <td className={r.status === "error" ? "error" : r.status === "warning" ? "warn" : "ok"}>{r.status}</td>
                        <td>{r.messages.join(" ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </>
        )}
      </section>
      <aside className="right" aria-label="Asset details">
        {selected ? (
          <AssetPanel key={selected} workspaceId={ws.id} assetId={selected} canEdit={ws.canEdit} segments={segments.data ?? []}
            onDeleted={() => setSelected(null)} />
        ) : (
          <p className="muted">Select a row to see and edit the asset.</p>
        )}
      </aside>
    </div>
  );
}
