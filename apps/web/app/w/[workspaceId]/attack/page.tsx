"use client";

import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Download, X } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { api } from "@/lib/api";
import {
  ACTIVITY_BUCKETS, bucket, buildColumns, COVERAGE_TEXT, DOMAIN_TEXT, MATRIX_MODES, summary,
  type AttackCell, type AttackDomain, type AttackMatrix, type AttackRef, type MatrixMode, type MatrixRow,
} from "@/lib/attack";
import { useUrlState } from "@/lib/urlState";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

const DAYS = ["7", "30", "92"] as const;
const DOMAINS: readonly AttackDomain[] = ["enterprise", "ics", "mobile"];

function cellClass(row: MatrixRow, mode: MatrixMode): string {
  if (mode === "coverage") return row.coverage ? `cov-${row.coverage}` : "";
  const b = bucket(row.score);
  return b ? `heat-${b}` : "";
}

function cellTitle(row: MatrixRow, mode: MatrixMode): string {
  const t = row.technique;
  const state = mode === "coverage"
    ? (row.coverage ? COVERAGE_TEXT[row.coverage] : "Not looked for")
    : `${row.score} ${row.score === 1 ? "item" : "items"}`;
  return `${t.id} ${t.name}: ${state}${row.children.length ? ", including sub-techniques" : ""}`;
}

function Technique({
  row, mode, selected, open, onSelect, onToggle,
}: {
  row: MatrixRow;
  mode: MatrixMode;
  selected: string;
  open: boolean;
  onSelect: (id: string) => void;
  onToggle: (id: string) => void;
}) {
  const t = row.technique;
  return (
    <li>
      <div className={`att-cell ${cellClass(row, mode)} ${selected === t.id ? "selected" : ""}`}>
        <button className="att-name" title={cellTitle(row, mode)} onClick={() => onSelect(t.id)}>
          <span className="att-id mono">{t.id}</span>
          <span className="att-label">{t.name}</span>
          {mode === "activity" && row.score > 0 && <span className="att-score mono">{row.score}</span>}
        </button>
        {row.children.length > 0 && (
          <button
            className="att-toggle"
            aria-expanded={open}
            aria-label={`${open ? "Hide" : "Show"} ${row.children.length} sub-techniques of ${t.id}`}
            onClick={() => onToggle(t.id)}
          >
            {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            <span className="mono">{row.children.length}</span>
          </button>
        )}
      </div>
      {open && (
        <ul className="att-subs">
          {row.children.map((c) => (
            <li key={c.technique.id}>
              <div className={`att-cell sub ${cellClass(c, mode)} ${selected === c.technique.id ? "selected" : ""}`}>
                <button className="att-name" title={cellTitle(c, mode)} onClick={() => onSelect(c.technique.id)}>
                  <span className="att-id mono">{c.technique.id.slice(c.technique.id.indexOf("."))}</span>
                  <span className="att-label">{c.technique.name}</span>
                  {mode === "activity" && c.score > 0 && <span className="att-score mono">{c.score}</span>}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

function Refs({ title, items, href }: { title: string; items: AttackRef[]; href?: (r: AttackRef) => string }) {
  if (!items.length) return null;
  return (
    <div>
      <h4 className="g-h4">{title} ({items.length}{items.length >= 25 ? "+" : ""})</h4>
      <ul className="list">
        {items.map((r) => (
          <li key={`${r.id}-${r.title}`}>
            {href ? <Link className="grow truncate" href={href(r)}>{r.title}</Link> : <span className="grow truncate">{r.title}</span>}
            <span className="badge">{r.state.replace(/_/g, " ")}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Detail({ id, m, onClose }: { id: string; m: AttackMatrix; onClose: () => void }) {
  const ws = useWorkspace();
  const t = m.techniques.find((x) => x.id === id);
  const subs = m.techniques.filter((x) => x.parent === id);
  const cells = new Map(m.cells.map((c) => [c.technique, c]));
  const c: AttackCell | undefined = cells.get(id);
  const tactics = m.tactics.filter((x) => t?.tactics.includes(x.shortname)).map((x) => x.name);
  if (!t) return null;
  return (
    <div className="stack">
      <button className="ghost icon detail-close" aria-label="Close details" onClick={onClose}><X size={16} /></button>
      <div>
        <div className="mono small muted">{t.id}</div>
        <h3 className="m-0 text-[15px] font-semibold">{t.name}</h3>
        <div className="small muted">{tactics.join(", ")}{t.platforms.length ? ` · ${t.platforms.join(", ")}` : ""}</div>
      </div>
      <div>
        <h4 className="g-h4">Coverage</h4>
        {c?.coverage
          ? <p className="small m-0"><span className={`att-swatch cov-${c.coverage}`} /> {COVERAGE_TEXT[c.coverage]}</p>
          : subs.some((x) => cells.get(x.id)?.coverage)
            ? <p className="small muted m-0">Looked for through the sub-techniques marked below, not as a whole.</p>
            : <p className="small muted m-0">No built-in rule or hunting view looks for this technique.</p>}
        {(c?.rules.length ?? 0) > 0 && (
          <ul className="list mt-1">
            {c?.rules.map((r) => (
              <li key={r.id}>
                <Link className="grow" href={`/w/${ws.id}/detections`}>{r.title}</Link>
                <span className="small muted">{r.data_present ? `${r.hits} ${r.hits === 1 ? "match" : "matches"}` : "no data"}</span>
              </li>
            ))}
          </ul>
        )}
        {(c?.views.length ?? 0) > 0 && (
          <ul className="list">
            {c?.views.map((v) => (
              <li key={v.id}>
                <Link className="grow" href={`/w/${ws.id}/hunting`}>{v.title} (hunting view)</Link>
                <span className="small muted">{v.data_present ? "data present" : "no data"}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      {c && <Refs title="Findings" items={c.findings} href={(r) => `/w/${ws.id}/findings/${r.id}`} />}
      {c && <Refs title="Hypotheses" items={c.hypotheses} href={(r) => `/w/${ws.id}/hypotheses/${r.id}`} />}
      {c && <Refs title="Hunts" items={c.hunts} href={(r) => `/w/${ws.id}/hunts/${r.id}`} />}
      {c && <Refs title="Adversary path hops" items={c.hops} href={(r) => `/w/${ws.id}?sel=${encodeURIComponent(`path:${r.id}`)}`} />}
      {subs.length > 0 && (
        <div>
          <h4 className="g-h4">Sub-techniques ({subs.length})</h4>
          <ul className="list">
            {subs.map((s) => {
              const sc = cells.get(s.id);
              return (
                <li key={s.id}>
                  <span className="mono small muted">{s.id}</span>
                  <span className="grow truncate">{s.name}</span>
                  {sc?.coverage && <span className={`att-swatch cov-${sc.coverage}`} title={COVERAGE_TEXT[sc.coverage]} />}
                </li>
              );
            })}
          </ul>
        </div>
      )}
      <p className="small muted">
        Coverage means a rule or view looks for the technique and its records are here, not that it would catch it.
        Matches and citations are leads, not confirmed activity.
      </p>
    </div>
  );
}

export default function AttackPage() {
  const ws = useWorkspace();
  const [url, setUrl] = useUrlState(
    { domain: "enterprise", mode: "coverage", days: "7", t: "", q: "", all: "" },
    { domain: DOMAINS, mode: MATRIX_MODES, days: DAYS, all: ["1"] },
  );
  const mode = url.mode as MatrixMode;
  const [open, setOpen] = useState<Set<string>>(new Set());
  const q = useQuery({
    queryKey: ["attack-matrix", ws.id, url.domain, url.days],
    queryFn: () => api<AttackMatrix>(`/workspaces/${ws.id}/attack/matrix`, { query: { domain: url.domain, days: url.days } }),
  });
  const m = q.data;
  const columns = useMemo(
    () => (m ? buildColumns(m, { onlyActive: url.all !== "1", query: url.q }) : []),
    [m, url.all, url.q],
  );
  const totals = useMemo(() => (m ? summary(buildColumns(m)) : null), [m]);
  const download = (layer: string) =>
    `/api/v1/workspaces/${ws.id}/attack/navigator?${new URLSearchParams({ layer, domain: url.domain, days: url.days })}`;
  const toggle = (id: string) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  return (
    <div className={`workbench map-workbench att-workbench ${url.t && m ? "" : "no-detail"}`}>
      <main className="att-main">
        <div className="att-head">
          <div>
            <h1 className="m-0">ATT&amp;CK matrix</h1>
            {m && (
              <p className="small muted m-0">
                {m.set_name}{m.version ? ` v${m.version}` : ""}.{" "}
                {totals && <>{totals.covered} of {totals.total} techniques covered with data, {totals.active} with activity. </>}
                Rule matches from <Time value={m.start} /> to <Time value={m.end} />.
              </p>
            )}
          </div>
          <div className="row">
            {m && m.available_domains.length > 1 && (
              <div className="segmented" role="group" aria-label="Domain">
                {m.available_domains.map((d) => (
                  <button key={d} aria-pressed={url.domain === d} onClick={() => setUrl({ domain: d, t: "" })}>{DOMAIN_TEXT[d]}</button>
                ))}
              </div>
            )}
            <div className="segmented" role="group" aria-label="Colour by">
              <button aria-pressed={mode === "coverage"} onClick={() => setUrl({ mode: "coverage" })}>Coverage</button>
              <button aria-pressed={mode === "activity"} onClick={() => setUrl({ mode: "activity" })}>Activity</button>
            </div>
            <select aria-label="Window" value={url.days} onChange={(e) => setUrl({ days: e.target.value })}>
              {DAYS.map((d) => <option key={d} value={d}>Last {d} days</option>)}
            </select>
          </div>
        </div>

        <div className="att-tools row">
          <input
            className="att-search" placeholder="Filter by ID or name" aria-label="Filter techniques" maxLength={100}
            value={url.q} onChange={(e) => setUrl({ q: e.target.value })}
          />
          <label className="row small" style={{ gap: 6 }}>
            <input type="checkbox" checked={url.all === "1"} onChange={(e) => setUrl({ all: e.target.checked ? "1" : "" })} />
            Show every technique
          </label>
          <span className="grow" />
          <a className="button-link" href={download(mode === "coverage" ? "coverage" : "activity")} download>
            <Download size={14} /> Navigator layer
          </a>
        </div>

        <div className="att-legend small muted" aria-label="Legend">
          {mode === "coverage" ? (
            (["rule_with_data", "view_with_data", "no_data"] as const).map((s) => (
              <span key={s}><span className={`att-swatch cov-${s}`} /> {COVERAGE_TEXT[s]}</span>
            ))
          ) : (
            <>
              <span>Rule matches plus findings, hypotheses, hunts and path hops citing the technique:</span>
              {ACTIVITY_BUCKETS.map((b, i) => <span key={b.label}><span className={`att-swatch heat-${i + 1}`} /> {b.label}</span>)}
            </>
          )}
        </div>

        {m?.source === "builtin" && <p className="att-note small" role="note">{m.attribution}</p>}
        {q.error && <p className="error" role="alert">{q.error.message}</p>}
        {!m && !q.error && <p className="muted">Loading…</p>}

        {m && (
          <div className="att-matrix" role="region" aria-label="Matrix" tabIndex={0}>
            {columns.map((col) => (
              <section key={col.tactic.shortname} className={`att-col ${col.rows.length ? "" : "empty"}`} aria-label={col.tactic.name}>
                <header>
                  <div className="att-tactic">{col.tactic.name}</div>
                  <div className="mono small muted">{col.tactic.id || " "} · {col.rows.length}</div>
                </header>
                <ul>
                  {col.rows.map((row) => (
                    <Technique
                      key={row.technique.id}
                      row={row}
                      mode={mode}
                      selected={url.t}
                      open={open.has(row.technique.id) || (!!url.q && row.children.length > 0)}
                      onSelect={(id) => setUrl({ t: id === url.t ? "" : id })}
                      onToggle={toggle}
                    />
                  ))}
                </ul>
              </section>
            ))}
          </div>
        )}
        {m && columns.every((c) => !c.rows.length) && (
          <p className="muted">
            Nothing to show. {url.all !== "1" && <button className="link" onClick={() => setUrl({ all: "1" })}>Show every technique</button>}
          </p>
        )}

        {m && (
          <footer className="small muted att-foot">
            {m.unmatched.length > 0 && (
              <p>
                Cited or looked for but not in this ATT&amp;CK version: <span className="mono">{m.unmatched.join(", ")}</span>.
                These may be revoked, deprecated, mistyped or from another domain.
              </p>
            )}
            {m.source === "loaded" && <p>{m.attribution}</p>}
          </footer>
        )}
      </main>
      <aside className="right" aria-label="Technique details" hidden={!url.t || !m}>
        {m && url.t && <Detail id={url.t} m={m} onClose={() => setUrl({ t: "" })} />}
      </aside>
    </div>
  );
}
