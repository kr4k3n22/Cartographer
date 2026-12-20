"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import {
  api,
  DEVICE_CLASSES,
  scorePercent,
  type DeviceAttr,
  type DeviceAttribute,
  type DeviceBrief,
  type DeviceIdentification,
  type DeviceSignal,
  type Page,
} from "@/lib/api";
import { DeviceClassIcon } from "@/components/assetIcons";
import { typeName } from "@/components/RoleAssessments";
import { Time } from "@/components/Time";

const EXPLAIN =
  "Worked out by fixed rules from records already stored here: MAC vendors from the IEEE registry, DHCP host names " +
  "and vendor classes, mDNS announcements, user agents, DNS and TLS names the device looked up, ports it answered " +
  "on, and scan banners. Scores show how strongly those records agree. They are not measured probabilities, and the " +
  "values come from the device or its user, so a renamed device can mislead.";

const ATTRS: { key: DeviceAttr; name: string }[] = [
  { key: "device_class", name: "Device class" },
  { key: "os", name: "Operating system" },
  { key: "os_version", name: "OS version" },
  { key: "vendor", name: "Vendor" },
  { key: "model", name: "Model" },
];

const ATTR_WORDS: Record<DeviceAttr, string> = {
  device_class: "class", os: "OS", os_version: "version", vendor: "vendor", model: "model",
};

function attrValue(key: DeviceAttr, value: string): string {
  return key === "device_class" ? (DEVICE_CLASSES[value] ?? value) : value;
}

function claimText(s: DeviceSignal): string {
  return (Object.entries(s.claims) as [DeviceAttr, string][])
    .map(([k, v]) => `${ATTR_WORDS[k]} ${attrValue(k, v)}`)
    .join(", ");
}

/** "medium (72%)" */
export function levelText(level: string, score: number): string {
  return `${level} (${scorePercent(score)})`;
}

/** A one-line inferred device label with its icon, for lists. */
export function DeviceTag({ device }: { device: DeviceBrief | null | undefined }) {
  if (!device?.label) return <span className="muted">not identified</span>;
  return (
    <span className="device-tag" title={`Inferred from records, ${levelText(device.level, device.confidence)} confidence. Not confirmed.`}>
      {device.device_class && <DeviceClassIcon cls={device.device_class} size={13} className="inferred-icon" />}
      <span>{device.label}</span>
      <span className="muted small"> · {device.level}</span>
    </span>
  );
}

function Attribute({ name, k, a }: { name: string; k: DeviceAttr; a: DeviceAttribute | undefined }) {
  if (!a || !a.value) {
    return (
      <tr>
        <td>{name}</td>
        <td className="muted" colSpan={2}>
          {a && a.candidates.length ? `too little to go on (best: ${attrValue(k, a.candidates[0]!.value)}, ${scorePercent(a.score)})` : "no records point to one"}
        </td>
      </tr>
    );
  }
  const rivals = a.candidates.filter((c) => c.value !== a.value).slice(0, 2);
  return (
    <tr>
      <td>{name}</td>
      <td>
        <strong>{attrValue(k, a.value)}</strong>
        {a.contested && rivals.length > 0 && (
          <div className="small warn">
            Records disagree: also {rivals.map((r) => `${attrValue(k, r.value)} (${scorePercent(r.score)})`).join(", ")}
          </div>
        )}
      </td>
      <td className="small muted">{levelText(a.level, a.score)}</td>
    </tr>
  );
}

export function DeviceDetail({ d, workspaceId }: { d: DeviceIdentification; workspaceId: string }) {
  const [all, setAll] = useState(false);
  const values = d.attributes.values;
  const signals = [...d.attributes.signals].sort((x, y) => y.weight - x.weight);
  const used = signals.filter((s) => s.weight > 0);
  const info = signals.filter((s) => s.weight <= 0);
  const shown = all ? used : used.slice(0, 8);
  return (
    <div className="stack small" style={{ gap: 6 }}>
      <div className="row" style={{ gap: 6 }}>
        {d.device_class && <span className="glyph inferred-glyph"><DeviceClassIcon cls={d.device_class} /></span>}
        <strong className="grow">{d.label || "Not enough records to say what this is"}</strong>
        <span className="badge" title="Computed by rules, not observed directly">inferred</span>
      </div>
      <span className="muted">
        From records <Time date value={d.window_start} /> to <Time date value={d.window_end} />, identified <Time value={d.created_at} />.
      </span>
      <table className="data small">
        <tbody>
          {ATTRS.map(({ key, name }) => <Attribute key={key} k={key} name={name} a={values[key]} />)}
        </tbody>
      </table>
      {used.length > 0 && (
        <details open={used.length <= 4}>
          <summary>What it rests on ({used.length} {used.length === 1 ? "signal" : "signals"})</summary>
          <ul className="plain" style={{ paddingLeft: 12 }}>
            {shown.map((s, i) => (
              <li key={`${s.rule}-${s.observed}-${i}`} style={{ marginBottom: 4 }}>
                <span className="muted">{s.source}:</span> <span className="mono">{s.observed}</span>
                <div>
                  points to {claimText(s)}
                  {s.records > 1 && <span className="muted"> ({s.records} records)</span>}
                  {s.evidence_ids[0] && (
                    <> <Link href={`/w/${workspaceId}/traffic?evidence=${s.evidence_ids[0]}`}>evidence</Link></>
                  )}
                </div>
                {s.note && <div className="muted">{s.note}</div>}
              </li>
            ))}
          </ul>
          {used.length > shown.length && <button className="small" onClick={() => setAll(true)}>Show all {used.length}</button>}
        </details>
      )}
      {info.length > 0 && (
        <div className="muted">
          {info.map((s, i) => <div key={i}><span>{s.source}:</span> <span className="mono">{s.observed}</span>{s.note ? `. ${s.note}` : ""}</div>)}
        </div>
      )}
      {(d.basis.missing ?? []).length > 0 && (
        <details>
          <summary>What would help</summary>
          <ul className="plain" style={{ paddingLeft: 12 }}>
            {(d.basis.missing ?? []).map((m) => <li key={m}>{m}</li>)}
          </ul>
        </details>
      )}
      {d.basis.previously_rejected && (
        <span className="muted">Not suggested again: an analyst rejected {typeName(d.basis.previously_rejected)} for this device.</span>
      )}
    </div>
  );
}

function Decide({ base, d, onDone }: { base: string; d: DeviceIdentification; onDone: () => void }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const decide = useMutation({
    mutationFn: (action: "accept" | "reject") =>
      api(`${base}/device-identifications/${d.id}/${action}`, { method: "POST", body: { note } }),
    onSuccess: onDone,
    onError: (e) => setError(e.message),
  });
  return (
    <div className="row wrap small">
      <input aria-label={`Note for ${d.asset_name}`} value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)}
        placeholder="What you checked (optional)" className="grow" />
      <button className="primary" disabled={decide.isPending} onClick={() => decide.mutate("accept")}>
        Set type to {typeName(d.suggested_type)}
      </button>
      <button className="danger" disabled={decide.isPending} onClick={() => decide.mutate("reject")}>Reject</button>
      {error && <span className="error" role="alert">{error}</span>}
    </div>
  );
}

function useRefresh(workspaceId: string) {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: ["device-identifications", workspaceId] });
    void qc.invalidateQueries({ queryKey: ["assets"] });
    void qc.invalidateQueries({ queryKey: ["asset"] });
    void qc.invalidateQueries({ queryKey: ["map"] });
  };
}

/** Pending device type suggestions for the Review tab. */
export function DeviceSuggestions({ workspaceId, canEdit }: { workspaceId: string; canEdit: boolean }) {
  const base = `/workspaces/${workspaceId}`;
  const refresh = useRefresh(workspaceId);
  const [error, setError] = useState("");
  const pending = useQuery({
    queryKey: ["device-identifications", workspaceId, "pending"],
    queryFn: () => api<Page<DeviceIdentification>>(`${base}/device-identifications`, { query: { state: "pending", limit: 200 } }),
  });
  const run = useMutation({
    mutationFn: () => api<{ identified: number; pending: number }>(`${base}/device-identifications`, { method: "POST", body: {} }),
    onSuccess: () => { setError(""); refresh(); },
    onError: (e) => setError(e.message),
  });
  const items = pending.data?.items ?? [];
  return (
    <section className="stack" aria-label="Suggested device types" style={{ marginBottom: 24 }}>
      <h2 style={{ marginBottom: 0 }}>Suggested device types</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {EXPLAIN} Only assets recorded as unknown get a suggestion. Accepting sets the asset type as your decision; nothing
        changes until you do. Identification also runs by itself shortly after each import.
      </p>
      <div className="row">
        {canEdit && (
          <button disabled={run.isPending} onClick={() => run.mutate()}>
            {run.isPending ? "Identifying…" : "Identify all devices"}
          </button>
        )}
        {run.data && <span className="small muted">Identified {run.data.identified} devices, {run.data.pending} suggestions to review.</span>}
        {error && <span className="error" role="alert">{error}</span>}
      </div>
      {pending.data && items.length === 0 && <p className="muted small">No suggestions are waiting for review.</p>}
      {items.map((d) => (
        <div key={d.id} className="card stack" style={{ gap: 6 }}>
          <div className="row">
            <strong className="grow">{d.asset_name}</strong>
            <span className="small">recorded as {typeName(d.current_type)}, suggested {typeName(d.suggested_type)}</span>
          </div>
          <DeviceDetail d={d} workspaceId={workspaceId} />
          {canEdit && <Decide base={base} d={d} onDone={refresh} />}
        </div>
      ))}
    </section>
  );
}

/** The newest identification of one asset, for its panel. */
export function AssetDevice({ workspaceId, assetId, canEdit }: { workspaceId: string; assetId: string; canEdit: boolean }) {
  const base = `/workspaces/${workspaceId}`;
  const refresh = useRefresh(workspaceId);
  const latest = useQuery({
    queryKey: ["device-identifications", workspaceId, "asset", assetId],
    queryFn: () => api<Page<DeviceIdentification>>(`${base}/device-identifications`, { query: { asset_id: assetId, limit: 1 } }),
  });
  const run = useMutation({
    mutationFn: () => api(`${base}/device-identifications`, { method: "POST", body: { asset_ids: [assetId] } }),
    onSuccess: refresh,
  });
  const d = latest.data?.items[0];
  return (
    <div className="stack small">
      {!d && latest.data && <p className="muted" style={{ margin: 0 }}>Not identified yet. {EXPLAIN}</p>}
      {d && <DeviceDetail d={d} workspaceId={workspaceId} />}
      {d?.state === "pending" && (
        <p style={{ margin: 0 }}>
          Suggested type {typeName(d.suggested_type)} is waiting on the <Link href={`/w/${workspaceId}/review`}>Review</Link> tab.
        </p>
      )}
      {d && (d.state === "accepted" || d.state === "rejected") && (
        <p className="muted" style={{ margin: 0 }}>
          {d.state === "accepted" ? "Accepted" : "Rejected"}: {typeName(d.suggested_type)}{d.review_note ? `. ${d.review_note}` : ""}
        </p>
      )}
      {canEdit && (
        <div><button disabled={run.isPending} onClick={() => run.mutate()}>{d ? "Identify again" : "Identify this device"}</button></div>
      )}
      {run.error && <span className="error" role="alert">{run.error.message}</span>}
    </div>
  );
}
