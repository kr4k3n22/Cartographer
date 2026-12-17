"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { SourceBadge } from "@/components/DetailPanels";
import { PURDUE_LEVELS, SEGMENT_KINDS, api, label, type Segment } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

export default function SegmentsPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}/segments`;
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<Segment | null>(null);
  const segments = useQuery({ queryKey: ["segments", ws.id], queryFn: () => api<Segment[]>(base) });
  const done = () => { void qc.invalidateQueries({ queryKey: ["segments", ws.id] }); void qc.invalidateQueries({ queryKey: ["map"] }); };
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      editing
        ? api(`${base}/${editing.id}`, { method: "PATCH", body: { ...body, version: editing.version } })
        : api(base, { method: "POST", body }),
    onSuccess: () => { done(); setEditing(null); },
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`${base}/${id}`, { method: "DELETE" }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const byId = new Map((segments.data ?? []).map((s) => [s.id, s]));

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const f = new FormData(event.currentTarget);
    const vlan = String(f.get("vlan_id")).trim();
    save.mutate({
      kind: f.get("kind"),
      name: f.get("name"),
      cidr: String(f.get("cidr")).trim() || null,
      vlan_id: vlan ? Number(vlan) : null,
      purdue_level: f.get("purdue_level") || null,
      parent_id: f.get("parent_id") || null,
      description: f.get("description"),
    });
    if (!editing) event.currentTarget.reset();
  }

  return (
    <main className="pad">
      <h1>Segments, subnets and VLANs</h1>
      <table className="data">
        <thead><tr><th>Name</th><th>Kind</th><th>CIDR</th><th>VLAN</th><th>Purdue</th><th>Parent</th><th>Source</th><th /></tr></thead>
        <tbody>
          {segments.data?.map((s) => (
            <tr key={s.id}>
              <td>{s.name}</td><td>{label(s.kind)}</td><td className="mono">{s.cidr ?? ""}</td>
              <td>{s.vlan_id ?? ""}</td><td className="mono">{s.purdue_level ?? ""}</td><td>{s.parent_id ? byId.get(s.parent_id)?.name : ""}</td>
              <td><SourceBadge source={s.source_kind} /></td>
              <td>
                {ws.canEdit && (
                  <div className="row">
                    <button onClick={() => setEditing(s)}>Edit</button>
                    <button className="danger" onClick={() => {
                      if (window.confirm(`Delete segment "${s.name}"? Assets stay; only membership is removed.`)) remove.mutate(s.id);
                    }}>Delete</button>
                  </div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {ws.canEdit && (
        <>
          <h2>{editing ? `Edit ${editing.name}` : "New segment"}</h2>
          <form key={editing?.id ?? "new"} className="card stack" style={{ maxWidth: 520 }} onSubmit={submit}>
            <div className="row">
              <label className="field grow">Name<input name="name" required defaultValue={editing?.name ?? ""} /></label>
              <label className="field">Kind
                <select name="kind" defaultValue={editing?.kind ?? "subnet"}>
                  {SEGMENT_KINDS.map((k) => <option key={k} value={k}>{label(k)}</option>)}
                </select>
              </label>
            </div>
            <div className="row">
              <label className="field grow">CIDR (network address)<input name="cidr" placeholder="10.10.20.0/24" defaultValue={editing?.cidr ?? ""} /></label>
              <label className="field" style={{ width: 100 }}>VLAN ID<input name="vlan_id" type="number" min={1} max={4094} defaultValue={editing?.vlan_id ?? ""} /></label>
            </div>
            <label className="field">Purdue level (OT networks)
              <select name="purdue_level" defaultValue={editing?.purdue_level ?? ""}>
                <option value="">Not set</option>
                {PURDUE_LEVELS.map((l) => <option key={l.value} value={l.value}>{l.text}</option>)}
              </select>
            </label>
            <label className="field">Parent
              <select name="parent_id" defaultValue={editing?.parent_id ?? ""}>
                <option value="">None</option>
                {segments.data?.filter((s) => s.id !== editing?.id).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </label>
            <label className="field">Description<textarea name="description" rows={2} defaultValue={editing?.description ?? ""} /></label>
            {error && <p className="error" role="alert">{error}</p>}
            <div className="row">
              <button className="primary" disabled={save.isPending}>{editing ? "Save" : "Create segment"}</button>
              {editing && <button type="button" onClick={() => setEditing(null)}>Cancel</button>}
            </div>
          </form>
        </>
      )}
    </main>
  );
}
