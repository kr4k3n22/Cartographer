"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, label, type Member, type Role } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

const ROLES: Role[] = ["workspace_admin", "lead_analyst", "analyst", "reviewer"];

export default function MembersPage() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const base = `/workspaces/${ws.id}/members`;
  const [error, setError] = useState("");
  const members = useQuery({ queryKey: ["members", ws.id], queryFn: () => api<Member[]>(base) });
  const directory = useQuery({
    queryKey: ["directory"],
    queryFn: () => api<{ id: string; username: string; display_name: string }[]>("/directory"),
    enabled: ws.canManage,
  });
  const done = () => qc.invalidateQueries({ queryKey: ["members", ws.id] });
  const setRole = useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: Role }) =>
      api(`${base}/${userId}`, { method: "PUT", body: { role } }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const setScanning = useMutation({
    mutationFn: ({ userId, allowed }: { userId: string; allowed: boolean }) =>
      api(`${base}/${userId}/scanning`, { method: "PUT", body: { allowed } }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const remove = useMutation({
    mutationFn: (userId: string) => api(`${base}/${userId}`, { method: "DELETE" }),
    onSuccess: done,
    onError: (e) => setError(e.message),
  });
  const memberIds = new Set(members.data?.map((m) => m.user_id));

  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const f = new FormData(event.currentTarget);
    setRole.mutate({ userId: String(f.get("user")), role: f.get("role") as Role });
  }

  return (
    <main className="pad">
      <h1>Members</h1>
      <p className="muted small">
        Workspace administrators manage membership. Lead analysts and analysts edit the inventory and maps.
        Reviewers can read everything in the workspace but change nothing. Active discovery is granted
        to named analysts separately, with &ldquo;Can scan&rdquo;.
      </p>
      {error && <p className="error" role="alert">{error}</p>}
      <table className="data" style={{ maxWidth: 820 }}>
        <thead><tr><th>User</th><th>Display name</th><th>Role</th><th>Can scan</th><th /></tr></thead>
        <tbody>
          {members.data?.map((m) => (
            <tr key={m.user_id}>
              <td>{m.username}</td>
              <td>
                {m.display_name}
                {m.is_service && <span className="badge" title="Pushes logs for a live source. It cannot sign in.">live source</span>}
              </td>
              <td>
                {ws.canManage && !m.is_service ? (
                  <select value={m.role} onChange={(e) => setRole.mutate({ userId: m.user_id, role: e.target.value as Role })}>
                    {ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
                  </select>
                ) : label(m.role)}
              </td>
              <td>
                {ws.canManage && !m.is_service && m.role !== "reviewer" ? (
                  <input
                    type="checkbox"
                    aria-label={`${m.display_name} can run scans`}
                    checked={m.can_scan}
                    onChange={(e) => { setError(""); setScanning.mutate({ userId: m.user_id, allowed: e.target.checked }); }}
                  />
                ) : m.can_scan ? "yes" : <span className="muted">no</span>}
              </td>
              <td>{ws.canManage && !m.is_service && <button className="danger" onClick={() => remove.mutate(m.user_id)}>Remove</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {ws.canManage && (
        <>
          <h2>Add member</h2>
          <form className="row" onSubmit={add}>
            <select name="user" required>
              {directory.data?.filter((u) => !memberIds.has(u.id)).map((u) => (
                <option key={u.id} value={u.id}>{u.display_name} ({u.username})</option>
              ))}
            </select>
            <select name="role" defaultValue="analyst">
              {ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
            </select>
            <button className="primary">Add</button>
          </form>
          <p className="muted small">User accounts are created by a system administrator.</p>
        </>
      )}
    </main>
  );
}
