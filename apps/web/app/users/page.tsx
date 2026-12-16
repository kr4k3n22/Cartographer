"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { TopBar } from "@/components/TopBar";
import { api, type User } from "@/lib/api";
import { RequireSession, useSession } from "@/lib/session";

function Users() {
  const me = useSession();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api<User[]>("/users"),
    enabled: me.user.is_system_admin,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] });
  const fail = (e: Error) => setError(e.message);
  const create = useMutation({
    mutationFn: (body: { username: string; display_name: string; password: string; is_system_admin: boolean }) =>
      api<User>("/users", { method: "POST", body }),
    onSuccess: (u) => { setNotice(`Created ${u.username}. Add them to a workspace from its Members tab.`); void refresh(); },
    onError: fail,
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { is_active?: boolean; is_system_admin?: boolean } }) =>
      api<User>(`/users/${id}`, { method: "PATCH", body }),
    onSuccess: () => void refresh(),
    onError: fail,
  });
  const reset = useMutation({
    mutationFn: ({ id, password }: { id: string; password: string }) =>
      api(`/users/${id}/password`, { method: "POST", body: { new_password: password } }),
    onSuccess: () => setNotice("Password reset. That user's sessions were signed out."),
    onError: fail,
  });

  if (!me.user.is_system_admin) {
    return (
      <>
        <TopBar />
        <main className="pad"><p>Only a system administrator can manage accounts.</p></main>
      </>
    );
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    const f = new FormData(event.currentTarget);
    create.mutate({
      username: String(f.get("username")),
      display_name: String(f.get("display_name")),
      password: String(f.get("password")),
      is_system_admin: f.get("is_system_admin") === "on",
    });
    event.currentTarget.reset();
  }

  function resetPassword(event: FormEvent<HTMLFormElement>, id: string) {
    event.preventDefault();
    setError("");
    setNotice("");
    const password = String(new FormData(event.currentTarget).get("password"));
    reset.mutate({ id, password });
    event.currentTarget.reset();
  }

  return (
    <>
      <TopBar />
      <main className="pad">
        <h1>Accounts</h1>
        {error && <p className="error" role="alert">{error}</p>}
        {notice && <p role="status">{notice}</p>}
        <table className="data">
          <thead>
            <tr><th>Username</th><th>Display name</th><th>System admin</th><th>Active</th><th>Reset password</th></tr>
          </thead>
          <tbody>
            {users.data?.map((u) => (
              <tr key={u.id}>
                <td>{u.username}</td>
                <td>
                  {u.display_name}
                  {u.is_service && <span className="badge" title="Used by a live source to push logs. It cannot sign in.">live source</span>}
                </td>
                <td>
                  <input type="checkbox" aria-label={`System administrator: ${u.username}`} checked={u.is_system_admin}
                    disabled={u.id === me.user.id || u.is_service}
                    onChange={(e) => update.mutate({ id: u.id, body: { is_system_admin: e.target.checked } })} />
                </td>
                <td>
                  <input type="checkbox" aria-label={`Active: ${u.username}`} checked={u.is_active}
                    disabled={u.id === me.user.id || u.is_service}
                    onChange={(e) => update.mutate({ id: u.id, body: { is_active: e.target.checked } })} />
                </td>
                <td>
                  {u.is_service && <span className="small muted">Managed on the workspace&apos;s Live sources page</span>}
                  {u.id !== me.user.id && !u.is_service && (
                    <form className="row" onSubmit={(e) => resetPassword(e, u.id)}>
                      <input name="password" type="password" minLength={12} required autoComplete="new-password"
                        aria-label={`New password for ${u.username}`} placeholder="new password" />
                      <button>Reset</button>
                    </form>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <h2>New account</h2>
        <form className="card stack" style={{ maxWidth: 420 }} onSubmit={submit}>
          <label className="field">Username<input name="username" required pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{1,63}" /></label>
          <label className="field">Display name<input name="display_name" required maxLength={200} /></label>
          <label className="field">Initial password (12 characters or more)
            <input name="password" type="password" minLength={12} required autoComplete="new-password" />
          </label>
          <label className="row"><input type="checkbox" name="is_system_admin" /> System administrator</label>
          <div><button className="primary" disabled={create.isPending}>Create account</button></div>
        </form>
      </main>
    </>
  );
}

export default function UsersPage() {
  return (
    <RequireSession>
      <Users />
    </RequireSession>
  );
}
