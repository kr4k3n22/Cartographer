"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { TopBar } from "@/components/TopBar";
import { api, label, type Workspace } from "@/lib/api";
import { RequireSession, useSession } from "@/lib/session";

function Workspaces() {
  const me = useSession();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const list = useQuery({ queryKey: ["workspaces"], queryFn: () => api<Workspace[]>("/workspaces") });
  const create = useMutation({
    mutationFn: (body: Record<string, FormDataEntryValue | null>) =>
      api<Workspace>("/workspaces", { method: "POST", body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["workspaces"] }),
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = new FormData(event.currentTarget);
    create.mutate({
      name: form.get("name"),
      organization: form.get("organization"),
      environment: form.get("environment"),
      handling_marking: form.get("handling_marking"),
      description: form.get("description"),
    });
    event.currentTarget.reset();
  }

  return (
    <>
      <TopBar>
        <Link href="/status" className="muted small">Service status</Link>
      </TopBar>
      <main className="pad">
        <h1>Workspaces</h1>
        {list.isLoading && <p className="muted">Loading…</p>}
        {list.data?.length === 0 && (
          <p className="muted">
            You are not a member of any workspace yet.
            {me.user.is_system_admin ? " Create one below." : " Ask a workspace administrator to add you."}
          </p>
        )}
        {!!list.data?.length && (
          <table className="data">
            <thead>
              <tr><th>Name</th><th>Organization</th><th>Environment</th><th>Handling</th><th>Your role</th><th>Status</th></tr>
            </thead>
            <tbody>
              {list.data.map((w) => (
                <tr key={w.id}>
                  <td><Link href={`/w/${w.id}`}>{w.name}</Link></td>
                  <td>{w.organization}</td>
                  <td>{w.environment}</td>
                  <td>{w.handling_marking}</td>
                  <td>{w.role ? label(w.role) : ""}</td>
                  <td>{w.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {me.user.is_system_admin && (
          <>
            <h2>New workspace</h2>
            <form className="card stack" style={{ maxWidth: 520 }} onSubmit={submit}>
              <label className="field">Name<input name="name" required maxLength={200} /></label>
              <div className="row">
                <label className="field grow">Organization<input name="organization" maxLength={200} /></label>
                <label className="field grow">Environment<input name="environment" maxLength={100} /></label>
              </div>
              <label className="field">
                Handling marking (descriptive only)<input name="handling_marking" maxLength={200} />
              </label>
              <label className="field">Description<textarea name="description" rows={2} /></label>
              {error && <p className="error" role="alert">{error}</p>}
              <div><button className="primary" disabled={create.isPending}>Create workspace</button></div>
            </form>
          </>
        )}
      </main>
    </>
  );
}

export default function HomePage() {
  return (
    <RequireSession>
      <Workspaces />
    </RequireSession>
  );
}
