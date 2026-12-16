"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, huntState, parseTechniques, type Hunt, type HuntDetail, type Page } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";
import { Time } from "@/components/Time";

export default function HuntsPage() {
  const ws = useWorkspace();
  const router = useRouter();
  const qc = useQueryClient();
  const [filter, setFilter] = useState<"" | "open" | "concluded">("");
  const [error, setError] = useState("");
  const list = useQuery({
    queryKey: ["hunts", ws.id, filter],
    queryFn: () => api<Page<Hunt>>(`/workspaces/${ws.id}/hunts`, { query: { status: filter || undefined, limit: 200 } }),
  });
  const create = useMutation({
    mutationFn: (body: { title: string; hypothesis: string; techniques: string[] }) =>
      api<HuntDetail>(`/workspaces/${ws.id}/hunts`, { method: "POST", body }),
    onSuccess: (d) => {
      void qc.invalidateQueries({ queryKey: ["hunts", ws.id] });
      router.push(`/w/${ws.id}/hunts/${d.hunt.id}`);
    },
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const f = new FormData(event.currentTarget);
    const techniques = parseTechniques(String(f.get("techniques") ?? ""));
    if (techniques.bad.length) {
      setError(`Not ATT&CK technique IDs: ${techniques.bad.join(", ")}. Use the form T1021 or T1021.001.`);
      return;
    }
    setError("");
    create.mutate({
      title: String(f.get("title") ?? ""),
      hypothesis: String(f.get("hypothesis") ?? ""),
      techniques: techniques.ok,
    });
  }

  return (
    <main className="pad">
      <h1>Hunts</h1>
      <p className="muted" style={{ maxWidth: 900 }}>
        A hunt is a notebook for one hypothesis: your notes, hunting views saved with the rows they showed at the
        time, and a conclusion. Entries are never edited; a wrong one is retracted with a reason and stays visible.
        Everything here is an analyst assertion, and every change is in the audit log.
      </p>
      <div className="row" style={{ marginBottom: 10 }}>
        <nav className="tabs" aria-label="Filter hunts">
          {([["", "All"], ["open", "Open"], ["concluded", "Concluded"]] as const).map(([v, text]) => (
            <button key={v} type="button" className={filter === v ? "active" : ""} aria-pressed={filter === v} onClick={() => setFilter(v)}>
              {text}
            </button>
          ))}
        </nav>
      </div>
      {list.error && <p className="error">{list.error.message}</p>}
      {list.data?.items.length === 0 && <p className="muted">No hunts yet.</p>}
      {!!list.data?.items.length && (
        <table className="data">
          <thead><tr><th>Hunt</th><th>Techniques</th><th>Entries</th><th>State</th><th>Started</th></tr></thead>
          <tbody>
            {list.data.items.map((h) => (
              <tr key={h.id}>
                <td><Link href={`/w/${ws.id}/hunts/${h.id}`}>{h.title}</Link></td>
                <td className="mono small">{h.techniques.join(", ")}</td>
                <td>{h.entries}</td>
                <td>{h.status === "open" ? <span className="badge">open</span> : huntState(h)}</td>
                <td className="small">{h.created_by_name}, <Time value={h.created_at} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2>Start a hunt</h2>
      <form className="card stack" style={{ maxWidth: 640 }} onSubmit={submit}>
        <label className="field">Title<input name="title" required maxLength={200} placeholder="Admin access to the OT segment" /></label>
        <label className="field">Hypothesis
          <textarea name="hypothesis" rows={3} maxLength={5000}
            placeholder="What you expect to find if it is happening, and where you will look." />
        </label>
        <label className="field">ATT&CK techniques (optional)
          <input name="techniques" placeholder="T1021.001, T1021.006" />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <div><button className="primary" disabled={create.isPending}>Start hunt</button></div>
      </form>
    </main>
  );
}
