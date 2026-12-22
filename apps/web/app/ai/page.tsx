"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { TopBar } from "@/components/TopBar";
import { Time } from "@/components/Time";
import { api, type AiAdminOverview, type AiModels, type AiSettings, type AiTestResult } from "@/lib/api";
import { RequireSession, useSession } from "@/lib/session";

interface Form {
  enabled: boolean;
  base_url: string;
  model: string;
  location: "local" | "remote";
  remote_acknowledged: boolean;
  max_output_tokens: number;
  temperature: number;
  context_window: number;
  structured_output: boolean;
}

function formFrom(s: AiSettings): Form {
  return {
    enabled: s.enabled,
    base_url: s.base_url,
    model: s.model,
    location: s.location,
    remote_acknowledged: s.location === "remote" && s.remote_acknowledged_at !== null,
    max_output_tokens: s.max_output_tokens,
    temperature: s.temperature,
    context_window: s.context_window,
    structured_output: s.structured_output,
  };
}

function Provider() {
  const me = useSession();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [edited, setForm] = useState<Form | null>(null);
  const [models, setModels] = useState<AiModels | null>(null);
  const [test, setTest] = useState<AiTestResult | null>(null);
  const overview = useQuery({
    queryKey: ["ai-admin"],
    queryFn: () => api<AiAdminOverview>("/admin/ai"),
    enabled: me.user.is_system_admin,
  });
  const o = overview.data;
  // Until the administrator edits something, the form shows the saved settings.
  const form = edited ?? (o ? formFrom(o.settings) : null);

  const listModels = useMutation({
    mutationFn: (f: Form) => api<AiModels>("/admin/ai/models", { method: "POST", body: { base_url: f.base_url, location: f.location } }),
    onSuccess: (m) => { setError(""); setModels(m); },
    onError: (e) => { setModels(null); setError(e.message); },
  });
  const save = useMutation({
    mutationFn: (f: Form) => api<AiSettings>("/admin/ai", { method: "PUT", body: f }),
    onSuccess: (s) => {
      setError("");
      setSaved(true);
      setTest(null);
      setForm(formFrom(s));
      void qc.invalidateQueries({ queryKey: ["ai-admin"] });
      void qc.invalidateQueries({ queryKey: ["ai-status"] });
    },
    onError: (e) => { setSaved(false); setError(e.message); },
  });
  const runTest = useMutation({
    mutationFn: () => api<AiTestResult>("/admin/ai/test", { method: "POST" }),
    onSuccess: (r) => { setError(""); setTest(r); },
    onError: (e) => setError(e.message),
  });

  if (!me.user.is_system_admin) {
    return (
      <>
        <TopBar />
        <main className="pad"><p>Only a system administrator can set up the AI provider.</p></main>
      </>
    );
  }
  const set = (patch: Partial<Form>) => { setSaved(false); if (form) setForm({ ...form, ...patch }); };
  const relay = o?.relay;
  return (
    <>
      <TopBar />
      <main className="pad stack" style={{ maxWidth: 900 }}>
        <h1 style={{ marginBottom: 0 }}>AI provider</h1>
        <p className="muted" style={{ margin: 0 }}>
          AI features send text you choose, such as a command line from a Sysmon event, to a language model and show the
          answer as a suggestion. Cartographer talks to any server with an OpenAI-compatible API: Ollama, vLLM, LM Studio or
          llama.cpp on your own hardware, or a paid provider. Answers are never written into the inventory, and every
          request is kept in the workspace&apos;s AI log with exactly what was sent.
        </p>

        <section className="card stack small" aria-label="Server status">
          <h2 style={{ margin: 0 }}>On this server</h2>
          {o && !o.operator_enabled && (
            <p style={{ margin: 0 }}>
              AI features are turned off on this server. The operator sets <code>CARTOGRAPHER_AI_ENABLED=true</code>, lists
              the provider URLs in <code>CARTOGRAPHER_AI_ALLOWED_URLS</code> and starts the AI relay with the Compose profile
              <code> ai</code>. See the install guide.
            </p>
          )}
          {o?.operator_enabled && relay && !relay.reachable && (
            <p className="error" style={{ margin: 0 }}>{relay.error || "The AI relay cannot be reached."}</p>
          )}
          {o?.operator_enabled && relay?.reachable && (
            <table className="data">
              <tbody>
                <tr>
                  <th scope="row">Allowed provider URLs</th>
                  <td>{relay.allowed.length ? relay.allowed.map((u) => <div key={u} className="mono">{u}</div>) : <span className="muted">none (set CARTOGRAPHER_AI_ALLOWED_URLS)</span>}</td>
                </tr>
                <tr>
                  <th scope="row">Providers outside the network</th>
                  <td>{relay.allow_remote ? "allowed by the operator" : "not allowed (CARTOGRAPHER_AI_ALLOW_REMOTE is off)"}</td>
                </tr>
                <tr>
                  <th scope="row">API key</th>
                  <td>{relay.key_set ? "set on the relay (sent only over HTTPS, never shown)" : "none"}</td>
                </tr>
              </tbody>
            </table>
          )}
          {relay?.error && relay.reachable && <p className="error" style={{ margin: 0 }}>{relay.error}</p>}
        </section>

        {error && <p className="error" role="alert">{error}</p>}
        {form && (
          <form
            className="card stack"
            aria-label="Provider settings"
            onSubmit={(e) => { e.preventDefault(); save.mutate(form); }}
          >
            <h2 style={{ margin: 0 }}>Provider</h2>
            <label className="stack">
              <span>Base URL</span>
              <input
                list="ai-allowed-urls"
                value={form.base_url}
                maxLength={500}
                placeholder="http://cartographer-ollama:11434/v1"
                onChange={(e) => { set({ base_url: e.target.value }); setModels(null); }}
              />
              <datalist id="ai-allowed-urls">{relay?.allowed.map((u) => <option key={u} value={u} />)}</datalist>
              <span className="small muted">Must be one of the URLs the operator allowed on the relay.</span>
            </label>
            <fieldset className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
              <legend>Where the model runs</legend>
              <label className="row">
                <input type="radio" name="location" checked={form.location === "local"} onChange={() => set({ location: "local", remote_acknowledged: false })} />
                In my network (self-hosted). Requests to a public address are refused.
              </label>
              <label className="row">
                <input type="radio" name="location" checked={form.location === "remote"} onChange={() => set({ location: "remote" })} />
                Outside my network (a paid or hosted provider)
              </label>
            </fieldset>
            {form.location === "remote" && (
              <label className="row card" style={{ alignItems: "flex-start" }}>
                <input type="checkbox" checked={form.remote_acknowledged} onChange={(e) => set({ remote_acknowledged: e.target.checked })} />
                <span>
                  I understand that what analysts send to AI features (command lines, host names, account names and other
                  collected data) will leave this network and be processed by this provider under its own terms.
                  {o?.settings.remote_acknowledged_at && o.settings.location === "remote" && (
                    <span className="small muted"> Confirmed by {o.settings.remote_acknowledged_by} on <Time value={o.settings.remote_acknowledged_at} />.</span>
                  )}
                </span>
              </label>
            )}
            <div className="row" style={{ alignItems: "flex-end" }}>
              <label className="stack grow">
                <span>Model</span>
                <input list="ai-models" value={form.model} maxLength={200} placeholder="qwen3:8b" onChange={(e) => set({ model: e.target.value })} />
                <datalist id="ai-models">{models?.models.map((m) => <option key={m} value={m} />)}</datalist>
              </label>
              <button type="button" disabled={!form.base_url || listModels.isPending} onClick={() => listModels.mutate(form)}>
                {listModels.isPending ? "Asking…" : "List models"}
              </button>
            </div>
            {models && (
              <p className="small muted" style={{ margin: 0 }}>
                {models.models.length ? `The provider offers ${models.models.length} model${models.models.length === 1 ? "" : "s"}: ${models.models.join(", ")}.` : "The provider listed no models. For Ollama, pull one first."}
                {" "}Address: {models.addresses.join(", ")} ({models.external ? "public" : "internal"}).
              </p>
            )}
            <div className="row">
              <label className="stack">
                <span>Longest answer (tokens)</span>
                <input type="number" min={50} max={4096} value={form.max_output_tokens} onChange={(e) => set({ max_output_tokens: Number(e.target.value) })} />
              </label>
              <label className="stack">
                <span>Temperature</span>
                <input type="number" min={0} max={2} step={0.1} value={form.temperature} onChange={(e) => set({ temperature: Number(e.target.value) })} />
              </label>
              <label className="stack">
                <span>Context window (tokens)</span>
                <input type="number" min={8192} max={1048576} step={1024} value={form.context_window} onChange={(e) => set({ context_window: Number(e.target.value) })} />
              </label>
            </div>
            <p className="small muted" style={{ margin: 0 }}>
              Set the context window to what the model server gives the model (for the bundled Ollama, <code>CARTOGRAPHER_OLLAMA_CONTEXT</code>). Map proposals size their parts from it: about 11 assets per request at 16,384, 25 at 32,768 and 54 at 65,536 or more. A larger number than the server really uses makes it cut the facts short without saying so.
            </p>
            <label className="row">
              <input type="checkbox" checked={form.structured_output} onChange={(e) => set({ structured_output: e.target.checked })} />
              The server accepts a JSON schema for answers (response_format). Untick for servers that reject it; the schema is then written into the request instead.
            </label>
            <label className="row">
              <input type="checkbox" checked={form.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
              Use this provider. Each workspace administrator still decides whether their workspace uses AI.
            </label>
            <div className="row">
              <button className="primary" type="submit" disabled={save.isPending}>{save.isPending ? "Checking…" : "Save"}</button>
              <button type="button" disabled={!o?.settings.base_url || runTest.isPending} onClick={() => runTest.mutate()}>
                {runTest.isPending ? "Testing…" : "Test saved provider"}
              </button>
              {saved && <span className="small">Saved.</span>}
            </div>
            {test && (
              <p className={test.ok ? "small" : "small error"} role="status" style={{ margin: 0 }}>
                {test.ok
                  ? `The model ${test.model} answered${test.duration_ms !== null ? ` in ${(test.duration_ms / 1000).toFixed(1)} s` : ""}: "${test.reply.trim()}"`
                  : test.error}
              </p>
            )}
            <p className="small muted" style={{ margin: 0 }}>
              The test sends one fixed sentence and no workspace data.
              {o?.settings.updated_at && <> Last changed by {o.settings.updated_by} on <Time value={o.settings.updated_at} />.</>}
            </p>
          </form>
        )}
      </main>
    </>
  );
}

export default function AiProviderPage() {
  return (
    <RequireSession>
      <Provider />
    </RequireSession>
  );
}
