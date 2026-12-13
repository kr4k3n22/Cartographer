"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, setCsrfToken, type Me } from "@/lib/api";

export default function SetupPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    if (form.get("password") !== form.get("confirm")) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const me = await api<Me>("/setup", {
        method: "POST",
        body: {
          token: String(form.get("token")).trim(),
          username: form.get("username"),
          display_name: form.get("display_name"),
          password: form.get("password"),
        },
      });
      setCsrfToken(me.csrf_token);
      // Drop the cached "not signed in" and "setup required" answers from before setup.
      qc.removeQueries({ queryKey: ["setup-status"] });
      qc.setQueryData(["me"], me);
      router.replace("/");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="centered card">
      <h1>First-time setup</h1>
      <p className="muted">
        Create the first administrator. The setup token is printed by the migrate container:
        run <code className="mono">docker compose logs cartographer-migrate</code>.
      </p>
      <form className="stack" onSubmit={submit}>
        <label className="field">Setup token<input name="token" required autoComplete="off" /></label>
        <label className="field">Username<input name="username" required pattern="[a-zA-Z0-9][a-zA-Z0-9._\-]{1,63}" /></label>
        <label className="field">Display name<input name="display_name" required /></label>
        <label className="field">Password (12 characters or more)<input name="password" type="password" minLength={12} required autoComplete="new-password" /></label>
        <label className="field">Confirm password<input name="confirm" type="password" minLength={12} required autoComplete="new-password" /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={busy}>Create administrator</button>
      </form>
    </main>
  );
}
