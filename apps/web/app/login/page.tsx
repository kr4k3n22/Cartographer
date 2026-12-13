"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, setCsrfToken, type Me } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      const me = await api<Me>("/auth/login", {
        method: "POST",
        body: { username: form.get("username"), password: form.get("password") },
      });
      setCsrfToken(me.csrf_token);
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
      <h1>Sign in to Cartographer</h1>
      <form className="stack" onSubmit={submit}>
        <label className="field">Username<input name="username" required autoComplete="username" autoFocus /></label>
        <label className="field">Password<input name="password" type="password" required autoComplete="current-password" /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={busy}>Sign in</button>
      </form>
    </main>
  );
}
