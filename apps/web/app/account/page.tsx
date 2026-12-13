"use client";

import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { AppearancePicker } from "@/components/AppearanceMenu";
import { TimeZonePicker } from "@/components/TimeZoneMenu";
import { TopBar } from "@/components/TopBar";
import { api } from "@/lib/api";
import { RequireSession, useSession } from "@/lib/session";

function Account() {
  const me = useSession();
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const change = useMutation({
    mutationFn: (body: { current_password: string; new_password: string }) =>
      api("/auth/password", { method: "POST", body }),
    onSuccess: () => setDone(true),
    onError: (e) => setError(e.message),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setDone(false);
    const f = new FormData(event.currentTarget);
    const next = String(f.get("new_password"));
    if (next !== String(f.get("confirm"))) {
      setError("The new passwords do not match.");
      return;
    }
    change.mutate({ current_password: String(f.get("current_password")), new_password: next });
    event.currentTarget.reset();
  }

  return (
    <>
      <TopBar />
      <main className="pad">
        <h1>Your account</h1>
        <p className="muted">
          Signed in as <strong>{me.user.username}</strong> ({me.user.display_name})
          {me.user.is_system_admin ? ", system administrator" : ""}.
        </p>
        <h2>Appearance</h2>
        <div className="card" style={{ maxWidth: 420 }}>
          <AppearancePicker />
          <p className="muted small" style={{ margin: "10px 0 0" }}>
            Saved in this browser only. Themes change colors, nothing else.
          </p>
        </div>
        <h2>Time zone</h2>
        <div className="card" style={{ maxWidth: 420 }}>
          <TimeZonePicker />
        </div>
        <h2>Change password</h2>
        <form className="card stack" style={{ maxWidth: 420 }} onSubmit={submit}>
          <label className="field">Current password
            <input name="current_password" type="password" required autoComplete="current-password" />
          </label>
          <label className="field">New password (12 characters or more)
            <input name="new_password" type="password" minLength={12} required autoComplete="new-password" />
          </label>
          <label className="field">Confirm new password
            <input name="confirm" type="password" minLength={12} required autoComplete="new-password" />
          </label>
          {error && <p className="error" role="alert">{error}</p>}
          {done && <p role="status">Password changed. Your other sessions were signed out.</p>}
          <div><button className="primary" disabled={change.isPending}>Change password</button></div>
        </form>
      </main>
    </>
  );
}

export default function AccountPage() {
  return (
    <RequireSession>
      <Account />
    </RequireSession>
  );
}
