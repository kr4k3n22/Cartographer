"use client";

import { useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import type { ReactNode } from "react";
import { AppearanceMenu } from "@/components/AppearanceMenu";
import { TimeZoneMenu } from "@/components/TimeZoneMenu";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";

export function TopBar({ children }: { children?: ReactNode }) {
  const me = useSession();
  const router = useRouter();
  const qc = useQueryClient();
  async function signOut() {
    await api("/auth/logout", { method: "POST" });
    qc.clear();
    router.replace("/login");
  }
  return (
    <header className="topbar">
      <Link href="/" className="brand" aria-label="Cartographer, all workspaces">CARTOGRAPHER</Link>
      <div className="grow row">{children}</div>
      {me.user.is_system_admin && <Link href="/users" className="muted small">Accounts</Link>}
      {me.user.is_system_admin && <Link href="/reference" className="muted small">ASN and country data</Link>}
      {me.user.is_system_admin && <Link href="/ai" className="muted small">AI provider</Link>}
      <TimeZoneMenu />
      <AppearanceMenu />
      <Link href="/account" className="muted">{me.user.display_name}</Link>
      <button onClick={signOut}>Sign out</button>
    </header>
  );
}
