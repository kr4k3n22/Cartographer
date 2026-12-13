"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useParams, usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { TopBar } from "@/components/TopBar";
import { api, type Workspace } from "@/lib/api";
import { RequireSession } from "@/lib/session";
import { WorkspaceContext } from "@/lib/workspace";

const TABS = [
  ["", "Network map"],
  ["/assets", "Assets"],
  ["/segments", "Segments"],
  ["/evidence", "Evidence"],
  ["/review", "Review"],
  ["/resolution", "Resolution"],
  ["/traffic", "Traffic"],
  ["/sources", "Live sources"],
  ["/baselines", "Baselines"],
  ["/detections", "Detections"],
  ["/members", "Members"],
  ["/audit", "Audit log"],
] as const;

function Shell({ children }: { children: ReactNode }) {
  const { workspaceId } = useParams<{ workspaceId: string }>();
  const pathname = usePathname();
  const ws = useQuery({
    queryKey: ["workspace", workspaceId],
    queryFn: () => api<Workspace>(`/workspaces/${workspaceId}`),
  });
  const base = `/w/${workspaceId}`;
  return (
    <>
      <TopBar>
        <strong>{ws.data?.name ?? "…"}</strong>
        {ws.data?.handling_marking && <span className="badge">{ws.data.handling_marking}</span>}
        <nav className="tabs" aria-label="Workspace sections">
          {TABS.map(([suffix, text]) => (
            <Link key={suffix} href={base + suffix} className={pathname === base + suffix ? "active" : ""}>
              {text}
            </Link>
          ))}
        </nav>
      </TopBar>
      {ws.error && <p className="pad error">{ws.error.message}</p>}
      {ws.data && <WorkspaceContext.Provider value={ws.data}>{children}</WorkspaceContext.Provider>}
    </>
  );
}

export default function WorkspaceLayout({ children }: { children: ReactNode }) {
  return (
    <RequireSession>
      <Shell>{children}</Shell>
    </RequireSession>
  );
}
