"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useParams, usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { TopBar } from "@/components/TopBar";
import { api, type Workspace } from "@/lib/api";
import { RequireSession } from "@/lib/session";
import { WorkspaceContext } from "@/lib/workspace";

const SECTIONS = [
  ["Map", [["", "Network map"], ["/assets", "Assets"], ["/segments", "Segments"]]],
  ["Collect", [["/evidence", "Evidence"], ["/traffic", "Traffic"], ["/sources", "Live sources"], ["/discovery", "Discovery"]]],
  ["Review", [["/review", "Review"], ["/resolution", "Resolution"]]],
  ["Analyze", [["/baselines", "Baselines"], ["/detections", "Detections"], ["/hunting", "Hunting"], ["/hunts", "Hunts"]]],
  ["Workspace", [["/members", "Members"], ["/ai", "AI"], ["/audit", "Audit log"]]],
] as const;

function isActive(pathname: string, base: string, suffix: string): boolean {
  return suffix ? pathname === base + suffix || pathname.startsWith(`${base}${suffix}/`) : pathname === base;
}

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
        <span className="muted" aria-hidden="true">/</span>
        <span className="ws-name">{ws.data?.name ?? "…"}</span>
        {ws.data?.handling_marking && <span className="badge">{ws.data.handling_marking}</span>}
      </TopBar>
      <div className="shell">
        <nav className="sidenav" aria-label="Workspace sections">
          {SECTIONS.map(([heading, links]) => (
            <div key={heading}>
              <h4>{heading}</h4>
              {links.map(([suffix, text]) => (
                <Link
                  key={suffix}
                  href={base + suffix}
                  className={isActive(pathname, base, suffix) ? "active" : ""}
                  aria-current={isActive(pathname, base, suffix) ? "page" : undefined}
                >
                  {text}
                </Link>
              ))}
            </div>
          ))}
        </nav>
        <div className="content">
          {ws.error && <p className="pad error">{ws.error.message}</p>}
          {ws.data && <WorkspaceContext.Provider value={ws.data}>{children}</WorkspaceContext.Provider>}
        </div>
      </div>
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
