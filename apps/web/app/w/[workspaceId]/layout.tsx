"use client";

import { useQuery } from "@tanstack/react-query";
import { useParams } from "next/navigation";
import { useCallback, useSyncExternalStore, type ReactNode } from "react";
import { CommandPalette } from "@/components/shell/CommandPalette";
import { Sidebar } from "@/components/shell/Sidebar";
import { api, type Workspace } from "@/lib/api";
import { RequireSession } from "@/lib/session";
import { WorkspaceContext } from "@/lib/workspace";

const NAV_KEY = "cartographer.nav-collapsed";
const listeners = new Set<() => void>();

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(NAV_KEY) === "1";
  } catch {
    return false;
  }
}

function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

function Shell({ children }: { children: ReactNode }) {
  const { workspaceId } = useParams<{ workspaceId: string }>();
  const collapsed = useSyncExternalStore(subscribe, readCollapsed, () => false);
  const toggle = useCallback(() => {
    try {
      localStorage.setItem(NAV_KEY, readCollapsed() ? "0" : "1");
    } catch {
      // Not saved; nothing else depends on it.
    }
    listeners.forEach((l) => l());
  }, []);
  const ws = useQuery({
    queryKey: ["workspace", workspaceId],
    queryFn: () => api<Workspace>(`/workspaces/${workspaceId}`),
  });
  return (
    <div className="shell" data-collapsed={collapsed}>
      <Sidebar workspace={ws.data} workspaceId={workspaceId} collapsed={collapsed} onToggle={toggle} />
      <div className="content">
        {ws.error && <p className="pad error">{ws.error.message}</p>}
        {ws.data && (
          <WorkspaceContext.Provider value={ws.data}>
            <div className="page">{children}</div>
          </WorkspaceContext.Provider>
        )}
      </div>
      <CommandPalette workspaceId={workspaceId} />
    </div>
  );
}

export default function WorkspaceLayout({ children }: { children: ReactNode }) {
  return (
    <RequireSession>
      <Shell>{children}</Shell>
    </RequireSession>
  );
}
