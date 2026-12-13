"use client";

import { createContext, useContext } from "react";
import type { Workspace } from "./api";

export const WorkspaceContext = createContext<Workspace | null>(null);

export function useWorkspace(): Workspace & { canEdit: boolean; canManage: boolean } {
  const ws = useContext(WorkspaceContext);
  if (!ws) throw new Error("useWorkspace outside workspace layout");
  return { ...ws, canEdit: ws.role !== "reviewer", canManage: ws.role === "workspace_admin" };
}
