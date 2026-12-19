"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type Workspace } from "@/lib/api";
import { useWorkspace } from "@/lib/workspace";

/** Shows whether imports build the network map on their own, and lets a workspace admin turn
 *  it on or off (ADR 0032). */
export function AutoMapSetting() {
  const ws = useWorkspace();
  const qc = useQueryClient();
  const [error, setError] = useState("");
  const toggle = useMutation({
    mutationFn: (on: boolean) =>
      api<Workspace>(`/workspaces/${ws.id}`, { method: "PATCH", body: { auto_map: on, version: ws.version } }),
    onSuccess: () => {
      setError("");
      void qc.invalidateQueries({ queryKey: ["workspace", ws.id] });
    },
    onError: (e) => setError(e.message),
  });
  return (
    <div className="row small" style={{ marginBottom: 12 }}>
      {ws.canManage ? (
        <label className="row">
          <input
            type="checkbox"
            checked={ws.auto_map}
            disabled={toggle.isPending}
            onChange={(e) => toggle.mutate(e.target.checked)}
          />
          Build the network map automatically after each import
        </label>
      ) : (
        <span>Automatic map building is {ws.auto_map ? "on" : "off"} for this workspace.</span>
      )}
      <span className="muted">
        {ws.auto_map
          ? "New hosts are accepted or linked, placed in their segment on “Network map”, and gateways are inferred where the records carry MAC addresses. Address-only matches still wait in Review."
          : "Parsed hosts wait in Review; use Map it to place them."}
      </span>
      {error && <span className="error" role="alert">{error}</span>}
    </div>
  );
}
