"use client";

import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import { useMemo } from "react";
import { formatBytes, type Communication, type TrafficHost } from "@/lib/api";

const MAX_HOSTS = 60;

/**
 * Who talked to whom, laid out on a circle. Arrows point from the side that started the
 * conversation to the side that answered. Only the busiest hosts are drawn; the tables have all.
 */
export function TrafficGraph({
  hosts,
  communications,
  onSelectHost,
}: {
  hosts: TrafficHost[];
  communications: Communication[];
  onSelectHost: (ip: string) => void;
}) {
  const { nodes, edges, hidden } = useMemo(() => {
    const shown = hosts.slice(0, MAX_HOSTS);
    const index = new Map(shown.map((h, i) => [h.ip, i]));
    const radius = Math.max(220, shown.length * 22);
    const nodes: Node[] = shown.map((h, i) => {
      const angle = (2 * Math.PI * i) / Math.max(shown.length, 1);
      return {
        id: h.ip,
        position: { x: radius * Math.cos(angle), y: radius * Math.sin(angle) },
        data: { label: h.asset_name ? `${h.asset_name}\n${h.ip}` : h.ip },
        className: `traffic-node${h.asset_id ? " known" : ""}`,
      };
    });
    const pairs = new Map<string, { c: Communication; ports: Set<string>; bytes: number }>();
    for (const c of communications) {
      if (!index.has(c.orig_h) || !index.has(c.resp_h)) continue;
      const key = `${c.orig_h}>${c.resp_h}`;
      const entry = pairs.get(key) ?? { c, ports: new Set<string>(), bytes: 0 };
      entry.ports.add(`${c.resp_p}/${c.proto}`);
      entry.bytes += c.orig_bytes + c.resp_bytes;
      pairs.set(key, entry);
    }
    const edges: Edge[] = [...pairs.entries()].map(([key, { c, ports, bytes }]) => {
      const list = [...ports];
      return {
        id: key,
        source: c.orig_h,
        target: c.resp_h,
        label: `${list.slice(0, 3).join(", ")}${list.length > 3 ? ` +${list.length - 3}` : ""} · ${formatBytes(bytes)}`,
        markerEnd: { type: MarkerType.ArrowClosed },
      };
    });
    return { nodes, edges, hidden: hosts.length - shown.length };
  }, [hosts, communications]);

  return (
    <div>
      {hidden > 0 && (
        <p className="small muted">
          Showing the {MAX_HOSTS} hosts with the most traffic. {hidden} more are in the Hosts table.
        </p>
      )}
      <div className="traffic-graph" aria-label="Communications graph">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ maxZoom: 1 }}
          nodesConnectable={false}
          onNodeClick={(_, node) => onSelectHost(node.id)}
        >
          <Background />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </div>
  );
}
