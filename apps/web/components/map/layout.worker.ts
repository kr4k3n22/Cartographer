/// <reference lib="webworker" />
// Runs map layouts off the main thread so large maps stay responsive while they are arranged.
import { runLayout, type LayoutKind, type Point } from "./views";
import type { AssetSummary, Relationship, Segment } from "@/lib/api";

export type LayoutRequest = {
  id: number;
  kind: LayoutKind;
  assets: AssetSummary[];
  relationships: Relationship[];
  mapSegments: Segment[];
  allSegments: Segment[];
  center: string | null;
  start: [string, Point][];
};

self.onmessage = (e: MessageEvent<LayoutRequest>) => {
  const r = e.data;
  try {
    const result = runLayout(r.kind, r.assets, r.relationships, r.mapSegments, r.allSegments, {
      center: r.center,
      start: new Map(r.start),
    });
    self.postMessage({ id: r.id, result });
  } catch (err) {
    self.postMessage({ id: r.id, error: err instanceof Error ? err.message : String(err) });
  }
};
