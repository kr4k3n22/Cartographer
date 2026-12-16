"use client";

import clsx from "clsx";
import {
  ArrowUpRight, Circle, MousePointer2, PenLine, Route, Square, StickyNote, Type, type LucideIcon,
} from "lucide-react";
import { useEffect } from "react";
import { OVERLAY_COLORS, type OverlayColor } from "@/lib/api";
import { colorVar } from "./overlays";

export type Tool = "select" | "rect" | "ellipse" | "arrow" | "freehand" | "text" | "note" | "path";

const TOOLS: { id: Tool; label: string; key: string; icon: LucideIcon }[] = [
  { id: "select", label: "Select and move", key: "v", icon: MousePointer2 },
  { id: "rect", label: "Rectangle", key: "r", icon: Square },
  { id: "ellipse", label: "Ellipse", key: "o", icon: Circle },
  { id: "arrow", label: "Arrow", key: "a", icon: ArrowUpRight },
  { id: "freehand", label: "Freehand", key: "p", icon: PenLine },
  { id: "text", label: "Text", key: "t", icon: Type },
  { id: "note", label: "Note", key: "n", icon: StickyNote },
  { id: "path", label: "Adversary path: click assets in order", key: "h", icon: Route },
];

const COLOR_NAMES: Record<OverlayColor, string> = {
  accent: "Accent",
  danger: "Red",
  warn: "Amber",
  ok: "Green",
  muted: "Grey",
  text: "Ink",
};

/** Floating tool picker for the map. Single-key shortcuts work when no field has focus. */
export function Toolbar({
  tool,
  onTool,
  color,
  onColor,
}: {
  tool: Tool;
  onTool: (t: Tool) => void;
  color: OverlayColor;
  onColor: (c: OverlayColor) => void;
}) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null;
      if (t && (["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName) || t.isContentEditable)) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "Escape") {
        onTool("select");
        return;
      }
      const hit = TOOLS.find((x) => x.key === e.key.toLowerCase());
      if (hit) onTool(hit.id);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onTool]);

  return (
    <div className="map-toolbar" role="toolbar" aria-label="Map tools">
      {TOOLS.map((t, i) => (
        <span key={t.id} className="contents">
          {(i === 1 || i === 7) && <span className="sep" aria-hidden="true" />}
          <button
            type="button"
            className={clsx("ghost icon", tool === t.id && "on")}
            aria-pressed={tool === t.id}
            aria-label={`${t.label} (${t.key.toUpperCase()})`}
            title={`${t.label} (${t.key.toUpperCase()})`}
            onClick={() => onTool(t.id)}
          >
            <t.icon size={16} strokeWidth={1.75} />
          </button>
        </span>
      ))}
      <span className="sep" aria-hidden="true" />
      <div className="swatch-row" role="radiogroup" aria-label="Drawing color">
        {OVERLAY_COLORS.map((c) => (
          <button
            key={c}
            type="button"
            role="radio"
            aria-checked={color === c}
            aria-label={COLOR_NAMES[c]}
            title={COLOR_NAMES[c]}
            className={clsx("dot", color === c && "on")}
            style={{ background: colorVar(c) }}
            onClick={() => onColor(c)}
          />
        ))}
      </div>
    </div>
  );
}
