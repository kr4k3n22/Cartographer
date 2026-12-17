"use client";

import { forwardRef } from "react";
import type { Annotation, OverlayColor } from "@/lib/api";
import { ASSET_H, ASSET_W, type Figure, type FigLegend } from "@/lib/mapFigure";
import { THEMES, type Palette } from "@/lib/themes";

/** Reports are read on paper, so the figure always uses the light Harbor palette, whatever the
 * screen theme. Colors are written into the SVG so a downloaded file looks the same. */
const P: Palette = THEMES[0]!.light;
const FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif";
const MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

function tone(c: OverlayColor): string {
  return { accent: P.accent, danger: P.danger, warn: P.warn, ok: P.ok, muted: P.muted, text: P.text }[c];
}

function Drawing({ a }: { a: Annotation }) {
  const g = a.geometry;
  const color = tone(a.color);
  if (a.kind === "rect") {
    return <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={6} fill="none" stroke={color} strokeWidth={2} />;
  }
  if (a.kind === "ellipse") {
    return <ellipse cx={g.x + g.w / 2} cy={g.y + g.h / 2} rx={g.w / 2} ry={g.h / 2} fill="none" stroke={color} strokeWidth={2} />;
  }
  if (a.kind === "text" || a.kind === "note") {
    const lines = a.body.split("\n").slice(0, 6);
    return (
      <g>
        {a.kind === "note" && (
          <>
            <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={4} fill={P.panel} stroke={P.border} />
            <rect x={g.x} y={g.y} width={3} height={g.h} fill={color} />
          </>
        )}
        {lines.map((line, i) => (
          <text key={i} x={g.x + (a.kind === "note" ? 10 : 0)} y={g.y + 18 + i * 16} fontSize={12} fill={a.kind === "note" ? P.text : color}>
            {line.length > 60 ? `${line.slice(0, 59)}…` : line}
          </text>
        ))}
        {a.kind === "note" && (
          <text x={g.x + 10} y={g.y + g.h - 8} fontSize={10} fill={P.muted}>{a.created_by_name}</text>
        )}
      </g>
    );
  }
  const pts = g.points ?? [];
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${(g.x + x).toFixed(1)} ${(g.y + y).toFixed(1)}`).join(" ");
  return (
    <g>
      <path d={d} fill="none" stroke={color} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round"
        markerEnd={a.kind === "arrow" ? `url(#fig-ah-${a.color})` : undefined} />
      {a.kind === "arrow" && a.body && pts.length === 2 && (
        <text x={g.x + ((pts[0]?.[0] ?? 0) + (pts[1]?.[0] ?? 0)) / 2} y={g.y + ((pts[0]?.[1] ?? 0) + (pts[1]?.[1] ?? 0)) / 2 - 6}
          fontSize={12} fill={color} textAnchor="middle">{a.body}</text>
      )}
    </g>
  );
}

function LegendMark({ kind }: { kind: FigLegend["kind"] }) {
  switch (kind) {
    case "segment":
      return <rect x={0} y={-9} width={22} height={12} rx={3} fill={P.raised} stroke={P.border} />;
    case "asset":
      return <rect x={0} y={-9} width={22} height={12} rx={3} fill={P.panel} stroke={P.border} />;
    case "flagged":
      return <rect x={0} y={-9} width={22} height={12} rx={3} fill={P.panel} stroke={P.danger} strokeWidth={2} />;
    case "observed":
      return <line x1={0} y1={-3} x2={22} y2={-3} stroke={P.muted} strokeWidth={1.5} />;
    case "asserted":
      return <line x1={0} y1={-3} x2={22} y2={-3} stroke={P.muted} strokeWidth={1.5} strokeDasharray="4 3" />;
    case "hop":
      return <line x1={0} y1={-3} x2={22} y2={-3} stroke={P.text} strokeWidth={2.5} />;
    case "hop-asserted":
      return <line x1={0} y1={-3} x2={22} y2={-3} stroke={P.text} strokeWidth={2.5} strokeDasharray="6 4" />;
    case "drawing":
      return <rect x={0} y={-9} width={22} height={12} rx={3} fill="none" stroke={P.accent} strokeWidth={2} />;
  }
}

export const MapFigure = forwardRef<SVGSVGElement, { figure: Figure; title: string; caption?: string }>(
  function MapFigure({ figure: f, title, caption }, ref) {
    const colors: OverlayColor[] = ["accent", "danger", "warn", "ok", "muted", "text"];
    return (
      <svg
        ref={ref}
        xmlns="http://www.w3.org/2000/svg"
        viewBox={`${f.x} ${f.y} ${f.width} ${f.height}`}
        width={f.width}
        height={f.height}
        role="img"
        aria-label={title}
        fontFamily={FONT}
        style={{ maxWidth: "100%", height: "auto", display: "block", background: P.panel }}
      >
        <title>{title}</title>
        <defs>
          <marker id="fig-rel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M0 0 L10 5 L0 10 z" fill={P.muted} />
          </marker>
          {colors.map((c) => (
            <marker key={c} id={`fig-ah-${c}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0 L10 5 L0 10 z" fill={tone(c)} />
            </marker>
          ))}
        </defs>
        <rect x={f.x} y={f.y} width={f.width} height={f.height} fill={P.panel} />
        {f.segments.map((s) => (
          <g key={s.id}>
            <rect x={s.x} y={s.y} width={s.w} height={s.h} rx={8} fill={P.canvas} stroke={P.border} />
            <text x={s.x + 10} y={s.y + 16} fontSize={12} fill={P.text}>
              <tspan fontWeight={600}>{s.name}</tspan>
              <tspan dx={8} fontSize={10.5} fontFamily={MONO} fill={P.muted}>{s.meta}</tspan>
            </text>
          </g>
        ))}
        {f.annotations.filter((a) => a.kind === "rect" || a.kind === "ellipse" || a.kind === "freehand").map((a) => <Drawing key={a.id} a={a} />)}
        {f.relationships.map((r) => (
          <g key={r.id}>
            <line x1={r.x1} y1={r.y1} x2={r.x2} y2={r.y2} stroke={P.muted} strokeWidth={1.25}
              strokeDasharray={r.observed ? undefined : "4 3"} markerEnd={r.directed ? "url(#fig-rel)" : undefined} />
            {r.label && (
              <text x={(r.x1 + r.x2) / 2} y={(r.y1 + r.y2) / 2 - 4} fontSize={10} fontFamily={MONO} fill={P.muted} textAnchor="middle"
                stroke={P.panel} strokeWidth={3} paintOrder="stroke">{r.label}</text>
            )}
          </g>
        ))}
        {f.hops.map((h) => (
          <line key={h.key} x1={h.x1} y1={h.y1} x2={h.x2} y2={h.y2} stroke={tone(h.color)} strokeWidth={2.5}
            strokeDasharray={h.established ? undefined : "6 4"} markerEnd={`url(#fig-ah-${h.color})`} />
        ))}
        {/* Step numbers go on top of every line so none is hidden by a later hop. */}
        {f.hops.map((h) => (
          <g key={`n-${h.key}`}>
            <circle cx={(h.x1 + h.x2) / 2} cy={(h.y1 + h.y2) / 2} r={9} fill={P.panel} stroke={tone(h.color)} strokeWidth={1.5} />
            <text x={(h.x1 + h.x2) / 2} y={(h.y1 + h.y2) / 2 + 3.5} fontSize={10} fontWeight={600} fill={P.text} textAnchor="middle">{h.seq}</text>
          </g>
        ))}
        {f.assets.map((a) => (
          <g key={a.id}>
            <rect x={a.x} y={a.y} width={ASSET_W} height={ASSET_H} rx={6} fill={P.panel}
              stroke={a.flagged ? P.danger : P.border} strokeWidth={a.flagged ? 2 : 1} />
            <text x={a.x + 10} y={a.y + 19} fontSize={12} fontWeight={600} fill={P.text}>{a.name}</text>
            <text x={a.x + 10} y={a.y + 34} fontSize={10} fontFamily={MONO} fill={P.muted}>{a.meta}</text>
          </g>
        ))}
        {f.annotations.filter((a) => a.kind !== "rect" && a.kind !== "ellipse" && a.kind !== "freehand").map((a) => <Drawing key={a.id} a={a} />)}
        <g transform={`translate(${f.x + 32} ${f.legendY})`}>
          <line x1={0} y1={0} x2={f.width - 64} y2={0} stroke={P.border} />
          <text x={0} y={20} fontSize={11} fontWeight={600} fill={P.text}>Legend</text>
          {caption && <text x={f.width - 64} y={20} fontSize={10.5} fill={P.muted} textAnchor="end">{caption}</text>}
          {f.legend.map((item, i) => (
            <g key={item.kind} transform={`translate(0 ${40 + i * 18})`}>
              <LegendMark kind={item.kind} />
              <text x={32} y={0} fontSize={11} fill={P.text}>{item.label}</text>
            </g>
          ))}
        </g>
      </svg>
    );
  },
);

/** Serialize the figure to a standalone SVG file. */
export function svgText(svg: SVGSVGElement): string {
  const clone = svg.cloneNode(true) as SVGSVGElement;
  clone.removeAttribute("style");
  return `<?xml version="1.0" encoding="UTF-8"?>\n${new XMLSerializer().serializeToString(clone)}`;
}

export function download(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Render the SVG to a PNG at twice its size, in the browser, with nothing sent anywhere. */
export async function pngBlob(svg: SVGSVGElement, scale = 2): Promise<Blob> {
  const text = svgText(svg);
  const w = Number(svg.getAttribute("width"));
  const h = Number(svg.getAttribute("height"));
  const url = URL.createObjectURL(new Blob([text], { type: "image/svg+xml" }));
  try {
    const img = new Image();
    img.width = w;
    img.height = h;
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("The figure could not be drawn as an image."));
      img.src = url;
    });
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("This browser cannot draw to a canvas.");
    ctx.fillStyle = P.panel;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    return await new Promise<Blob>((resolve, reject) =>
      canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG export failed."))), "image/png"),
    );
  } finally {
    URL.revokeObjectURL(url);
  }
}
