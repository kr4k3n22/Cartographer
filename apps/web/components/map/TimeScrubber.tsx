"use client";

import { Pause, Play, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import type { MapActivity } from "@/lib/api";
import { useTime } from "@/lib/timezone";
import { compact } from "./overlays";

export type TimeWindow = { start: number; end: number } | null;

const H = 56;

/**
 * Histogram of connection records that touch the map's assets, with a window the analyst drags
 * to choose which period the map shows. Play steps the window forward one bar at a time.
 */
export function TimeScrubber({
  activity,
  win,
  onWindow,
}: {
  activity: MapActivity;
  win: TimeWindow;
  onWindow: (w: TimeWindow) => void;
}) {
  const t = useTime();
  const wrap = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(600);
  const [playing, setPlaying] = useState(false);
  const drag = useRef<{ mode: "new" | "move" | "l" | "r"; x0: number; w0: { start: number; end: number } } | null>(null);

  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const lo = activity.range_start ? Date.parse(activity.range_start) : 0;
  const hi = activity.range_end ? Date.parse(activity.range_end) : 1;
  const span = Math.max(hi - lo, 1);
  const n = activity.buckets.length || 1;
  const step = span / n;
  const max = Math.max(1, ...activity.buckets.map((b) => b.connections));
  const x = (ms: number) => ((ms - lo) / span) * width;
  const ms = (px: number) => lo + (Math.min(Math.max(px, 0), width) / width) * span;
  const sel = win ?? { start: lo, end: hi };

  useEffect(() => {
    if (!playing) return;
    const id = setInterval(() => {
      const cur = win ?? { start: lo, end: lo + Math.max(step * 8, span / 10) };
      const len = cur.end - cur.start;
      let next = { start: cur.start + step, end: cur.end + step };
      if (next.end > hi + step / 2) next = { start: lo, end: lo + len };
      onWindow(next);
    }, 450);
    return () => clearInterval(id);
  }, [playing, win, lo, hi, step, span, onWindow]);

  function local(e: ReactPointerEvent): number {
    const r = wrap.current?.getBoundingClientRect();
    return e.clientX - (r?.left ?? 0);
  }

  function down(e: ReactPointerEvent<HTMLDivElement>) {
    if (e.button !== 0) return;
    const px = local(e);
    const left = x(sel.start);
    const right = x(sel.end);
    const mode = win && Math.abs(px - left) < 6 ? "l" : win && Math.abs(px - right) < 6 ? "r" : win && px > left && px < right ? "move" : "new";
    drag.current = { mode, x0: px, w0: sel };
    e.currentTarget.setPointerCapture(e.pointerId);
    setPlaying(false);
  }

  function move(e: ReactPointerEvent<HTMLDivElement>) {
    const d = drag.current;
    if (!d) return;
    const px = local(e);
    const dt = ((px - d.x0) / width) * span;
    if (d.mode === "new") {
      const a = ms(d.x0);
      const b = ms(px);
      if (Math.abs(px - d.x0) > 3) onWindow({ start: Math.min(a, b), end: Math.max(a, b) });
    } else if (d.mode === "move") {
      const len = d.w0.end - d.w0.start;
      const start = Math.min(Math.max(d.w0.start + dt, lo), hi - len);
      onWindow({ start, end: start + len });
    } else if (d.mode === "l") {
      onWindow({ start: Math.min(Math.max(d.w0.start + dt, lo), d.w0.end - step / 4), end: d.w0.end });
    } else {
      onWindow({ start: d.w0.start, end: Math.max(Math.min(d.w0.end + dt, hi), d.w0.start + step / 4) });
    }
  }

  function up(e: ReactPointerEvent<HTMLDivElement>) {
    drag.current = null;
    e.currentTarget.releasePointerCapture(e.pointerId);
  }

  const inWindow = activity.edges.reduce((s, edge) => s + edge.connections, 0);
  const iso = (v: number) => new Date(v).toISOString();

  return (
    <div className="scrubber" aria-label="Time window">
      <div className="scrubber-head">
        <button
          type="button"
          className="ghost icon"
          onClick={() => setPlaying((p) => !p)}
          aria-label={playing ? "Pause" : "Play through time"}
          title={playing ? "Pause" : "Play through time"}
        >
          {playing ? <Pause size={15} /> : <Play size={15} />}
        </button>
        <button
          type="button"
          className="ghost icon"
          onClick={() => { setPlaying(false); onWindow(null); }}
          aria-label="Show all time"
          title="Show all time"
          disabled={!win}
        >
          <RotateCcw size={14} />
        </button>
        <span className="small whitespace-nowrap">
          <span className="mono">{t.fmt(iso(sel.start), { seconds: false })}</span>
          <span className="muted"> to </span>
          <span className="mono">{t.fmt(iso(sel.end), { seconds: false })}</span>
        </span>
        <span
          className="muted small ml-auto whitespace-nowrap"
          title="Observed in collected records only. A quiet period may mean nothing happened or that nothing was collected."
        >
          {compact(inWindow)} connections between map assets · observed records only
        </span>
      </div>
      <div
        ref={wrap}
        className="scrubber-track"
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        role="slider"
        aria-label="Time window over the collected records"
        aria-valuemin={lo}
        aria-valuemax={hi}
        aria-valuenow={sel.start}
        aria-valuetext={`${t.fmt(iso(sel.start))} to ${t.fmt(iso(sel.end))}`}
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
          e.preventDefault();
          const d = (e.key === "ArrowLeft" ? -1 : 1) * step;
          const len = sel.end - sel.start;
          const start = Math.min(Math.max(sel.start + d, lo), hi - len);
          onWindow({ start, end: start + len });
        }}
      >
        <svg width={width} height={H} aria-hidden="true">
          {activity.buckets.map((b, i) => {
            const bh = b.connections ? Math.max(2, (b.connections / max) * (H - 6)) : 0;
            const bx = (i / n) * width;
            const s = Date.parse(b.start);
            const inside = s + step > sel.start && s < sel.end;
            return (
              <rect
                key={b.start}
                x={bx + 0.5}
                y={H - bh}
                width={Math.max(width / n - 1, 1)}
                height={bh}
                rx={1}
                fill={inside ? "var(--accent)" : "var(--muted)"}
                opacity={inside ? 0.85 : 0.35}
              />
            );
          })}
          {win && (
            <>
              <rect x={x(sel.start)} y={0} width={Math.max(x(sel.end) - x(sel.start), 1)} height={H} fill="var(--accent-soft)" />
              <rect x={x(sel.start) - 1} y={0} width={2} height={H} fill="var(--accent)" />
              <rect x={x(sel.end) - 1} y={0} width={2} height={H} fill="var(--accent)" />
            </>
          )}
        </svg>
      </div>
    </div>
  );
}
