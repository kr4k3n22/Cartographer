"use client";

import { useEffect, useRef, useState } from "react";
import { useAppearance } from "@/lib/appearance";
import { MODES, THEMES, type Mode } from "@/lib/themes";

const MODE_LABEL: Record<Mode, string> = { system: "System", light: "Light", dark: "Dark" };

export function AppearancePicker() {
  const { theme, mode, setTheme, setMode } = useAppearance();
  return (
    <div>
      <h4>Mode</h4>
      <div className="segmented" role="group" aria-label="Color mode">
        {MODES.map((m) => (
          <button key={m} type="button" aria-pressed={mode === m} onClick={() => setMode(m)}>
            {MODE_LABEL[m]}
          </button>
        ))}
      </div>
      <h4>Theme</h4>
      <div className="swatches" role="group" aria-label="Color theme">
        {THEMES.map((t) => (
          <button key={t.id} type="button" className="swatch" aria-pressed={theme === t.id} onClick={() => setTheme(t.id)}>
            <span className="chips" aria-hidden="true">
              <span style={{ background: t.light.accent }} />
              <span style={{ background: t.dark.accent }} />
              <span style={{ background: t.dark.panel }} />
            </span>
            {t.name}
          </button>
        ))}
      </div>
    </div>
  );
}

export function AppearanceMenu() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div className="menu-anchor" ref={ref}>
      <button type="button" aria-expanded={open} aria-haspopup="dialog" onClick={() => setOpen((v) => !v)}>
        Appearance
      </button>
      {open && (
        <div className="popover" role="dialog" aria-label="Appearance">
          <AppearancePicker />
          <p className="muted small" style={{ margin: "10px 0 0" }}>Saved in this browser.</p>
        </div>
      )}
    </div>
  );
}
