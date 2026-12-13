"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { browserZone, useSetTimeZone, useTime } from "@/lib/timezone";
import { zoneLabel, zoneOptions } from "@/lib/time";

/** Pick the zone every time in the UI is shown in. Saved on the account. */
export function TimeZonePicker() {
  const t = useTime();
  const save = useSetTimeZone();
  const options = useMemo(() => {
    const list = zoneOptions();
    if (t.preference && !list.includes(t.preference)) list.push(t.preference);
    return list.map((z) => ({ value: z, label: zoneLabel(z) }));
  }, [t.preference]);
  const browser = browserZone();
  return (
    <div className="stack">
      <label className="field">
        Show times in
        <select
          value={t.preference}
          disabled={save.isPending}
          onChange={(e) => save.mutate(e.target.value)}
        >
          <option value="">This browser&apos;s zone ({zoneLabel(browser)})</option>
          {options.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
      </label>
      {t.unknownPreference && (
        <p className="small error" role="alert">
          This browser does not know the saved zone {t.preference}, so times are shown in {t.zone}.
        </p>
      )}
      {save.error && <p className="small error" role="alert">{save.error.message}</p>}
      <p className="muted small" style={{ margin: 0 }}>
        Saved on your account, so it follows you to other browsers. Data is stored in UTC; this only
        changes how times are shown and how the date fields are read.
      </p>
    </div>
  );
}

export function TimeZoneMenu() {
  const t = useTime();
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
      <button
        type="button"
        aria-expanded={open}
        aria-haspopup="dialog"
        title={`Times are shown in ${t.label}`}
        onClick={() => setOpen((v) => !v)}
      >
        Time zone: {t.short}
      </button>
      {open && (
        <div className="popover" role="dialog" aria-label="Time zone" style={{ minWidth: 340 }}>
          <TimeZonePicker />
        </div>
      )}
    </div>
  );
}
