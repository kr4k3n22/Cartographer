"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

/**
 * Page filters kept in the URL as plain strings, so a filtered list can be bookmarked or shared.
 * Values are read once on load and written back with replaceState (no history entry per key).
 * Only keys in `defaults` are read, and an allowed list per key can restrict the values.
 */
export function useUrlState<K extends string>(
  defaults: Record<K, string>,
  allowed: Partial<Record<K, readonly string[]>> = {},
): [Record<K, string>, (patch: Partial<Record<K, string>>) => void] {
  const params = useSearchParams();
  const [state, setState] = useState<Record<K, string>>(() => {
    const out = { ...defaults };
    for (const key of Object.keys(defaults) as K[]) {
      const v = params.get(key);
      if (v === null || v.length > 200) continue;
      const ok = allowed[key];
      if (ok && !ok.includes(v)) continue;
      out[key] = v;
    }
    return out;
  });
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    for (const key of Object.keys(defaults) as K[]) {
      if (state[key] && state[key] !== defaults[key]) p.set(key, state[key]);
      else p.delete(key);
    }
    const qs = p.toString();
    const url = `${window.location.pathname}${qs ? `?${qs}` : ""}`;
    if (url !== `${window.location.pathname}${window.location.search}`) window.history.replaceState(null, "", url);
    // defaults is a literal at each call site; its identity does not matter here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state]);
  return [state, (patch) => setState((s) => ({ ...s, ...patch }))];
}
