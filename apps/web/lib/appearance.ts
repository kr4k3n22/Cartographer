"use client";

import { useCallback, useSyncExternalStore } from "react";
import { DEFAULT_THEME, isMode, isTheme, MODE_KEY, THEME_KEY, type Mode } from "./themes";

// The appearance choice is kept in this browser's local storage. It changes only colors, so it
// is not stored on the server or written to the audit log.

export type Appearance = { theme: string; mode: Mode };

const listeners = new Set<() => void>();
let cached: Appearance = { theme: DEFAULT_THEME, mode: "system" };

function read(): Appearance {
  const root = document.documentElement;
  const theme = root.getAttribute("data-theme");
  const mode = root.getAttribute("data-mode");
  const next: Appearance = {
    theme: isTheme(theme) ? theme : DEFAULT_THEME,
    mode: isMode(mode) ? mode : "system",
  };
  if (next.theme !== cached.theme || next.mode !== cached.mode) cached = next;
  return cached;
}

const SERVER: Appearance = { theme: DEFAULT_THEME, mode: "system" };

function subscribe(fn: () => void) {
  listeners.add(fn);
  const onStorage = (e: StorageEvent) => {
    if (e.key === THEME_KEY || e.key === MODE_KEY) apply(load());
  };
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(fn);
    window.removeEventListener("storage", onStorage);
  };
}

function load(): Appearance {
  let theme: string | null = null;
  let mode: string | null = null;
  try {
    theme = localStorage.getItem(THEME_KEY);
    mode = localStorage.getItem(MODE_KEY);
  } catch {
    // Storage can be unavailable (private windows, strict settings); fall back to defaults.
  }
  return { theme: isTheme(theme) ? theme : DEFAULT_THEME, mode: isMode(mode) ? mode : "system" };
}

function apply(a: Appearance) {
  const root = document.documentElement;
  root.setAttribute("data-theme", a.theme);
  if (a.mode === "system") root.removeAttribute("data-mode");
  else root.setAttribute("data-mode", a.mode);
  listeners.forEach((fn) => fn());
}

function save(a: Appearance) {
  try {
    localStorage.setItem(THEME_KEY, a.theme);
    localStorage.setItem(MODE_KEY, a.mode);
  } catch {
    // Not saved; the choice still applies until the page is reloaded.
  }
  apply(a);
}

export function useAppearance() {
  const current = useSyncExternalStore(subscribe, read, () => SERVER);
  const setTheme = useCallback((theme: string) => {
    if (isTheme(theme)) save({ ...read(), theme });
  }, []);
  const setMode = useCallback((mode: Mode) => save({ ...read(), mode }), []);
  return { ...current, setTheme, setMode };
}
