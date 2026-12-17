"use client";

import { useQuery } from "@tanstack/react-query";
import { Command } from "cmdk";
import { Boxes, LayoutGrid, Monitor, Moon, Search, Server, Sun } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, label, type SearchHit, type Workspace } from "@/lib/api";
import { useAppearance } from "@/lib/appearance";
import { NAV } from "./nav";

export const OPEN_PALETTE_EVENT = "cartographer:open-palette";

/** Opens the palette from anywhere, for buttons that are not inside it. */
export function openPalette(): void {
  window.dispatchEvent(new Event(OPEN_PALETTE_EVENT));
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

const itemClass =
  "flex h-9 cursor-default select-none items-center gap-2.5 rounded-md px-2.5 text-[13px] outline-none " +
  "data-[selected=true]:bg-[var(--hover)] [&>svg]:size-4 [&>svg]:shrink-0 [&>svg]:text-muted";
const groupClass =
  "[&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:pt-2.5 " +
  "[&_[cmdk-group-heading]]:text-[11.5px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-muted";

/**
 * Cmd-K / Ctrl-K. Jumps to pages and workspaces, and searches assets and segments in the current
 * workspace through the same API the Assets page uses (server-side, workspace-scoped).
 */
export function CommandPalette({ workspaceId }: { workspaceId?: string }) {
  const router = useRouter();
  const { setMode } = useAppearance();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const term = useDebounced(q.trim(), 160);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      }
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener(OPEN_PALETTE_EVENT, onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(OPEN_PALETTE_EVENT, onOpen);
    };
  }, []);

  const workspaces = useQuery({
    queryKey: ["workspaces"],
    queryFn: () => api<Workspace[]>("/workspaces"),
    enabled: open,
  });
  const hits = useQuery({
    queryKey: ["search", workspaceId, term],
    queryFn: () => api<SearchHit[]>(`/workspaces/${workspaceId}/search`, { query: { q: term } }),
    enabled: open && !!workspaceId && term.length >= 2,
  });

  function go(href: string) {
    setOpen(false);
    setQ("");
    router.push(href);
  }

  const base = workspaceId ? `/w/${workspaceId}` : "";
  // The same asset can match on its name and on several identifiers; show it once.
  const seen = new Set<string>();
  const results = (hits.data ?? []).filter((h) => {
    const key = `${h.kind}:${h.id}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return (
    <Command.Dialog
      open={open}
      onOpenChange={(v) => {
        setOpen(v);
        if (!v) setQ("");
      }}
      label="Command menu"
      // Plain substring match: fuzzy matching makes "eng" match "Live sources".
      filter={(value, search) => (value.toLowerCase().includes(search.trim().toLowerCase()) ? 1 : 0)}
      overlayClassName="fixed inset-0 z-50 bg-black/30"
      contentClassName="fixed left-1/2 top-[14vh] z-50 w-[min(620px,calc(100vw-32px))] -translate-x-1/2 overflow-hidden rounded-xl border border-line bg-panel text-fg shadow-[var(--shadow-pop)] outline-none"
    >
      <div className="flex items-center gap-2 border-b border-line px-3.5">
        <Search size={16} className="shrink-0 text-muted" />
        <Command.Input
          value={q}
          onValueChange={setQ}
          placeholder={workspaceId ? "Search assets, IPs, hostnames, segments, or jump to a page" : "Jump to a workspace or page"}
          className="h-12 w-full !border-0 !bg-transparent !px-0 text-[14px] !shadow-none !outline-none"
        />
        <kbd className="key">Esc</kbd>
      </div>
      <Command.List className="max-h-[min(440px,60vh)] overflow-auto p-1.5">
        <Command.Empty className="px-3 py-6 text-center text-muted">
          {hits.isFetching ? "Searching…" : "No matches."}
        </Command.Empty>

        {results.length > 0 && (
          <Command.Group heading="In this workspace" className={groupClass}>
            {results.map((h) => (
              <Command.Item
                key={`${h.kind}:${h.id}`}
                value={`${h.kind} ${h.id} ${h.label} ${h.detail}`}
                onSelect={() => go(h.kind === "asset" ? `${base}/assets?asset=${h.id}` : `${base}/segments`)}
                className={itemClass}
              >
                {h.kind === "asset" ? <Server /> : <Boxes />}
                <span className="truncate">{h.label}</span>
                <span className="ml-auto truncate font-mono text-[11.5px] text-muted">{label(h.detail)}</span>
              </Command.Item>
            ))}
          </Command.Group>
        )}

        {workspaceId &&
          NAV.map((section) => (
            <Command.Group key={section.heading} heading={section.heading} className={groupClass}>
              {section.items.map((item) => (
                <Command.Item
                  key={item.suffix}
                  value={`${item.label} ${item.keywords ?? ""}`}
                  onSelect={() => go(base + item.suffix)}
                  className={itemClass}
                >
                  <item.icon />
                  {item.label}
                </Command.Item>
              ))}
            </Command.Group>
          ))}

        {!!workspaces.data?.length && (
          <Command.Group heading="Workspaces" className={groupClass}>
            <Command.Item value="all workspaces" onSelect={() => go("/")} className={itemClass}>
              <LayoutGrid />All workspaces
            </Command.Item>
            {workspaces.data.map((w) => (
              <Command.Item key={w.id} value={`workspace ${w.name} ${w.organization}`} onSelect={() => go(`/w/${w.id}`)} className={itemClass}>
                <span className="grid size-4 place-items-center rounded-[3px] bg-raised text-[9.5px] font-semibold text-fg">
                  {w.name.slice(0, 1).toUpperCase()}
                </span>
                {w.name}
                {w.organization && <span className="ml-auto text-[11.5px] text-muted">{w.organization}</span>}
              </Command.Item>
            ))}
          </Command.Group>
        )}

        <Command.Group heading="Appearance" className={groupClass}>
          <Command.Item value="light mode theme" onSelect={() => { setMode("light"); setOpen(false); }} className={itemClass}>
            <Sun />Use light mode
          </Command.Item>
          <Command.Item value="dark mode theme" onSelect={() => { setMode("dark"); setOpen(false); }} className={itemClass}>
            <Moon />Use dark mode
          </Command.Item>
          <Command.Item value="system mode theme" onSelect={() => { setMode("system"); setOpen(false); }} className={itemClass}>
            <Monitor />Follow the system setting
          </Command.Item>
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  );
}
