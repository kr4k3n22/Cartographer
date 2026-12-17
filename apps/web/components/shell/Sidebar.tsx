"use client";

import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { Check, ChevronsUpDown, LayoutGrid, PanelLeftClose, PanelLeftOpen, Search } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { api, type Workspace } from "@/lib/api";
import { openPalette } from "./CommandPalette";
import { MenuContent, MenuItem, MenuLabel, MenuRoot, MenuSeparator, MenuTrigger } from "./Menu";
import { NAV, isActive } from "./nav";
import { UserMenu } from "./UserMenu";

function WorkspaceTile({ name }: { name: string }) {
  return (
    <span className="grid size-6 shrink-0 place-items-center rounded-md bg-accent text-[11px] font-semibold text-accent-fg">
      {name.slice(0, 1).toUpperCase() || "?"}
    </span>
  );
}

function WorkspaceSwitcher({ current, collapsed }: { current: Workspace | undefined; collapsed: boolean }) {
  const router = useRouter();
  const list = useQuery({ queryKey: ["workspaces"], queryFn: () => api<Workspace[]>("/workspaces") });
  return (
    <MenuRoot>
      <MenuTrigger asChild>
        <button
          className={clsx("ghost !h-10 !text-fg", collapsed ? "icon !w-10" : "w-full !justify-start !px-2")}
          aria-label="Switch workspace"
        >
          <WorkspaceTile name={current?.name ?? ""} />
          {!collapsed && (
            <>
              <span className="min-w-0 flex-1 text-left leading-tight">
                <span className="block truncate font-semibold">{current?.name ?? "…"}</span>
                {current?.handling_marking && (
                  <span className="block truncate text-[11px] font-normal text-muted">{current.handling_marking}</span>
                )}
              </span>
              <ChevronsUpDown size={14} className="text-muted" />
            </>
          )}
        </button>
      </MenuTrigger>
      <MenuContent side="bottom" align="start" className="w-64">
        <MenuLabel>Workspaces</MenuLabel>
        {(list.data ?? []).map((w) => (
          <MenuItem key={w.id} onSelect={() => router.push(`/w/${w.id}`)}>
            <WorkspaceTile name={w.name} />
            <span className="min-w-0 flex-1 truncate">{w.name}</span>
            {w.id === current?.id && <Check />}
          </MenuItem>
        ))}
        <MenuSeparator />
        <MenuItem onSelect={() => router.push("/")}><LayoutGrid />All workspaces</MenuItem>
      </MenuContent>
    </MenuRoot>
  );
}

/** Workspace navigation. Collapses to an icon rail; the choice is kept in this browser. */
export function Sidebar({
  workspace,
  workspaceId,
  collapsed,
  onToggle,
}: {
  workspace: Workspace | undefined;
  workspaceId: string;
  collapsed: boolean;
  onToggle: () => void;
}) {
  const pathname = usePathname();
  const base = `/w/${workspaceId}`;
  return (
    <nav
      aria-label="Workspace sections"
      className="flex h-screen flex-col overflow-hidden border-r border-line bg-panel"
    >
      <div className={clsx("flex flex-col gap-1 p-2", collapsed && "items-center")}>
        <WorkspaceSwitcher current={workspace} collapsed={collapsed} />
        <button
          onClick={openPalette}
          className={clsx(
            "!text-muted hover:!text-fg",
            collapsed ? "icon !w-10" : "w-full !justify-start !px-2.5",
          )}
          aria-label="Search and commands"
          title="Search and commands (Ctrl K)"
        >
          <Search size={15} />
          {!collapsed && (
            <>
              <span className="flex-1 text-left font-normal">Search</span>
              <kbd className="key">Ctrl K</kbd>
            </>
          )}
        </button>
      </div>
      <div className="flex-1 overflow-y-auto overflow-x-hidden px-2 pb-2">
        {NAV.map((section) => (
          <div key={section.heading} className="mt-3 first:mt-1">
            {!collapsed ? (
              <div className="px-2.5 pb-1 text-[11.5px] font-medium text-muted">{section.heading}</div>
            ) : (
              <div className="mx-auto mb-1 h-px w-6 bg-line" />
            )}
            {section.items.map((item) => {
              const active = isActive(pathname, base, item.suffix);
              return (
                <Link
                  key={item.suffix}
                  href={base + item.suffix}
                  aria-current={active ? "page" : undefined}
                  title={collapsed ? item.label : undefined}
                  className={clsx(
                    "group my-px flex h-8 items-center gap-2.5 rounded-md text-[13px] no-underline",
                    collapsed ? "mx-auto w-10 justify-center" : "px-2.5",
                    active ? "bg-accent-soft font-medium text-fg" : "text-fg/85 hover:bg-[var(--hover)] hover:text-fg",
                  )}
                >
                  <item.icon size={16} className={clsx("shrink-0", active ? "text-accent" : "text-muted group-hover:text-fg")} />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </Link>
              );
            })}
          </div>
        ))}
      </div>
      <div className={clsx("flex gap-1 border-t border-line p-2", collapsed ? "flex-col items-center" : "items-center")}>
        <div className={collapsed ? "" : "min-w-0 flex-1"}>
          <UserMenu compact={collapsed} />
        </div>
        <button
          className="ghost icon"
          onClick={onToggle}
          aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
          title={collapsed ? "Expand navigation" : "Collapse navigation"}
        >
          {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
        </button>
      </div>
    </nav>
  );
}
