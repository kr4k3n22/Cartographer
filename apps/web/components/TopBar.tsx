"use client";

import { Search } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { BrandMark } from "@/components/shell/BrandMark";
import { CommandPalette, openPalette } from "@/components/shell/CommandPalette";
import { UserMenu } from "@/components/shell/UserMenu";

/** Header for pages outside a workspace (workspace list, accounts, settings). */
export function TopBar({ children }: { children?: ReactNode }) {
  return (
    <header className="topbar">
      <Link href="/" className="brand" aria-label="Cartographer, all workspaces">
        <BrandMark />
        Cartographer
      </Link>
      <div className="row grow">{children}</div>
      <button onClick={openPalette} className="!text-muted" aria-label="Search and commands">
        <Search size={14} />
        <span className="font-normal">Search</span>
        <kbd className="key">Ctrl K</kbd>
      </button>
      <UserMenu compact side="bottom" />
      <CommandPalette />
    </header>
  );
}
