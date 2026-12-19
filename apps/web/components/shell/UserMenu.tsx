"use client";

import { useQueryClient } from "@tanstack/react-query";
import { ChevronsUpDown, Database, LogOut, Palette, Bot, Activity, UserRound, Users } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { useTime } from "@/lib/timezone";
import { MenuContent, MenuItem, MenuLabel, MenuRoot, MenuSeparator, MenuTrigger } from "./Menu";
import { PreferencesDialog } from "./PreferencesDialog";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  const first = parts[0]?.[0] ?? "?";
  const last = parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : "";
  return (first + last).toUpperCase();
}

/** Account, preferences, administration links and sign out. `compact` hides the name. */
export function UserMenu({ compact = false, side = "top" }: { compact?: boolean; side?: "top" | "bottom" }) {
  const me = useSession();
  const t = useTime();
  const router = useRouter();
  const qc = useQueryClient();
  const [prefs, setPrefs] = useState(false);

  async function signOut() {
    await api("/auth/logout", { method: "POST" });
    qc.clear();
    router.replace("/login");
  }

  return (
    <>
      <MenuRoot>
        <MenuTrigger asChild>
          <button
            className={compact ? "ghost icon" : "ghost w-full !justify-start !px-2 !text-fg"}
            aria-label={`Account menu for ${me.user.display_name}`}
          >
            <span className="grid size-6 shrink-0 place-items-center rounded-full bg-raised text-[10.5px] font-semibold text-fg">
              {initials(me.user.display_name)}
            </span>
            {!compact && (
              <>
                <span className="min-w-0 flex-1 truncate text-left">{me.user.display_name}</span>
                <ChevronsUpDown size={14} className="text-muted" />
              </>
            )}
          </button>
        </MenuTrigger>
        <MenuContent side={side} align={compact ? "end" : "start"} className="w-60">
          <MenuLabel>Signed in as {me.user.username}</MenuLabel>
          <MenuItem onSelect={() => router.push("/account")}><UserRound />Account</MenuItem>
          <MenuItem onSelect={() => setPrefs(true)}>
            <Palette />Preferences<span className="ml-auto text-[11.5px] text-muted">{t.short}</span>
          </MenuItem>
          {me.user.is_system_admin && (
            <>
              <MenuSeparator />
              <MenuLabel>Administration</MenuLabel>
              <MenuItem onSelect={() => router.push("/users")}><Users />Accounts</MenuItem>
              <MenuItem onSelect={() => router.push("/reference")}><Database />ASN and country data</MenuItem>
              <MenuItem onSelect={() => router.push("/ai")}><Bot />AI provider</MenuItem>
            </>
          )}
          <MenuItem onSelect={() => router.push("/status")}><Activity />Service status</MenuItem>
          <MenuSeparator />
          <MenuItem onSelect={() => void signOut()}><LogOut />Sign out</MenuItem>
        </MenuContent>
      </MenuRoot>
      <PreferencesDialog open={prefs} onOpenChange={setPrefs} />
    </>
  );
}
