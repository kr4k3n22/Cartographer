"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { AppearancePicker } from "@/components/AppearanceMenu";
import { TimeZonePicker } from "@/components/TimeZoneMenu";

/** Appearance (saved in this browser) and display time zone (saved on the account). */
export function PreferencesDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (v: boolean) => void }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/30" />
        <Dialog.Content
          className="fixed left-1/2 top-[12vh] z-50 w-[min(460px,calc(100vw-32px))] -translate-x-1/2 rounded-xl border border-line bg-panel p-5 shadow-[var(--shadow-pop)] outline-none"
        >
          <div className="mb-4 flex items-center justify-between">
            <Dialog.Title className="m-0 text-[15px] font-semibold">Preferences</Dialog.Title>
            <Dialog.Close asChild>
              <button className="ghost icon" aria-label="Close"><X size={16} /></button>
            </Dialog.Close>
          </div>
          <Dialog.Description className="sr-only">Color theme, light or dark mode, and display time zone.</Dialog.Description>
          <div className="popover-body">
            <AppearancePicker />
            <p className="muted small mt-2">Theme and mode are saved in this browser.</p>
            <hr />
            <TimeZonePicker />
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
