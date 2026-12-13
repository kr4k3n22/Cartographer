"use client";

import { useTime } from "@/lib/timezone";

/** An instant in the user's chosen zone, with the UTC value kept in the element for copying. */
export function Time({ value, date = false }: { value: string | null | undefined; date?: boolean }) {
  const t = useTime();
  if (!value) return null;
  return (
    <time dateTime={value} title={`${value} (UTC)`}>
      {date ? t.date(value) : t.fmt(value)}
    </time>
  );
}
