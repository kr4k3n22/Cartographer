"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, type LocalOffset, type Me, type User } from "./api";
import { useSession } from "./session";
import {
  browserZone,
  currentAbbreviation,
  currentOffset,
  effectiveZone,
  formatDate,
  formatInstant,
  utcToWall,
  wallToUtc,
  zoneLabel,
} from "./time";

export interface TimeTools {
  /** The zone times are shown in. */
  zone: string;
  /** What the account has saved: a zone name, or "" for the browser's zone. */
  preference: string;
  /** True when the saved zone is one this browser does not know, so the browser's is used. */
  unknownPreference: boolean;
  /** "EST" now, for field labels such as "From (EST)". */
  short: string;
  /** "America/New_York (EST, UTC-05:00)". */
  label: string;
  /** The zone's offset now, for UTC hour-of-week buckets. */
  offset: LocalOffset;
  /** An instant as "2026-12-12 23:07:31 EST"; empty for a missing value. */
  fmt: (value: string | null | undefined, opts?: { seconds?: boolean }) => string;
  /** The calendar date in the zone. */
  date: (value: string | null | undefined) => string;
  /** A date-and-time field value, typed in the zone, as UTC for the API. */
  toUtc: (fieldValue: string) => string;
  /** A UTC instant as a date-and-time field value in the zone. */
  toField: (value: string | null | undefined) => string;
}

/** Time formatting for the signed-in user's chosen zone. */
export function useTime(): TimeTools {
  const me = useSession();
  const preference = me.user.time_zone ?? "";
  return useMemo(() => {
    const zone = effectiveZone(preference);
    return {
      zone,
      preference,
      unknownPreference: Boolean(preference) && zone !== preference,
      short: currentAbbreviation(zone),
      label: zoneLabel(zone),
      offset: { minutes: currentOffset(zone), abbr: currentAbbreviation(zone) },
      fmt: (value, opts) => formatInstant(value, zone, opts),
      date: (value) => formatDate(value, zone),
      toUtc: (fieldValue) => wallToUtc(fieldValue, zone),
      toField: (value) => utcToWall(value, zone),
    };
  }, [preference]);
}

/** Save the zone on the account; "" goes back to the browser's zone. */
export function useSetTimeZone() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (time_zone: string) => api<User>("/auth/me/preferences", { method: "PUT", body: { time_zone } }),
    onSuccess: (user) => {
      qc.setQueryData<Me>(["me"], (old) => (old ? { ...old, user } : old));
    },
  });
}

export { browserZone };
