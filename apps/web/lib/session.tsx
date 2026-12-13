"use client";

import { useQuery } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { createContext, useContext, useEffect, type ReactNode } from "react";
import { ApiError, api, setCsrfToken, type Me } from "./api";

const SessionContext = createContext<Me | null>(null);

export function useSession(): Me {
  const me = useContext(SessionContext);
  if (!me) throw new Error("useSession outside RequireSession");
  return me;
}

/** Loads the signed-in user, or sends the browser to setup or sign-in. */
export function RequireSession({ children }: { children: ReactNode }) {
  const router = useRouter();
  const me = useQuery({
    queryKey: ["me"],
    queryFn: () => api<Me>("/auth/me"),
    retry: false,
  });
  const setup = useQuery({
    queryKey: ["setup-status"],
    queryFn: () => api<{ setup_required: boolean }>("/setup/status"),
    enabled: me.error instanceof ApiError && me.error.status === 401,
  });
  useEffect(() => {
    if (me.data) setCsrfToken(me.data.csrf_token);
  }, [me.data]);
  useEffect(() => {
    if (setup.data) router.replace(setup.data.setup_required ? "/setup" : "/login");
  }, [setup.data, router]);

  if (me.data) {
    setCsrfToken(me.data.csrf_token);
    return <SessionContext.Provider value={me.data}>{children}</SessionContext.Provider>;
  }
  if (me.error && !(me.error instanceof ApiError && me.error.status === 401)) {
    return <p className="pad error">Could not reach the API: {me.error.message}</p>;
  }
  return <p className="pad muted">Loading…</p>;
}
