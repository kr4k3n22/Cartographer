/** Identity view (ADR 0026): API types and pure helpers for the account-to-host figure. */

export interface IdentityAccess {
  kind: string;
  basis: "observed" | "potential";
  source: "sysmon" | "kerberos" | "bloodhound" | string;
  detail: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
  via: string;
  evidence_ids: string[];
}

export interface IdentityHost {
  host: string;
  is_address: boolean;
  asset_id: string | null;
  asset_name: string;
  observed: boolean;
  potential: boolean;
  access: IdentityAccess[];
}

export interface Identity {
  key: string;
  user: string;
  domain: string;
  names: { name: string; sources: string[] }[];
  join: "inferred" | "same_name";
  notes: string[];
  sid: string;
  enabled: boolean | null;
  admin_count: boolean | null;
  groups: string[];
  hosts: IdentityHost[];
}

export interface IdentityView {
  start: string;
  end: string;
  identities: Identity[];
  total: number;
  directory: { objects: number; users: number; computers: number; groups: number; edges: number };
}

export type IdentityFilter = "all" | "potential_only" | "observed";

export function counts(i: Identity): { observed: number; potential: number; potentialOnly: number } {
  let observed = 0;
  let potential = 0;
  let potentialOnly = 0;
  for (const h of i.hosts) {
    if (h.observed) observed++;
    if (h.potential) potential++;
    if (h.potential && !h.observed) potentialOnly++;
  }
  return { observed, potential, potentialOnly };
}

export function filterIdentities(list: Identity[], query: string, filter: IdentityFilter): Identity[] {
  const q = query.trim().toLowerCase();
  return list.filter((i) => {
    if (q && !i.key.includes(q) && !i.names.some((n) => n.name.toLowerCase().includes(q))) return false;
    const c = counts(i);
    if (filter === "potential_only") return c.potentialOnly > 0;
    if (filter === "observed") return c.observed > 0;
    return true;
  });
}

export function hostLabel(h: IdentityHost): string {
  return h.asset_name || h.host;
}

export const ROW = 34;

/**
 * Positions for the account-to-host figure: the account on the left, hosts on the right in
 * order (observed first, then potential only), and the account centred against them.
 */
export function figure(hosts: IdentityHost[]): { height: number; accountY: number; rows: { host: IdentityHost; y: number }[] } {
  const ordered = [...hosts].sort(
    (a, b) => Number(b.observed) - Number(a.observed) || hostLabel(a).localeCompare(hostLabel(b)),
  );
  const rows = ordered.map((host, n) => ({ host, y: 20 + n * ROW }));
  const height = Math.max(60, 20 + ordered.length * ROW);
  return { height, accountY: height / 2 - 2, rows };
}

export const ACCESS_TEXT: Record<string, string> = {
  ran_processes: "Ran processes",
  kerberos_from: "Kerberos from this host",
  kerberos_service: "Kerberos ticket for a service here",
  session: "Session seen by the collector",
  AdminTo: "Local administrator",
  CanRDP: "Remote desktop allowed",
  CanPSRemote: "PowerShell remoting allowed",
  ExecuteDCOM: "DCOM execution allowed",
};
