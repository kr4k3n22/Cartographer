import {
  Activity, Boxes, Bug, Gauge, Bot, Crosshair, FileArchive, FileWarning, Fingerprint, GitMerge, IdCard, Lightbulb, LayoutGrid, ListChecks, Network, NotebookPen,
  FileCode2, FileText, Radar, RadioTower, ScrollText, Server, ShieldAlert, SlidersHorizontal, Users, Waypoints, type LucideIcon,
} from "lucide-react";

export type NavItem = { suffix: string; label: string; icon: LucideIcon; keywords?: string };
export type NavSection = { heading: string; items: NavItem[] };

// Workspace sections in the side navigation and the command palette.
export const NAV: NavSection[] = [
  {
    heading: "Map",
    items: [
      { suffix: "/overview", label: "Overview", icon: Gauge, keywords: "dashboard summary counts gaps" },
      { suffix: "", label: "Network map", icon: Network, keywords: "topology canvas" },
      { suffix: "/assets", label: "Assets", icon: Server, keywords: "inventory hosts devices" },
      { suffix: "/segments", label: "Segments", icon: Boxes, keywords: "subnet vlan dmz" },
    ],
  },
  {
    heading: "Collect",
    items: [
      { suffix: "/evidence", label: "Evidence", icon: FileArchive, keywords: "upload import pcap csv nmap" },
      { suffix: "/traffic", label: "Traffic", icon: Activity, keywords: "sessions zeek flows conversations" },
      { suffix: "/sources", label: "Live sources", icon: RadioTower, keywords: "forwarder ingest sysmon token" },
      { suffix: "/discovery", label: "Discovery", icon: Radar, keywords: "scan nmap" },
    ],
  },
  {
    heading: "Review",
    items: [
      { suffix: "/review", label: "Review", icon: ListChecks, keywords: "observations accept reject" },
      { suffix: "/resolution", label: "Resolution", icon: GitMerge, keywords: "merge duplicates entity" },
    ],
  },
  {
    heading: "Analyze",
    items: [
      { suffix: "/baselines", label: "Baselines", icon: SlidersHorizontal, keywords: "deviation drift profile" },
      { suffix: "/detections", label: "Detections", icon: ShieldAlert, keywords: "rules matches lolbin" },
      { suffix: "/rules", label: "Sigma rules", icon: FileCode2, keywords: "sigma yaml custom detection import" },
      { suffix: "/hunting", label: "Hunting", icon: Crosshair, keywords: "rare periodic admin attack coverage" },
      { suffix: "/attack", label: "ATT&CK matrix", icon: LayoutGrid, keywords: "mitre technique tactic coverage heatmap navigator" },
      { suffix: "/hunts", label: "Hunts", icon: NotebookPen, keywords: "notebook" },
      { suffix: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, keywords: "cve kev nvd version patch exposure" },
    ],
  },
  {
    heading: "Investigate",
    items: [
      { suffix: "/findings", label: "Findings", icon: FileWarning, keywords: "conclusion incident report review confirm" },
      { suffix: "/hypotheses", label: "Hypotheses", icon: Lightbulb, keywords: "theory idea test" },
      { suffix: "/indicators", label: "Indicators", icon: Fingerprint, keywords: "ioc hash domain ip threat intel" },
      { suffix: "/identity", label: "Identities", icon: IdCard, keywords: "accounts users kerberos bloodhound admin access" },
      { suffix: "/reports", label: "Reports", icon: FileText, keywords: "pdf markdown stix export executive technical print" },
      { suffix: "/graph", label: "Graph", icon: Waypoints, keywords: "pivot path neighbours account process investigation" },
    ],
  },
  {
    heading: "Workspace",
    items: [
      { suffix: "/members", label: "Members", icon: Users, keywords: "people roles" },
      { suffix: "/ai", label: "AI", icon: Bot, keywords: "model explain" },
      { suffix: "/audit", label: "Audit log", icon: ScrollText, keywords: "history events" },
    ],
  },
];

export function isActive(pathname: string, base: string, suffix: string): boolean {
  return suffix ? pathname === base + suffix || pathname.startsWith(`${base}${suffix}/`) : pathname === base;
}
