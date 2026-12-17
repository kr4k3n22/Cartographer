/** Sigma rules written by analysts (ADR 0025): API types and small pure helpers. */

export interface SigmaCheck {
  title: string;
  rule_uid: string;
  description: string;
  author: string;
  sigma_status: string;
  sigma_level: string;
  level: "low" | "medium" | "high";
  category: string;
  record_kind: string;
  techniques: string[];
  tags: string[];
  references: string[];
  falsepositives: string[];
  fields: string[];
  notes: string[];
}

export interface SigmaSample {
  ts: string;
  computer: string;
  image: string;
  command_line: string;
  parent_image: string;
  user_name: string;
  summary: string;
  evidence_id: string | null;
  record_id: string | null;
}

export interface SigmaTestResult {
  check: SigmaCheck;
  start: string;
  end: string;
  records: number;
  matches: number;
  limited: boolean;
  sample: SigmaSample[];
}

export interface SigmaRule {
  id: string;
  detection_rule: string;
  title: string;
  rule_uid: string;
  description: string;
  author: string;
  sigma_status: string;
  sigma_level: string;
  level: "low" | "medium" | "high";
  category: string;
  techniques: string[];
  enabled: boolean;
  source: string;
  sha256: string;
  error: string;
  created_at: string;
  created_by_name: string;
  updated_at: string | null;
  updated_by_name: string;
  version: number;
}

/** What each supported Sigma category reads in Cartographer. */
export const CATEGORY_TEXT: Record<string, string> = {
  process_creation: "Sysmon event 1, process starts",
  network_connection: "Sysmon event 3, network connections",
  process_access: "Sysmon event 10, process access",
  file_event: "Sysmon event 11, credential-store files only",
  registry_set: "Sysmon event 13, watched registry keys only",
  registry_event: "Sysmon event 13, watched registry keys only",
  dns_query: "Sysmon event 22, DNS queries",
};

export function categoryText(category: string): string {
  return CATEGORY_TEXT[category] ?? category;
}

/** The editor holds unsaved changes when its text differs from the saved rule. */
export function isDirty(saved: SigmaRule | null, draft: string): boolean {
  if (!saved) return draft.trim().length > 0;
  return saved.source !== draft;
}

/** Sorts rules: ones that cannot run first, then enabled, then by title. */
export function sortRules(rules: SigmaRule[]): SigmaRule[] {
  return [...rules].sort(
    (a, b) =>
      Number(!a.error) - Number(!b.error) ||
      Number(b.enabled) - Number(a.enabled) ||
      a.title.localeCompare(b.title),
  );
}

export const MAX_SOURCE_BYTES = 64 * 1024;

/** Refuses a file before reading it when it cannot be a single rule. */
export function fileProblem(name: string, size: number): string {
  if (!/\.(ya?ml)$/i.test(name)) return "Choose a .yml or .yaml file.";
  if (size > MAX_SOURCE_BYTES) return "A rule can be at most 64 KiB.";
  return "";
}
