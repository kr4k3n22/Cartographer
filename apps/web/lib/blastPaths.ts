/**
 * Lateral movement paths through a blast radius (ADR 0035): types and pure helpers, so they can
 * be tested without the browser.
 */
import type { AiRequest } from "@/lib/api";
import type { BlastAsset, BlastEdge, BlastKind } from "@/lib/blast";

export type PathConfidence = "low" | "moderate" | "high";
export type TechniqueRole = "precondition" | "primary" | "follow_on";

export type BlastTechnique = {
  id: string;
  name: string;
  tactic: string;
  role: TechniqueRole;
  why: string;
  check: string;
};

export type BlastSign = {
  technique: string;
  detail: string;
  count: number;
  first_seen: string;
  last_seen: string;
  evidence_ids: string[];
};

export type BlastDetection = {
  on: "source" | "target";
  rule: string;
  title: string;
  techniques: string[];
  count: number;
  last_seen: string;
  evidence_ids: string[];
};

export type BlastStep = {
  source: string;
  target: string;
  source_name: string;
  target_name: string;
  edges: BlastEdge[];
  techniques: BlastTechnique[];
  signs: BlastSign[];
  detections: BlastDetection[];
  confidence: PathConfidence;
  reasons: string[];
};

export type BlastPath = {
  key: string;
  target: string;
  target_name: string;
  target_criticality: string;
  confidence: PathConfidence;
  reasons: string[];
  techniques: string[];
  steps: BlastStep[];
};

export type BlastPaths = {
  seeds: string[];
  depth: number;
  start: string;
  end: string;
  assets: BlastAsset[];
  paths: BlastPath[];
  notes: string[];
};

export type BlastAiTechnique = {
  step: number;
  technique: string;
  name: string;
  facts: string[];
  reason: string;
  from_playbook: boolean;
};

export type BlastAiPath = {
  likelihood: PathConfidence;
  reason: string;
  facts: string[];
  techniques: BlastAiTechnique[];
  checks: string[];
};

export type BlastAiResult = {
  paths: Record<string, BlastAiPath>;
  summary: { text: string; facts: string[] } | null;
  discarded: { item: string; reason: string }[];
  problem: string;
};

export type BlastReview = {
  path_key: string;
  state: "accepted" | "rejected";
  adversary_path_id: string | null;
  note: string;
  reviewed_by_name: string;
  reviewed_at: string;
};

export type BlastFact = { id: string; text: string; paths: string[] };

export type BlastAssessment = {
  id: string;
  seeds: string[];
  depth: number;
  days: number;
  kinds: BlastKind[];
  start: string;
  end: string;
  assets: BlastAsset[];
  paths: BlastPath[];
  notes: string[];
  facts: BlastFact[];
  request: AiRequest | null;
  ai: BlastAiResult | null;
  reviews: BlastReview[];
  created_by_name: string;
  created_at: string;
};

export type BlastAssessmentSummary = {
  id: string;
  seeds: string[];
  seed_names: string[];
  depth: number;
  days: number;
  path_count: number;
  ai_status: string;
  accepted: number;
  rejected: number;
  created_by_name: string;
  created_at: string;
};

export const ROLE_TEXT: Record<TechniqueRole, string> = {
  precondition: "Needed first",
  primary: "The move",
  follow_on: "Often follows",
};

export const CONFIDENCE_TONE: Record<PathConfidence, string> = {
  high: "critical",
  moderate: "high",
  low: "",
};

/** A step's techniques grouped by role, in the order an attacker would need them. */
export function byRole(techniques: BlastTechnique[]): [TechniqueRole, BlastTechnique[]][] {
  const order: TechniqueRole[] = ["precondition", "primary", "follow_on"];
  return order
    .map((r): [TechniqueRole, BlastTechnique[]] => [r, techniques.filter((t) => t.role === r)])
    .filter(([, list]) => list.length > 0);
}

/** The AI's techniques for one step (numbered from 1). */
export function aiStep(ai: BlastAiPath | undefined, step: number): BlastAiTechnique[] {
  return (ai?.techniques ?? []).filter((t) => t.step === step);
}

/** The review of a path, if any. */
export function reviewOf(a: Pick<BlastAssessment, "reviews">, key: string): BlastReview | undefined {
  return a.reviews.find((r) => r.path_key === key);
}

/** Facts by id, for showing what a citation points to. */
export function factIndex(facts: BlastFact[]): Map<string, string> {
  return new Map(facts.map((f) => [f.id, f.text]));
}

/** Short text for a summary row: the start and the end of the path. */
export function pathLabel(p: BlastPath): string {
  const first = p.steps[0];
  return first ? `${first.source_name} → ${p.target_name}` : p.target_name;
}
