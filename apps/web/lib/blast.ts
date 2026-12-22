/**
 * Blast radius and "explain this selection" helpers. Pure functions only, so they can be tested
 * without the browser.
 */

export type BlastKind = "admin" | "relationship" | "account" | "directory";
export type BlastBasis = "observed" | "asserted" | "inferred";

export type BlastAsset = {
  id: string;
  name: string;
  asset_type: string;
  criticality: string;
  assessment_state: string;
  hop: number;
};

export type BlastEdge = {
  source: string;
  target: string;
  hop: number;
  kind: BlastKind;
  basis: BlastBasis;
  detail: string;
  technique: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
  evidence_ids: string[];
  relationship_id: string | null;
  account?: string;
  right?: string;
};

export type BlastRadius = {
  seeds: string[];
  depth: number;
  start: string;
  end: string;
  assets: BlastAsset[];
  edges: BlastEdge[];
  notes: string[];
};

export const BLAST_KINDS: { kind: BlastKind; text: string }[] = [
  { kind: "admin", text: "Admin connections" },
  { kind: "relationship", text: "Relationships" },
  { kind: "account", text: "Shared accounts" },
  { kind: "directory", text: "Directory rights" },
];

export type HopTone = "danger" | "warn" | "accent" | "faint";

/** Seeds are hop 0. Everything the radius does not reach is drawn faint. */
export function hopTone(hop: number | undefined): HopTone {
  if (hop === undefined) return "faint";
  if (hop === 0) return "danger";
  if (hop === 1) return "warn";
  return "accent";
}

/** Asset id to hop, for the map. */
export function hops(r: BlastRadius): Map<string, number> {
  return new Map(r.assets.map((a) => [a.id, a.hop]));
}

/** Reached assets grouped by hop, seeds left out, in hop order. */
export function byHop(r: BlastRadius): [number, BlastAsset[]][] {
  const out = new Map<number, BlastAsset[]>();
  for (const a of r.assets) {
    if (a.hop === 0) continue;
    const list = out.get(a.hop) ?? [];
    list.push(a);
    out.set(a.hop, list);
  }
  return [...out.entries()].sort((x, y) => x[0] - y[0]);
}

/** The edges that first reached an asset, so each row can say how it was reached. */
export function edgesInto(r: BlastRadius, assetId: string): BlastEdge[] {
  return r.edges.filter((e) => e.target === assetId);
}

export type Fact = { id: string; text: string };

/**
 * Reads the numbered facts back out of the data that was sent to the model. The server builds
 * it as one line of instructions and then JSON with a "facts" list.
 */
export function parseFacts(inputText: string): Fact[] {
  const start = inputText.indexOf("{");
  if (start < 0) return [];
  try {
    const data: unknown = JSON.parse(inputText.slice(start));
    if (!data || typeof data !== "object" || !("facts" in data)) return [];
    const facts = (data as { facts: unknown }).facts;
    if (!Array.isArray(facts)) return [];
    return facts.flatMap((f: unknown) => {
      if (!f || typeof f !== "object") return [];
      const { id, text } = f as { id?: unknown; text?: unknown };
      return typeof id === "string" && typeof text === "string" ? [{ id, text }] : [];
    });
  } catch {
    return [];
  }
}

export type Piece = { text: string } | { cite: string; known: boolean };

/**
 * Splits an answer into plain text and citations such as [F3] or [F3, F7]. A citation to a
 * fact that was not sent is kept and marked unknown, so the reader can see the model made it up.
 */
export function splitCitations(answer: string, known: Set<string>): Piece[] {
  const out: Piece[] = [];
  const re = /\[(F\d+(?:\s*,\s*F\d+)*)\]/g;
  let last = 0;
  for (let m = re.exec(answer); m; m = re.exec(answer)) {
    if (m.index > last) out.push({ text: answer.slice(last, m.index) });
    for (const id of (m[1] ?? "").split(",").map((s) => s.trim())) {
      out.push({ cite: id, known: known.has(id) });
    }
    last = m.index + m[0].length;
  }
  if (last < answer.length) out.push({ text: answer.slice(last) });
  return out;
}

/** Fact ids the answer cites that were never sent. */
export function unknownCitations(pieces: Piece[]): string[] {
  return [...new Set(pieces.flatMap((p) => ("cite" in p && !p.known ? [p.cite] : [])))];
}
