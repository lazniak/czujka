// CVSS v3.0 / v3.1 base score calculator (FIRST specification, section 7 and Appendix A).
// v4.0 vectors are stored as published; their score is not computed here.

import type { Severity } from "../core/types.ts";

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
const BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;
const OTHER = new Set(["E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"]);

export interface Cvss3 {
  version: "3.0" | "3.1";
  score: number;
  severity: Severity;
}

/** Parses and scores a CVSS 3.x vector. Null when the vector is not a valid 3.x base vector. */
export function cvss3(vector: string): Cvss3 | null {
  const m = /^CVSS:(3\.[01])\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const version = m[1] as "3.0" | "3.1";
  const metrics = new Map<string, string>();
  for (const part of m[2]!.split("/")) {
    const [k, v, extra] = part.split(":");
    if (!k || !v || extra !== undefined) return null;
    if (metrics.has(k)) return null;
    if (!(BASE as readonly string[]).includes(k) && !OTHER.has(k)) return null;
    metrics.set(k, v);
  }
  const g = (k: string) => metrics.get(k) ?? "";
  const scope = g("S");
  if (scope !== "U" && scope !== "C") return null;
  const av = AV[g("AV")];
  const ac = AC[g("AC")];
  const pr = (scope === "C" ? PR_C : PR_U)[g("PR")];
  const ui = UI[g("UI")];
  const c = CIA[g("C")];
  const i = CIA[g("I")];
  const a = CIA[g("A")];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  const up = version === "3.1" ? roundUp31 : roundUp30;
  let score: number;
  if (impact <= 0) score = 0;
  else if (scope === "U") score = up(Math.min(impact + exploitability, 10));
  else score = up(Math.min(1.08 * (impact + exploitability), 10));
  return { version, score, severity: severityFromScore(score) };
}

/** CVSS 3.1 Appendix A: avoids floating point artefacts such as 4.000002 -> 4.1. */
export function roundUp31(x: number): number {
  const n = Math.round(x * 100000);
  if (n % 10000 === 0) return n / 100000;
  return (Math.floor(n / 10000) + 1) / 10;
}

function roundUp30(x: number): number {
  return Math.ceil(x * 10) / 10;
}

/** Qualitative rating scale (CVSS 3.x and 4.0 share it). 0.0 "None" maps to "low". */
export function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score >= 0) return "low";
  return "unknown";
}
