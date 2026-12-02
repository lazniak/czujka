// Remediation class (ARCHITEKTURA §5.4). Pure function, covered by a table test.

import type { Confidence, Criticality, Exposure, FindingKind, Priority, Severity } from "../core/types.ts";
import { PRIORITY_DAYS } from "../core/types.ts";
import { DAY_MS } from "./util.ts";

export interface PriorityInput {
  kind: FindingKind;
  severity: Severity;
  kev: boolean;
  epss: number | null;
  exposure: Exposure;
  criticality: Criticality;
  /** Component is a dev-only dependency. */
  dev: boolean;
  /** Guidelines.relaxDevDependencies (default true). */
  relaxDev: boolean;
  confidence: Confidence;
  /** For kind "eol": past end of support, or ending within 90 days. */
  eolStatus?: "eol" | "eol_soon" | null;
}

export interface PriorityResult {
  priority: Priority;
  /** Class before corrections. */
  base: Priority;
  reasons: string[];
}

const ORDER: Priority[] = ["P1", "P2", "P3", "P4"];
const up = (p: Priority): Priority => ORDER[Math.max(0, ORDER.indexOf(p) - 1)]!;
const down = (p: Priority): Priority => ORDER[Math.min(3, ORDER.indexOf(p) + 1)]!;

function baseClass(i: PriorityInput): { p: Priority; reasons: string[] } {
  const internet = i.exposure === "internet";
  const epss = i.epss ?? 0;
  const sev = i.severity;

  if (i.kind === "malicious") return { p: "P1", reasons: ["malicious"] };

  if (i.kind === "eol") {
    if (i.eolStatus === "eol") return internet ? { p: "P2", reasons: ["eol", "exposure:internet"] } : { p: "P3", reasons: ["eol"] };
    return { p: "P4", reasons: [i.eolStatus === "eol_soon" ? "eol_soon" : "eol"] };
  }

  if (i.kind === "config") {
    // Config rules: "critical" weight is P2 (a leaked key or a takeover path is not a 60-day matter), "high" is P3, the rest P4.
    if (sev === "critical") return { p: "P2", reasons: ["config:critical"] };
    if (sev === "high") return { p: "P3", reasons: ["config:high"] };
    return { p: "P4", reasons: [`config:${sev}`] };
  }

  // vulnerability
  if (i.kev) return { p: "P1", reasons: ["kev"] };
  if (epss >= 0.5) return { p: "P1", reasons: ["epss>=0.5"] };
  if (sev === "critical" && internet) return { p: "P1", reasons: ["severity:critical", "exposure:internet"] };
  if (sev === "critical") return { p: "P2", reasons: ["severity:critical"] };
  if (sev === "high" && epss >= 0.1) return { p: "P2", reasons: ["severity:high", "epss>=0.1"] };
  if (sev === "high" && internet) return { p: "P2", reasons: ["severity:high", "exposure:internet"] };
  if (sev === "high") return { p: "P3", reasons: ["severity:high"] };
  if (sev === "medium") return { p: "P3", reasons: ["severity:medium"] };
  return { p: "P4", reasons: [`severity:${sev}`] };
}

/**
 * Lowest class a finding may end at, whatever the corrections say (N-01):
 * - a malicious package is always P1: a dev-only dependency, local exposure, low criticality or an inexact
 *   version ("evilpkg>=1.0", a manifest without a lockfile) never lowers it; a record that covers every version
 *   is malicious in whatever version gets installed;
 * - a vulnerability in KEV (exploited in the wild) with a confirmed match is at least P2.
 */
function floorOf(i: PriorityInput): Priority {
  if (i.kind === "malicious") return "P1";
  if (i.kind === "vulnerability" && i.kev && i.confidence === "confirmed") return "P2";
  return "P4";
}

export function computePriority(input: PriorityInput): PriorityResult {
  const { p: base, reasons } = baseClass(input);
  let p = base;
  const floor = floorOf(input);
  /** A lowering step applies only while it keeps the class at or above the floor. */
  const canLower = (x: Priority) => x !== "P4" && ORDER.indexOf(down(x)) <= ORDER.indexOf(floor);

  // 1. Dev-only dependency: one class lower (not for malicious packages, not below the floor).
  if (input.dev && input.relaxDev && input.kind !== "malicious" && canLower(p)) {
    p = down(p);
    reasons.push("dev-relaxed");
  }
  // 2. High criticality: one class higher, never above P1.
  if (input.criticality === "high" && p !== "P1") {
    p = up(p);
    reasons.push("criticality:high");
  }
  // 3. Local exposure: P2 and below one class lower; P1 stays; never below the floor.
  if (input.exposure === "local" && p !== "P1" && canLower(p)) {
    p = down(p);
    reasons.push("exposure:local");
  }
  // 4. Needs review: at most P2. Never for a malicious package (N-01): an unknown version of a package that is
  // malicious in every version is not "maybe".
  if (input.confidence === "needs_review" && p === "P1" && input.kind !== "malicious") {
    p = "P2";
    reasons.push("needs_review");
  }
  // the floor holds whatever the steps above did (defensive: a future step must not undo it)
  if (ORDER.indexOf(p) > ORDER.indexOf(floor)) p = floor;
  return { priority: p, base, reasons };
}

/** Deadline from the class, counted from firstSeen. Null for P4. */
export function dueAt(priority: Priority, firstSeen: number): number | null {
  const d = PRIORITY_DAYS[priority];
  return d == null ? null : firstSeen + d * DAY_MS;
}
