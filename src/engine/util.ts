// Small shared helpers for the engine. No I/O.

import type { Confidence, Priority, Severity } from "../core/types.ts";

export const DAY_MS = 86_400_000;

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "unknown"];
export const PRIORITIES: readonly Priority[] = ["P1", "P2", "P3", "P4"];

/** Lower = more severe. */
export const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
/** Lower = more urgent. */
export const PRIORITY_RANK: Record<Priority, number> = { P1: 0, P2: 1, P3: 2, P4: 3 };

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] <= SEVERITY_RANK[b] ? a : b;
}

export function isSeverity(v: unknown): v is Severity {
  return typeof v === "string" && (SEVERITIES as readonly string[]).includes(v);
}

export function isPriority(v: unknown): v is Priority {
  return typeof v === "string" && (PRIORITIES as readonly string[]).includes(v);
}

export function bestConfidence(a: Confidence, b: Confidence): Confidence {
  return a === "confirmed" || b === "confirmed" ? "confirmed" : "needs_review";
}

export function emptyPriorityCounts(): Record<Priority, number> {
  return { P1: 0, P2: 0, P3: 0, P4: 0 };
}

const B32 = "abcdefghijklmnopqrstuvwxyz234567";

/** "prj_" + 12 base32 chars from a CSPRNG. */
export function newProjectId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  let s = "prj_";
  for (const b of bytes) s += B32[b & 31];
  return s;
}

/** Local calendar date YYYY-MM-DD for a timestamp. */
export function localDate(ms: number): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** True for a real calendar date in YYYY-MM-DD. */
export function isIsoDate(s: unknown): s is string {
  if (typeof s !== "string") return false;
  const m = DATE_RE.exec(s);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

/** Whole days from date a to date b (both YYYY-MM-DD). */
export function daysBetween(a: string, b: string): number {
  return Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / DAY_MS);
}

/** Date + n days, YYYY-MM-DD. */
export function addDays(date: string, n: number): string {
  return new Date(Date.parse(date + "T00:00:00Z") + n * DAY_MS).toISOString().slice(0, 10);
}

/** YYYY-MM-DD -> ms at 00:00 UTC (start) or 23:59:59.999 UTC (end). */
export function dateToMs(date: string, end = false): number {
  return Date.parse(date + "T00:00:00Z") + (end ? DAY_MS - 1 : 0);
}

/** Escapes a value for LIKE ... ESCAPE '\'. */
export function likeContains(s: string): string {
  return "%" + s.replace(/[\\%_]/g, (c) => "\\" + c) + "%";
}

/** Only https: URLs survive; anything else (javascript:, http:, garbage) is dropped. */
export function safeHttps(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && u.hostname ? u.toString() : null;
  } catch {
    return null;
  }
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

export function clampLimit(limit: unknown, def = 50, max = 200): number {
  const n = typeof limit === "number" && Number.isFinite(limit) ? Math.floor(limit) : def;
  return Math.max(1, Math.min(max, n));
}

export function clampOffset(offset: unknown): number {
  const n = typeof offset === "number" && Number.isFinite(offset) ? Math.floor(offset) : 0;
  return Math.max(0, n);
}

/** CVE ids in a list of ids/aliases, upper case, unique. */
export function cveIds(ids: Iterable<string>): string[] {
  const out = new Set<string>();
  for (const id of ids) if (/^CVE-\d{4}-\d+$/i.test(id)) out.add(id.toUpperCase());
  return [...out];
}

/** Preferred display id of a group of equivalent ids: GHSA, then CVE, then the smallest other. */
export function preferredId(ids: Iterable<string>): string {
  const list = [...ids].sort();
  return list.find((i) => /^GHSA-/i.test(i)) ?? list.find((i) => /^CVE-/i.test(i)) ?? list[0] ?? "";
}

/** Case variants an id may be stored under (CVE upper, GHSA prefix upper + body lower). */
export function idVariants(input: string): string[] {
  const s = input.trim();
  const out = new Set<string>([s, s.toUpperCase()]);
  if (/^ghsa-/i.test(s)) out.add("GHSA-" + s.slice(5).toLowerCase());
  return [...out].filter((x) => x.length > 0 && x.length <= 200);
}
