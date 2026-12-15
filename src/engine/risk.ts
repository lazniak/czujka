// Accepted risk by an agent (N-04). Only a person loosens the gate: through MCP an agent may record a risk the user
// accepted, but never a malicious package, never a P1, never a whole configuration rule, at most a few a day,
// with a real reason, and every one of them raises a notification.

import { CzujkaError } from "../core/types.ts";
import type { RiskVia } from "../core/contracts.ts";

export type { RiskVia };

/** Acceptances through MCP per project in AGENT_ACCEPT_WINDOW_MS. */
export const AGENT_ACCEPT_LIMIT = 5;
export const AGENT_ACCEPT_WINDOW_MS = 24 * 3_600_000;
/** Minimum reason length (after trimming) for an acceptance through MCP. */
export const AGENT_REASON_MIN = 20;
/** Setting that keeps the acceptance times per project (not the audit log: it is pruned by row count). */
export const AGENT_ACCEPTS_KEY = "risk.agentAccepts";
/** Notification code for every acceptance through MCP. */
export const AGENT_ACCEPT_NOTIFICATION = "risk.accepted_by_agent";

/** Actors of the MCP server are "mcp:<client>". */
export function isAgentActor(actor: unknown): boolean {
  return typeof actor === "string" && /^mcp(?::|$)/i.test(actor.trim());
}

/** The stricter of the declared channel and the actor: an "mcp:" actor is always "mcp". */
export function viaOf(actor: string, via?: RiskVia): RiskVia {
  if (via === "mcp" || isAgentActor(actor)) return "mcp";
  if (via === "panel" || via === "cli") return via;
  return actor === "panel" ? "panel" : "cli";
}

/**
 * Shape of an advisory id or alias: an upper-case-ish prefix, a dash, a body (GHSA-…, CVE-…, MAL-…, PYSEC-…,
 * RUSTSEC-…, GO-…, OSV-…). Configuration rule ids ("docker.user_root") and end-of-life refs ("eol:nodejs:18") do not
 * have it: for an agent they are "a whole rule", which only a person may switch off.
 */
export function isAdvisoryRef(id: string): boolean {
  return /^[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9._:-]{0,180}$/.test(id.trim()) && !/^eol:/i.test(id.trim());
}

/**
 * Invisible characters: format characters (zero-width, bidi marks, soft hyphen, tags), controls other than tab and
 * line ends, variation selectors, Hangul fillers and the combining grapheme joiner.
 */
const INVISIBLE = /[\p{Cf}\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u034F\u115F\u1160\u3164\uFFA0\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/u;

/** Smallest period of s (KMP prefix function): s is a repetition of its first p characters, maybe cut short. */
function smallestPeriod(s: string): number {
  const n = s.length;
  if (n === 0) return 0;
  const pi = new Array<number>(n).fill(0);
  for (let i = 1; i < n; i++) {
    let k = pi[i - 1]!;
    while (k > 0 && s[i] !== s[k]) k = pi[k - 1]!;
    if (s[i] === s[k]) k++;
    pi[i] = k;
  }
  return n - pi[n - 1]!;
}

/** Least distinct words, distinct words of three or more letters or digits, and distinct letters or digits in a reason. */
export const AGENT_REASON_MIN_WORDS = 3;
export const AGENT_REASON_MIN_LONG_WORDS = 2;
export const AGENT_REASON_MIN_CHARS = 6;

/**
 * A reason an agent may store (N-04, U-29): a sentence, not padding. No invisible characters (they pad the length
 * without being read: zero-width, bidi, variation selectors); at least AGENT_REASON_MIN characters, at least AGENT_REASON_MIN_WORDS distinct words of which AGENT_REASON_MIN_LONG_WORDS
 * have three or more letters or digits, at least AGENT_REASON_MIN_CHARS distinct letters or digits, and its words
 * are not one short pattern repeated ("a b a b a b a b a b a", "abc def abc def abc def", "xxxxxxxxxxxxxxxxxxxxxx").
 */
export function checkAgentReason(reason: unknown): string {
  const r = typeof reason === "string" ? reason.trim() : "";
  const fail = (): never => {
    throw new CzujkaError("risk.reason_too_short", 400, { field: "reason", min: AGENT_REASON_MIN });
  };
  if (r.length < AGENT_REASON_MIN) fail();
  // invisible characters pad the length without being read: never part of what the user said
  if (INVISIBLE.test(r)) fail();
  const lower = r.toLowerCase();
  const chars = new Set(lower.replace(/[^\p{L}\p{N}]+/gu, ""));
  if (chars.size < AGENT_REASON_MIN_CHARS) fail();
  const words = lower.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const distinct = new Set(words);
  if (distinct.size < AGENT_REASON_MIN_WORDS) fail();
  if ([...distinct].filter((w) => [...w].length >= 3).length < AGENT_REASON_MIN_LONG_WORDS) fail();
  // one pattern repeated: the word sequence (or the letters without spaces) has a period of at most half its length
  const seq = words.join(" ");
  if (smallestPeriod(seq) * 2 <= seq.length) fail();
  const flat = words.join("");
  if (smallestPeriod(flat) * 2 <= flat.length) fail();
  return r;
}

export function needsHuman(why: "malicious" | "P1" | "rule" | "new_project", id: string | null): CzujkaError {
  return new CzujkaError("risk.needs_human", 403, { reason: why, ...(id ? { id: id.slice(0, 200) } : {}) });
}
