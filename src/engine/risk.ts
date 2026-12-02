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
 * A reason an agent may store: at least AGENT_REASON_MIN characters after trimming, not one character or one word
 * repeated ("xxxxxxxxxxxxxxxxxxxxxx", "ok ok ok ok ok ok ok").
 */
export function checkAgentReason(reason: unknown): string {
  const r = typeof reason === "string" ? reason.trim() : "";
  const fail = (): never => {
    throw new CzujkaError("risk.reason_too_short", 400, { field: "reason", min: AGENT_REASON_MIN });
  };
  if (r.length < AGENT_REASON_MIN) fail();
  const chars = new Set(r.toLowerCase().replace(/[\s\p{P}\p{S}]+/gu, ""));
  if (chars.size <= 1) fail();
  const words = new Set(
    r
      .toLowerCase()
      .split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean),
  );
  if (words.size <= 1) fail();
  return r;
}

export function needsHuman(why: "malicious" | "P1" | "rule" | "new_project", id: string | null): CzujkaError {
  return new CzujkaError("risk.needs_human", 403, { reason: why, ...(id ? { id: id.slice(0, 200) } : {}) });
}
