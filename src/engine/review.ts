// Review dates of the settings that loosen the commit gate (Guidelines.reviewBy).
// blockAt "never", minSeverity, exclude, disabledRules and gateExemptEcosystems each loosen the gate. None of them is
// for ever: each carries a review date, at most LIMITS.maxIgnoreDays ahead, set by a person. After that date the
// setting is read as if it were not there (fail closed) until a person renews or removes it. An agent never moves a
// date later and never adds one to a setting that had none.

import { LIMITS } from "../core/config.ts";
import { CzujkaError, type Guidelines, type ReviewedSetting } from "../core/types.ts";
import { addDays, isIsoDate } from "./util.ts";

/** Every setting with a review date, in the order the panel lists them. */
export const REVIEWED: readonly ReviewedSetting[] = ["blockAt", "minSeverity", "exclude", "disabledRules", "gateExemptEcosystems"];

/** Event and notification code raised once per setting and date when a review date passes. */
export const REVIEW_EXPIRED = "guidelines.review_expired";

/** True when the value of key in g loosens the gate (and so needs a review date). */
export function loosens(g: Guidelines | null | undefined, key: ReviewedSetting): boolean {
  if (!g) return false;
  switch (key) {
    case "blockAt":
      return g.blockAt === "never";
    case "minSeverity":
      return typeof g.minSeverity === "string" && g.minSeverity !== "unknown";
    default: {
      const v = g[key];
      return Array.isArray(v) && v.length > 0;
    }
  }
}

/** Review date of key, or null when there is none (a malformed stored value counts as none). */
export function reviewDate(g: Guidelines | null | undefined, key: ReviewedSetting): string | null {
  const v = g?.reviewBy?.[key];
  return isIsoDate(v) ? v : null;
}

/** A review date has passed (today is after it). No date = passed: a loosening without a date is never trusted. */
export function reviewExpired(date: string | null, today: string): boolean {
  return date === null || date < today;
}

export interface ReviewItem {
  key: ReviewedSetting;
  until: string | null;
  expired: boolean;
}

/** The loosening settings of g with their review dates. */
export function reviewItems(g: Guidelines | null | undefined, today: string): ReviewItem[] {
  const out: ReviewItem[] = [];
  for (const key of REVIEWED) {
    if (!loosens(g, key)) continue;
    const until = reviewDate(g, key);
    out.push({ key, until, expired: reviewExpired(until, today) });
  }
  return out;
}

/**
 * The guidelines the gate obeys today: every loosening setting whose review date passed is dropped (blockAt back to
 * the default P1, no minSeverity, no exclude, disabledRules or exemptions). Everything else is kept as stored.
 */
export function effectiveGuidelines(g: Guidelines | null | undefined, today: string): Guidelines {
  const out: Guidelines = { ...(g ?? {}) };
  for (const it of reviewItems(g, today)) {
    if (!it.expired) continue;
    delete out[it.key];
  }
  return out;
}

/** Keys of g whose loosening is expired today (the scan or gate does not use them). */
export function expiredKeys(g: Guidelines | null | undefined, today: string): ReviewedSetting[] {
  return reviewItems(g, today)
    .filter((i) => i.expired)
    .map((i) => i.key);
}

/**
 * Review dates of the guidelines about to be stored. prev: the stored guidelines (null for a new project). human:
 * the change comes from a person (panel, REST, CLI); otherwise from an agent (MCP).
 *
 * A person: a date given and equal to the stored one is kept as it is (even when it passed: saving another field
 * does not need a renewal); a new date must be a real date after today and at most LIMITS.maxIgnoreDays ahead
 * (review.until_invalid, review.until_past, review.until_too_far, 400). A loosening setting without a date keeps the
 * stored date, or gets today + LIMITS.defaultReviewDays when it had none.
 *
 * An agent: a date is never later than the stored one; with no stored date the agent's own date is kept only when it
 * is valid (a project an agent registers inside a person's project takes that project's dates), else none, which
 * reads as expired. Dates of settings that do not loosen the gate are dropped.
 */
export function withReviewDates(prev: Guidelines | null, next: Guidelines, ctx: { today: string; human: boolean }): Guidelines {
  const given = next.reviewBy ?? {};
  const out: Partial<Record<ReviewedSetting, string>> = {};
  const max = addDays(ctx.today, LIMITS.maxIgnoreDays);
  for (const key of REVIEWED) {
    if (!loosens(next, key)) continue;
    const field = `guidelines.reviewBy.${key}`;
    const stored = loosens(prev, key) ? reviewDate(prev, key) : null;
    const raw = given[key];
    if (ctx.human) {
      if (raw !== undefined && raw !== null && raw !== "") {
        if (!isIsoDate(raw)) throw new CzujkaError("review.until_invalid", 400, { field });
        if (raw !== stored) {
          if (raw <= ctx.today) throw new CzujkaError("review.until_past", 400, { field });
          if (raw > max) throw new CzujkaError("review.until_too_far", 400, { field, maxDays: LIMITS.maxIgnoreDays });
        }
        out[key] = raw;
      } else out[key] = stored ?? addDays(ctx.today, LIMITS.defaultReviewDays);
      continue;
    }
    const own = isIsoDate(raw) && raw <= max ? raw : null;
    const date = stored !== null && own !== null ? (own < stored ? own : stored) : (stored ?? own);
    if (date !== null) out[key] = date;
  }
  const g: Guidelines = { ...next };
  if (Object.keys(out).length) g.reviewBy = out;
  else delete g.reviewBy;
  return g;
}

/**
 * Migration (once per database): every loosening setting stored without a review date gets
 * today + LIMITS.defaultReviewDays, so settings from before review dates keep working for that long. Returns null when
 * nothing needed a date.
 */
export function migrateReviewDates(g: Guidelines, today: string): Guidelines | null {
  const out: Partial<Record<ReviewedSetting, string>> = { ...(g.reviewBy ?? {}) };
  let changed = false;
  for (const key of REVIEWED) {
    if (!loosens(g, key) || reviewDate(g, key) !== null) continue;
    out[key] = addDays(today, LIMITS.defaultReviewDays);
    changed = true;
  }
  return changed ? { ...g, reviewBy: out } : null;
}
