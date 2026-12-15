// Input validation for projects, guidelines and accepted risks. Errors are CzujkaError codes with the field path.

import { LIMITS } from "../core/config.ts";
import { resolveEcosystem } from "../core/ecosystems.ts";
import type { ProjectInput } from "../core/contracts.ts";
import { CzujkaError, type Criticality, type Exposure, type Guidelines, type IgnoreRule, type ProjectKind } from "../core/types.ts";
import { REVIEWED } from "./review.ts";
import { addDays, isIsoDate, isPriority, isSeverity } from "./util.ts";

const fail = (code: string, field: string, extra: Record<string, unknown> = {}): never => {
  throw new CzujkaError(code, 400, { field, ...extra });
};

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function onlyKeys(obj: Record<string, unknown>, allowed: readonly string[], prefix: string): void {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) fail("validation.unknown_field", prefix ? `${prefix}.${k}` : k);
}

function str(v: unknown, field: string, max: number, opts: { min?: number } = {}): string {
  if (typeof v !== "string") return fail("validation.type", field, { expected: "string" });
  const s = v.trim();
  if (s.length < (opts.min ?? 0)) fail("validation.required", field);
  if (s.length > max) fail("validation.too_long", field, { max });
  // control characters are never legitimate in these fields
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s)) fail("validation.invalid", field);
  return s;
}

function strList(v: unknown, field: string, maxItems: number, maxLen: number): string[] {
  if (!Array.isArray(v)) return fail("validation.type", field, { expected: "array" });
  if (v.length > maxItems) fail("validation.too_many", field, { max: maxItems });
  return [...new Set(v.map((x, i) => str(x, `${field}[${i}]`, maxLen, { min: 1 })))];
}

function oneOf<T extends string>(v: unknown, field: string, values: readonly T[]): T {
  if (typeof v !== "string" || !values.includes(v as T)) fail("validation.enum", field, { allowed: values.join(",") });
  return v as T;
}

export const EXPOSURES: readonly Exposure[] = ["internet", "internal", "local"];
export const CRITICALITIES: readonly Criticality[] = ["high", "normal", "low"];
export const KINDS: readonly ProjectKind[] = ["repo", "system", "ecosystem"];

/**
 * Accepted-risk end date: real date, strictly after today, at most LIMITS.maxIgnoreDays ahead.
 * `today` is the local calendar date (YYYY-MM-DD).
 */
export function validateUntil(v: unknown, field: string, today: string): string {
  if (v === undefined || v === null || v === "") return fail("ignore.until_required", field);
  if (!isIsoDate(v)) return fail("ignore.until_invalid", field);
  if (v <= today) fail("ignore.until_past", field);
  if (v > addDays(today, LIMITS.maxIgnoreDays)) fail("ignore.until_too_far", field, { maxDays: LIMITS.maxIgnoreDays });
  return v;
}

export function validateReason(v: unknown, field: string): string {
  if (v === undefined || v === null || (typeof v === "string" && v.trim() === "")) return fail("ignore.reason_required", field);
  return str(v, field, 1000, { min: 1 });
}

/** "ecosystem/name" -> canonical "Ecosystem/name" (name kept as given; matching normalises). */
function validatePackageRef(v: unknown, field: string): string {
  const s = str(v, field, 300, { min: 3 });
  const i = s.indexOf("/");
  if (i <= 0 || i === s.length - 1) fail("validation.invalid", field, { expected: "ecosystem/name" });
  const eco = resolveEcosystem(s.slice(0, i));
  if (!eco) fail("ecosystem.unknown", field);
  return `${eco!.id}/${s.slice(i + 1)}`;
}

export interface IgnoreInput {
  id: unknown;
  package?: unknown;
  reason: unknown;
  until: unknown;
  createdAt?: unknown;
  createdBy?: unknown;
}

/** Validates one accepted-risk rule. `existing` keeps author and date of unchanged rules (and lets them keep a past date). */
export function validateIgnore(
  raw: unknown,
  field: string,
  ctx: { today: string; now: number; actor: string; existing?: IgnoreRule[] },
): IgnoreRule {
  if (!isObj(raw)) return fail("validation.type", field, { expected: "object" });
  onlyKeys(raw, ["id", "package", "reason", "until", "createdAt", "createdBy"], field);
  const id = str(raw.id, `${field}.id`, 200, { min: 1 });
  const pkg = raw.package === undefined || raw.package === null || raw.package === "" ? undefined : validatePackageRef(raw.package, `${field}.package`);
  const reason = validateReason(raw.reason, `${field}.reason`);
  const same = ctx.existing?.find((r) => r.id.toLowerCase() === id.toLowerCase() && (r.package ?? "") === (pkg ?? "") && r.reason === reason && r.until === raw.until);
  if (same) return { ...same };
  const until = validateUntil(raw.until, `${field}.until`, ctx.today);
  const rule: IgnoreRule = { id, reason, until, createdAt: ctx.now, createdBy: ctx.actor };
  if (pkg) rule.package = pkg;
  return rule;
}

const GUIDELINE_KEYS = ["note", "minSeverity", "relaxDevDependencies", "blockAt", "ecosystems", "exclude", "ignores", "disabledRules", "gateExemptEcosystems", "reviewBy"] as const;

export function validateGuidelines(
  raw: unknown,
  ctx: { today: string; now: number; actor: string; existing?: IgnoreRule[] },
  field = "guidelines",
): Guidelines {
  if (!isObj(raw)) return fail("validation.type", field, { expected: "object" });
  onlyKeys(raw, GUIDELINE_KEYS, field);
  const g: Guidelines = {};
  if (raw.note !== undefined && raw.note !== null) g.note = str(raw.note, `${field}.note`, 2000);
  if (raw.minSeverity !== undefined && raw.minSeverity !== null) {
    if (!isSeverity(raw.minSeverity)) fail("validation.enum", `${field}.minSeverity`);
    g.minSeverity = raw.minSeverity as Guidelines["minSeverity"];
  }
  if (raw.relaxDevDependencies !== undefined && raw.relaxDevDependencies !== null) {
    if (typeof raw.relaxDevDependencies !== "boolean") fail("validation.type", `${field}.relaxDevDependencies`, { expected: "boolean" });
    g.relaxDevDependencies = raw.relaxDevDependencies as boolean;
  }
  if (raw.blockAt !== undefined && raw.blockAt !== null) {
    if (raw.blockAt !== "never" && !isPriority(raw.blockAt)) fail("validation.enum", `${field}.blockAt`);
    g.blockAt = raw.blockAt as Guidelines["blockAt"];
  }
  if (raw.ecosystems !== undefined && raw.ecosystems !== null) {
    const list = strList(raw.ecosystems, `${field}.ecosystems`, 50, 50);
    g.ecosystems = [
      ...new Set(
        list.map((e, i) => {
          const info = resolveEcosystem(e);
          if (!info) fail("ecosystem.unknown", `${field}.ecosystems[${i}]`);
          return info!.id;
        }),
      ),
    ];
  }
  if (raw.exclude !== undefined && raw.exclude !== null) {
    const list = strList(raw.exclude, `${field}.exclude`, 200, 300);
    list.forEach((p, i) => {
      // relative globs only: no absolute paths, no drive letters, no parent traversal
      if (/^([a-zA-Z]:|[\\/])/.test(p) || /(^|[\\/])\.\.([\\/]|$)/.test(p)) fail("validation.invalid", `${field}.exclude[${i}]`, { expected: "relative_glob" });
    });
    g.exclude = list;
  }
  if (raw.disabledRules !== undefined && raw.disabledRules !== null) {
    const list = strList(raw.disabledRules, `${field}.disabledRules`, 500, 100);
    list.forEach((r, i) => {
      if (!/^[a-z0-9][a-z0-9._-]*$/i.test(r)) fail("validation.invalid", `${field}.disabledRules[${i}]`);
    });
    g.disabledRules = list;
  }
  if (raw.gateExemptEcosystems !== undefined && raw.gateExemptEcosystems !== null) {
    const list = strList(raw.gateExemptEcosystems, `${field}.gateExemptEcosystems`, 50, 64);
    list.forEach((e, i) => {
      if (!/^[A-Za-z0-9][A-Za-z0-9 ._:-]*$/.test(e)) fail("validation.invalid", `${field}.gateExemptEcosystems[${i}]`);
    });
    // known ecosystems under their canonical id, unknown ones (the reason this field exists) as written
    g.gateExemptEcosystems = [...new Set(list.map((e) => resolveEcosystem(e)?.id ?? e))];
  }
  if (raw.reviewBy !== undefined && raw.reviewBy !== null) {
    // Shape only: whether a date may be set (a person, after today, at most 180 days; an agent never later) is
    // decided against the stored guidelines (review.ts withReviewDates).
    if (!isObj(raw.reviewBy)) fail("validation.type", `${field}.reviewBy`, { expected: "object" });
    const rb = raw.reviewBy as Record<string, unknown>;
    onlyKeys(rb, REVIEWED, `${field}.reviewBy`);
    const out: NonNullable<Guidelines["reviewBy"]> = {};
    for (const k of REVIEWED) {
      const v = rb[k];
      if (v === undefined || v === null || v === "") continue;
      if (!isIsoDate(v)) fail("review.until_invalid", `${field}.reviewBy.${k}`);
      out[k] = v as string;
    }
    if (Object.keys(out).length) g.reviewBy = out;
  }
  if (raw.ignores !== undefined && raw.ignores !== null) {
    if (!Array.isArray(raw.ignores)) fail("validation.type", `${field}.ignores`, { expected: "array" });
    const arr = raw.ignores as unknown[];
    if (arr.length > 500) fail("validation.too_many", `${field}.ignores`, { max: 500 });
    const rules = arr.map((r, i) => validateIgnore(r, `${field}.ignores[${i}]`, ctx));
    // one rule per (id, package): the later one wins
    const byKey = new Map<string, IgnoreRule>();
    for (const r of rules) byKey.set(`${r.id.toLowerCase()}\u0000${r.package ?? ""}`, r);
    g.ignores = [...byKey.values()];
  }
  return g;
}

export interface ValidProjectInput {
  path?: string | null;
  name?: string;
  kind?: ProjectKind;
  exposure?: Exposure;
  criticality?: Criticality;
  guidelines?: Guidelines;
}

export function validateProjectInput(raw: unknown, ctx: { today: string; now: number; actor: string; existing?: IgnoreRule[] }): ValidProjectInput {
  if (!isObj(raw)) return fail("validation.type", "", { expected: "object" });
  onlyKeys(raw, ["path", "name", "kind", "exposure", "criticality", "guidelines"], "");
  const out: ValidProjectInput = {};
  const r = raw as ProjectInput & Record<string, unknown>;
  if (r.path !== undefined) out.path = r.path === null ? null : str(r.path, "path", 4096, { min: 1 });
  if (r.name !== undefined) out.name = str(r.name, "name", 200, { min: 1 });
  if (r.kind !== undefined) out.kind = oneOf(r.kind, "kind", KINDS);
  if (r.exposure !== undefined) out.exposure = oneOf(r.exposure, "exposure", EXPOSURES);
  if (r.criticality !== undefined) out.criticality = oneOf(r.criticality, "criticality", CRITICALITIES);
  if (r.guidelines !== undefined) out.guidelines = validateGuidelines(r.guidelines, ctx);
  return out;
}
