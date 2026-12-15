// Input validation shared by REST and MCP. Errors are codes with data (Z8); the panel and the MCP layer phrase them.

import { DEFAULT_SETTINGS, LIMITS, type Settings } from "../core/config.ts";
import type { ProjectInput } from "../core/contracts.ts";
import { assertLocalPath } from "../core/localpath.ts";
import { CzujkaError, type Criticality, type Exposure, type Guidelines, type IgnoreRule, type Priority, type ProjectKind, type Severity } from "../core/types.ts";

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "unknown"];
export const PRIORITIES: readonly Priority[] = ["P1", "P2", "P3", "P4"];
export const EXPOSURES: readonly Exposure[] = ["internet", "internal", "local"];
export const CRITICALITIES: readonly Criticality[] = ["high", "normal", "low"];
export const PROJECT_KINDS: readonly ProjectKind[] = ["repo", "system", "ecosystem"];

// ---------------------------------------------------------------- JSON bodies (S-14)

const PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export class ProtoKeyError extends Error {
  constructor(public readonly key: string) {
    super("proto_key");
  }
}

/**
 * JSON.parse for every request body (REST and MCP): one place that refuses __proto__, constructor and prototype
 * as keys at any depth, so no later `obj[key] = ...` or spread can touch an object prototype.
 */
export function parseJsonSafe(text: string): unknown {
  return JSON.parse(text, (k, v) => {
    if (PROTO_KEYS.has(k)) throw new ProtoKeyError(k);
    return v;
  });
}

export function invalid(field: string, reason: string): CzujkaError {
  return new CzujkaError("request.invalid", 400, { field, reason });
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function reqObject(v: unknown, field = "body"): Record<string, unknown> {
  if (!isPlainObject(v)) throw invalid(field, "object_expected");
  return v;
}

export function onlyKeys(obj: Record<string, unknown>, allowed: readonly string[], field = "body"): void {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) throw invalid(field === "body" ? k : `${field}.${k}`, "unknown_field");
}

export function optString(obj: Record<string, unknown>, key: string, max: number, min = 0): string | undefined {
  const v = obj[key];
  if (v === undefined) return undefined;
  if (typeof v !== "string") throw invalid(key, "string_expected");
  if (v.length > max) throw invalid(key, "too_long");
  if (v.length < min) throw invalid(key, "too_short");
  if (/[\u0000]/.test(v)) throw invalid(key, "control_char");
  return v;
}

export function reqString(obj: Record<string, unknown>, key: string, max: number, min = 1): string {
  const v = optString(obj, key, max, min);
  if (v === undefined) throw invalid(key, "required");
  return v;
}

export function optBool(obj: Record<string, unknown>, key: string): boolean | undefined {
  const v = obj[key];
  if (v === undefined) return undefined;
  if (typeof v !== "boolean") throw invalid(key, "boolean_expected");
  return v;
}

export function optInt(obj: Record<string, unknown>, key: string, min: number, max: number): number | undefined {
  const v = obj[key];
  if (v === undefined) return undefined;
  if (typeof v !== "number" || !Number.isInteger(v)) throw invalid(key, "integer_expected");
  if (v < min || v > max) throw invalid(key, "out_of_range");
  return v;
}

export function optEnum<T extends string>(obj: Record<string, unknown>, key: string, values: readonly T[]): T | undefined {
  const v = obj[key];
  if (v === undefined) return undefined;
  if (typeof v !== "string" || !(values as readonly string[]).includes(v)) throw invalid(key, "enum_expected");
  return v as T;
}

function stringList(v: unknown, field: string, maxItems: number, maxLen: number): string[] {
  if (!Array.isArray(v)) throw invalid(field, "array_expected");
  if (v.length > maxItems) throw invalid(field, "too_many");
  return v.map((x, i) => {
    if (typeof x !== "string" || x.length === 0 || x.length > maxLen) throw invalid(`${field}[${i}]`, "string_expected");
    return x;
  });
}

// ---------------------------------------------------------------- dates

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Accepted-risk end date: real calendar date, after today, at most LIMITS.maxIgnoreDays ahead. */
export function checkUntil(until: unknown, now: number, field = "until"): string {
  if (typeof until !== "string") throw invalid(field, "date_expected");
  const m = DATE_RE.exec(until);
  if (!m) throw invalid(field, "date_expected");
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  if (new Date(t).toISOString().slice(0, 10) !== until) throw invalid(field, "date_expected");
  const today = Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), new Date(now).getUTCDate());
  if (t <= today) throw invalid(field, "date_in_past");
  if (t > today + LIMITS.maxIgnoreDays * 86_400_000) throw invalid(field, "date_too_far");
  return until;
}

export interface IgnoreInput {
  id: string;
  package?: string;
  reason: string;
  until: string;
}

export function validateIgnoreInput(v: unknown, now: number, field = "body"): IgnoreInput {
  const o = reqObject(v, field);
  onlyKeys(o, ["id", "package", "reason", "until"], field);
  const id = reqString(o, "id", 200);
  const pkg = optString(o, "package", 300, 1);
  const reason = reqString(o, "reason", 1000, 3);
  const until = checkUntil(o.until, now);
  return pkg === undefined ? { id, reason, until } : { id, package: pkg, reason, until };
}

// ---------------------------------------------------------------- guidelines

/** Settings that loosen the gate and carry a review date (Guidelines.reviewBy, src/engine/review.ts). */
const REVIEW_KEYS = ["blockAt", "minSeverity", "exclude", "disabledRules", "gateExemptEcosystems"] as const;

/**
 * Validates a Guidelines object. allowIgnores: the REST PUT may carry the stored ignores back;
 * the MCP tool may not (accepted risk goes through accept_risk with reason and end date).
 * reviewBy (review dates of the settings that loosen the gate) travels with allowIgnores too: only a person, through
 * REST, sets one. Here only the shape is checked; the engine checks the dates against the stored ones.
 */
export function validateGuidelines(v: unknown, now: number, opts: { allowIgnores: boolean }): Guidelines {
  const o = reqObject(v, "guidelines");
  const keys = ["note", "minSeverity", "relaxDevDependencies", "blockAt", "ecosystems", "exclude", "disabledRules", "gateExemptEcosystems"];
  onlyKeys(o, opts.allowIgnores ? [...keys, "ignores", "reviewBy"] : keys, "guidelines");
  const g: Guidelines = {};
  const note = optString(o, "note", 2000);
  if (note !== undefined) g.note = note;
  const minSeverity = optEnum(o, "minSeverity", SEVERITIES);
  if (minSeverity) g.minSeverity = minSeverity;
  const relax = optBool(o, "relaxDevDependencies");
  if (relax !== undefined) g.relaxDevDependencies = relax;
  const blockAt = optEnum(o, "blockAt", [...PRIORITIES, "never"] as const);
  if (blockAt) g.blockAt = blockAt;
  if (o.ecosystems !== undefined) g.ecosystems = stringList(o.ecosystems, "guidelines.ecosystems", 50, 64);
  if (o.exclude !== undefined) g.exclude = stringList(o.exclude, "guidelines.exclude", 200, 512);
  if (o.disabledRules !== undefined) g.disabledRules = stringList(o.disabledRules, "guidelines.disabledRules", 500, 128);
  // Ecosystems whose missing data does not close the gate (the user's choice in the panel; MCP may only remove).
  if (o.gateExemptEcosystems !== undefined) {
    (g as Guidelines & { gateExemptEcosystems?: string[] }).gateExemptEcosystems = stringList(o.gateExemptEcosystems, "guidelines.gateExemptEcosystems", 50, 64);
  }
  if (opts.allowIgnores && o.reviewBy !== undefined && o.reviewBy !== null) {
    const rb = reqObject(o.reviewBy, "guidelines.reviewBy");
    onlyKeys(rb, REVIEW_KEYS, "guidelines.reviewBy");
    const out: NonNullable<Guidelines["reviewBy"]> = {};
    for (const k of REVIEW_KEYS) {
      const d = rb[k];
      if (d === undefined || d === null || d === "") continue;
      if (typeof d !== "string" || !DATE_RE.test(d)) throw invalid(`guidelines.reviewBy.${k}`, "date_expected");
      out[k] = d;
    }
    g.reviewBy = out;
  }
  if (opts.allowIgnores && o.ignores !== undefined) {
    if (!Array.isArray(o.ignores) || o.ignores.length > 1000) throw invalid("guidelines.ignores", "array_expected");
    g.ignores = o.ignores.map((x, i): IgnoreRule => {
      const r = reqObject(x, `guidelines.ignores[${i}]`);
      onlyKeys(r, ["id", "package", "reason", "until", "createdAt", "createdBy"], `guidelines.ignores[${i}]`);
      const base = validateIgnoreInput({ id: r.id, package: r.package, reason: r.reason, until: r.until }, now, `guidelines.ignores[${i}]`);
      const createdAt = typeof r.createdAt === "number" && Number.isFinite(r.createdAt) ? r.createdAt : now;
      const createdBy = typeof r.createdBy === "string" && r.createdBy.length <= 200 ? r.createdBy : "panel";
      return { ...base, createdAt, createdBy };
    });
  }
  return g;
}

// ---------------------------------------------------------------- projects

export function validateProjectInput(v: unknown, now: number, partial: boolean): ProjectInput {
  const o = reqObject(v);
  onlyKeys(o, ["path", "name", "kind", "exposure", "criticality", "guidelines"]);
  const p: ProjectInput = {};
  if (o.path !== undefined) {
    if (o.path !== null && (typeof o.path !== "string" || o.path.length === 0 || o.path.length > 4096 || o.path.includes("\u0000"))) throw invalid("path", "string_expected");
    // S-13: network, device and relative paths are refused before anything touches the file system.
    if (o.path !== null) localOnly(o.path as string, "path");
    p.path = o.path as string | null;
  }
  const name = optString(o, "name", 200, 1);
  if (name !== undefined) p.name = name;
  const kind = optEnum(o, "kind", PROJECT_KINDS);
  if (kind) p.kind = kind;
  const exposure = optEnum(o, "exposure", EXPOSURES);
  if (exposure) p.exposure = exposure;
  const criticality = optEnum(o, "criticality", CRITICALITIES);
  if (criticality) p.criticality = criticality;
  if (o.guidelines !== undefined) p.guidelines = validateGuidelines(o.guidelines, now, { allowIgnores: true });
  if (!partial && (p.kind ?? "repo") === "repo" && !p.path) throw invalid("path", "required");
  return p;
}

// ---------------------------------------------------------------- settings

type Rule = { kind: "bool" } | { kind: "enum"; values: readonly string[] } | { kind: "int"; min: number; max: number } | { kind: "dir" };

export const SETTING_RULES: Record<keyof Settings, Rule> = {
  "ui.language": { kind: "enum", values: ["auto", "pl", "en"] },
  "ui.theme": { kind: "enum", values: ["auto", "dark", "light"] },
  "notify.os": { kind: "bool" },
  "notify.minPriority": { kind: "enum", values: ["P1", "P2", "P3"] },
  "feeds.autoUpdate": { kind: "bool" },
  "scan.autoRescan": { kind: "bool" },
  "scan.watchMinutes": { kind: "int", min: 0, max: 1440 },
  "cache.dir": { kind: "dir" },
  "cache.maxMb": { kind: "int", min: 100, max: 1_000_000 },
  "cache.maxAgeDays": { kind: "int", min: 1, max: 3650 },
  "mcp.requireToken": { kind: "bool" },
  // N-06: the self-check runs at least once a week; a longer interval would hide a broken database or ACL.
  "selfcheck.everyHours": { kind: "int", min: 1, max: 168 },
  "mcp.maxDetailChars": { kind: "int", min: 200, max: 20_000 },
};

/** assertLocalPath with the field name in the error. */
function localOnly(p: string, field: string): void {
  try {
    assertLocalPath(p);
  } catch (e) {
    if (e instanceof CzujkaError) throw invalid(field, e.code === "path.not_absolute" ? "absolute_path_expected" : "local_path_expected");
    throw e;
  }
}

export function validateSettingsPatch(v: unknown): Partial<Settings> {
  const o = reqObject(v);
  // S-14: own keys only, and a result object without a prototype.
  const out: Record<string, unknown> = Object.create(null);
  for (const [k, val] of Object.entries(o)) {
    if (!Object.hasOwn(DEFAULT_SETTINGS, k) || !Object.hasOwn(SETTING_RULES, k)) throw invalid(k, "unknown_setting");
    const rule = SETTING_RULES[k as keyof Settings];
    switch (rule.kind) {
      case "bool":
        if (typeof val !== "boolean") throw invalid(k, "boolean_expected");
        break;
      case "enum":
        if (typeof val !== "string" || !rule.values.includes(val)) throw invalid(k, "enum_expected");
        break;
      case "int":
        if (typeof val !== "number" || !Number.isInteger(val)) throw invalid(k, "integer_expected");
        if (val < rule.min || val > rule.max) throw invalid(k, "out_of_range");
        break;
      case "dir":
        if (typeof val !== "string" || val.length > 1024 || val.includes("\u0000")) throw invalid(k, "string_expected");
        // S-13: no UNC, device or relative paths for the cache folder.
        if (val !== "") localOnly(val, k);
        break;
    }
    out[k] = val;
  }
  return { ...out } as Partial<Settings>;
}
