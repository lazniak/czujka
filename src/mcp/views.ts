// Agent-facing views of engine data: compact, sanitised, with direct https links and a "what to do" line.

import { advisoryLink, registryLink } from "../core/ecosystems.ts";
import type { ConfigRuleInfo, FeedInfo, Finding, Guidelines, PackageCheck, PackageHit, Severity } from "../core/types.ts";
import { finalText, httpsOnly, isKnownIdShape, isoDate, REMOVED, shapeEcosystem, shapeId, shapeIds, shapeRef, shapeNameData, shapeNameText, shapePath, shapeToken, shapeVersion, wrapUntrusted } from "./text.ts";

export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

/** Guidelines.minSeverity: findings below it are not reported to agents. Malicious packages always are. */
export function passesMinSeverity(f: Pick<Finding, "kind" | "severity">, g: Guidelines | null | undefined): boolean {
  if (!g?.minSeverity || f.kind === "malicious") return true;
  return SEVERITY_RANK[f.severity] >= SEVERITY_RANK[g.minSeverity];
}

export interface DataAge {
  /** Age of the stalest enabled feed with data, in minutes. */
  oldestMinutes: number | null;
  enabled: number;
  ok: number;
  error: number;
  stale: number;
  never: number;
}

export function dataAge(feeds: FeedInfo[], now: number): DataAge {
  const enabled = feeds.filter((f) => f.enabled);
  let oldest: number | null = null;
  for (const f of enabled) {
    if (f.lastSuccessAt === null) continue;
    const m = Math.max(0, Math.round((now - f.lastSuccessAt) / 60_000));
    oldest = oldest === null ? m : Math.max(oldest, m);
  }
  return {
    oldestMinutes: oldest,
    enabled: enabled.length,
    ok: enabled.filter((f) => f.status === "ok").length,
    error: enabled.filter((f) => f.status === "error").length,
    stale: enabled.filter((f) => f.status === "stale").length,
    never: enabled.filter((f) => f.lastSuccessAt === null).length,
  };
}

export function findingLinks(f: Finding, rules: Map<string, ConfigRuleInfo>): string[] {
  switch (f.kind) {
    case "vulnerability":
    case "malicious": {
      const fromEvidence = Array.isArray(f.evidence.links) ? (f.evidence.links as unknown[]).filter((x): x is string => typeof x === "string") : [];
      // S-03: links are built only from shape-checked values (a name with a sentence would ride along in the URL).
      const c = f.component;
      const reg = c && shapeNameData(c.ecosystem, c.name) !== REMOVED && c.ecosystem !== "system" ? registryLink(c.ecosystem, c.name) : null;
      return httpsOnly([isKnownIdShape(f.refId) ? advisoryLink(f.refId) : null, ...fromEvidence, reg], 4);
    }
    case "eol": {
      const product = shapeToken(f.refId.split(":")[1] ?? "") === REMOVED ? "" : (f.refId.split(":")[1] ?? "");
      const fromEvidence = typeof f.evidence.link === "string" ? f.evidence.link : null;
      return httpsOnly([fromEvidence, product ? `https://endoflife.date/${encodeURIComponent(product)}` : null], 2);
    }
    case "config":
      return httpsOnly(rules.get(f.refId)?.references ?? [], 3);
  }
}

/** "name@version" for a sentence, every part shape-checked (S-03). */
export function componentText(c: { ecosystem: string; name: string; version: string | null }): string {
  const v = shapeVersion(c.version);
  return `${shapeNameText(c.ecosystem, c.name)}${v ? `@${v}` : ""}`;
}

/** One imperative sentence: what the agent should do about this finding. Only shape-checked values go in. */
export function findingAction(f: Finding): string {
  const c = f.component;
  const ref = shapeRef(f.kind, f.refId) ?? REMOVED;
  const name = c ? componentText(c) : ref;
  const bare = c ? shapeNameText(c.ecosystem, c.name) : ref;
  let s: string;
  switch (f.kind) {
    case "malicious":
      s = `Remove ${name} immediately; treat secrets on this machine as exposed and rotate them.`;
      break;
    case "vulnerability": {
      const fixed = shapeVersion(f.fixedVersion);
      // A fixed version of an unexpected shape is not repeated as advice.
      s = fixed && fixed !== REMOVED ? `Upgrade ${bare} to ${fixed} or later.` : `No usable fixed version is published; mitigate, replace ${bare}, or ask the user to accept the risk.`;
      break;
    }
    case "eol":
      s = `Move ${name} to a supported release.`;
      break;
    case "config": {
      const file = shapePath(typeof f.evidence.file === "string" ? f.evidence.file : (c?.sourceFile ?? null));
      const line = typeof f.evidence.line === "number" && Number.isInteger(f.evidence.line) ? `:${f.evidence.line}` : "";
      s = `Fix configuration rule ${ref}${file ? ` in ${file}${line}` : ""}.`;
      break;
    }
  }
  if (f.confidence === "needs_review") s += " Exact version unknown: confirm the installed version (lockfile).";
  // finalText keeps our own quotes (a system application name, a file name) and cleans everything around them.
  return finalText(s.replace(/[\n\t]+/g, " "));
}

export function findingView(f: Finding, rules: Map<string, ConfigRuleInfo>, now: number, maxDetail: number): Record<string, unknown> {
  const c = f.component;
  return {
    id: f.id,
    kind: f.kind,
    ref: shapeRef(f.kind, f.refId),
    priority: f.priority,
    due: isoDate(f.dueAt),
    overdue: f.dueAt !== null && f.dueAt < now && (f.status === "open" || f.status === "acknowledged"),
    status: f.status,
    // why a fixed finding was closed (code); "advisory.withdrawn": the source withdrew or dropped every advisory of it
    fixReason: f.status === "fixed" ? (f.fixReason ?? null) : null,
    withdrawnAt: f.status === "fixed" && f.fixReason === "advisory.withdrawn" ? isoDate(f.withdrawnAt ?? null) : null,
    severity: f.severity,
    confidence: f.confidence,
    package: c ? { ecosystem: shapeEcosystem(c.ecosystem), name: shapeNameData(c.ecosystem, c.name), version: shapeVersion(c.version), file: shapePath(c.sourceFile), direct: c.direct, dev: c.dev } : null,
    fixedVersion: shapeVersion(f.fixedVersion),
    reasons: f.reasons.map((r) => shapeToken(r)),
    kev: f.kev ?? false,
    epss: f.epss ?? null,
    aliases: shapeIds(f.aliases, 10),
    summary: wrapUntrusted(f.summary ?? null, maxDetail),
    action: findingAction(f),
    links: findingLinks(f, rules),
  };
}

export function findingLine(v: Record<string, unknown>): string {
  const pkg = v.package as { ecosystem: string; name: string; version: string | null } | null;
  // findingView already replaced bad names with REMOVED; a system application name is quoted here.
  const what = pkg ? `${pkg.ecosystem} ${pkg.name === REMOVED ? REMOVED : shapeNameText(pkg.ecosystem, pkg.name)}${pkg.version ? `@${pkg.version}` : ""}` : "";
  const due = v.due ? ` due ${v.due}${v.overdue ? " (OVERDUE)" : ""}` : "";
  const flags = [v.kev ? "KEV" : null, typeof v.epss === "number" && v.epss >= 0.1 ? `EPSS ${(v.epss as number).toFixed(2)}` : null].filter(Boolean).join(", ");
  const links = (v.links as string[]).slice(0, 2).join(" ");
  const summary = v.summary ? `\n    ${v.summary}` : "";
  const status = v.fixReason === "advisory.withdrawn" ? `${v.status}: withdrawn by source${v.withdrawnAt ? ` ${v.withdrawnAt}` : ""}` : v.status;
  return `- [${v.priority}${due}] ${v.kind} ${v.ref}${what ? ` in ${what}` : ""} (${v.severity}${flags ? `, ${flags}` : ""}, ${status}). ${v.action}${links ? ` ${links}` : ""}${summary}`;
}

export function hitView(h: PackageHit, maxDetail: number): Record<string, unknown> {
  return {
    id: shapeId(h.advisoryId),
    aliases: shapeIds(h.aliases, 10),
    severity: h.severity,
    cvss: h.cvssScore,
    malicious: h.malicious,
    kev: h.kev,
    epss: h.epss,
    fixedVersion: shapeVersion(h.fixedVersion),
    confidence: h.confidence,
    summary: wrapUntrusted(h.summary, maxDetail),
    links: httpsOnly([...h.links, isKnownIdShape(h.advisoryId) ? advisoryLink(h.advisoryId) : null], 4),
  };
}

/** What a package note means (check_packages). Czujka's own codes: never quoted, always explained (U-15). */
export const NOTE_TEXT: Readonly<Record<string, string>> = {
  only_prerelease_fix: "the only fixed version is a pre-release",
  major_upgrade: "the safe version is a new major version: check for breaking changes",
  no_clean_version: "no released version is free of known advisories",
  needs_review: "an advisory's affected range cannot be evaluated for the candidate versions, so no safe version is proposed: check the advisories by hand or ask the user",
  "ecosystem.unknown": "no public database covers this ecosystem",
  "feed.missing": "the ecosystem's data is not downloaded yet or its feed is switched off",
  feed_disabled_by_user: "the user switched off this ecosystem's feed: the answer is incomplete",
  "feed.stale": "the ecosystem's data is old",
  "feed.error": "the last download of the ecosystem's data failed",
  "version.unparsed": "the ecosystem's version scheme cannot read this version: no safe version without a confirmed advisory",
  "version.missing": "no version given: every advisory of the package is listed as needs_review",
  "name.lookalike":
    "the name is very close to a well-known package and is not known itself (possible typosquatting): confirm this is the package you meant before installing; informational, not a finding",
};

/**
 * Package notes are codes the engine sets, never text from a database: each goes out bare as {code, meaning} (the
 * key is not one of the quoted free-text keys), a code of an unexpected shape as REMOVED. A note with an argument
 * ("name.lookalike:<name>", for the panel) goes out as its code alone; the argument travels shape-checked in its own
 * field (packageView: lookalike).
 */
export function noteCodes(notes: readonly string[]): Array<{ code: string; meaning: string | null }> {
  return notes.map((n) => {
    const i = n.indexOf(":");
    const bare = i < 0 ? n : n.slice(0, i);
    const code = /^[a-z][a-z0-9_.]{0,63}$/.test(bare) ? bare : REMOVED;
    return { code, meaning: NOTE_TEXT[code] ?? null };
  });
}

/**
 * Typosquatting hint for an agent: the well-known name, shape-checked, and the rule. A name known only from the
 * user's projects in a namespace no public data names (likely internal: @company/x, com.company:x) is withheld:
 * name null and withheld true, the panel shows it to the person (docs/BEZPIECZENSTWO.md).
 */
export function lookalikeView(p: PackageCheck): { name: string | null; rule: string; distance: number; withheld: boolean } | null {
  const l = p.lookalike;
  if (!l) return null;
  return { name: l.privateName ? null : shapeNameData(p.query.ecosystem, l.name), rule: shapeToken(l.rule) ?? REMOVED, distance: l.distance, withheld: l.privateName };
}

export function packageView(p: PackageCheck, maxDetail: number): Record<string, unknown> {
  return {
    ecosystem: shapeEcosystem(p.query.ecosystem),
    name: shapeNameData(p.query.ecosystem, p.query.name),
    version: shapeVersion(p.query.version ?? null),
    verdict: p.verdict,
    severity: p.severity,
    safeVersion: shapeVersion(p.safeVersion),
    feedAgeMinutes: p.feedAgeMinutes,
    codes: noteCodes(p.notes),
    lookalike: lookalikeView(p),
    hits: p.hits.slice(0, 20).map((h) => hitView(h, maxDetail)),
    moreHits: Math.max(0, p.hits.length - 20),
  };
}
