// OSV record -> rows. Pure functions, no database. Schema: https://ossf.github.io/osv-schema/

import { shortenMalDetails } from "../core/advisory-text.ts";
import { baseEcosystem, normalizeName, resolveEcosystem } from "../core/ecosystems.ts";
import type { AdvisoryRow, AffectedRow, AliasRow, OsvRange, ReferenceRow, Severity } from "../core/types.ts";
import { cvss3 } from "./cvss.ts";
import { idFamily } from "./sources.ts";

export const MAX_DETAILS = 20_000;
export const MAX_SUMMARY = 500;
/** ARCHITEKTURA §5.2: explicit versions are kept when no SEMVER/ECOSYSTEM range exists or the list is short. */
export const MAX_VERSIONS_WITH_RANGES = 500;
const MAX_AFFECTED = 5000;
const MAX_REFERENCES = 500;
const MAX_ALIASES = 500;

// ---------------------------------------------------------------- shape validators (S-03)
// Values from a feed reach agent-facing sentences (fixed version, alias, package name). Only values of an
// expected shape are stored; prose in a "version" or an instruction in an "alias" is dropped at import.
// Checked against the live database (2 Dec 2026): see docs/research/przeglad-bezpieczenstwa-1.md, "Stan poprawek".

/** Version in a range event or in `versions`: semver with +build, PEP 440 with ! epoch, dpkg with : and ~, Maven, rpm, git hashes. */
export const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.+:~^_!*-]{0,127}$/;
/** Advisory id and alias shape (GHSA-…, CVE-…, PYSEC-…, MAL-…, RUSTSEC-…, DSA-1234-1, ALSA-2024:1234). */
export const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;
export const MAX_NAME = 214;

const NAME_RES: Record<string, RegExp> = {
  // normalised names (normalizeName runs first): lower case where the ecosystem folds case
  npm: /^(@[a-z0-9._~-][a-z0-9._~!*'()-]*\/)?[a-z0-9._~-][a-z0-9._~!*'()-]*$/,
  PyPI: /^[a-z0-9][a-z0-9-]*$/,
  Maven: /^[a-z0-9_.-]+:[a-z0-9_.-]+$/,
  Go: /^[A-Za-z0-9][A-Za-z0-9._~+-]*(\/[A-Za-z0-9._~+-]+)*$/,
  "crates.io": /^[a-z0-9][a-z0-9_-]*$/,
  // Malicious NuGet reports name homoglyph typosquats ("2cаptcha.api" with a Cyrillic а): letters of any script
  // are kept, so those entries still match; spaces, punctuation and invisible characters are not.
  NuGet: /^[\p{L}\p{N}_][\p{L}\p{N}._-]*$/u,
  Packagist: /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/,
  RubyGems: /^[A-Za-z0-9._-]+$/,
  Hex: /^[a-z0-9][a-z0-9._-]*$/,
  Pub: /^[a-z0-9_][a-z0-9_.-]*$/,
  "GitHub Actions": /^[a-z0-9][a-z0-9._-]*(\/[a-z0-9._-]+)+$/,
  SwiftURL: /^[A-Za-z0-9][A-Za-z0-9._~+-]*(\/[A-Za-z0-9._~+-]+)*$/,
  Hackage: /^[A-Za-z0-9][A-Za-z0-9._-]*$/,
  CRAN: /^[A-Za-z0-9][A-Za-z0-9._-]*$/,
  Debian: /^[a-z0-9][a-z0-9.+_-]*$/,
  Ubuntu: /^[a-z0-9][a-z0-9.+_-]*$/,
  Alpine: /^[A-Za-z0-9][A-Za-z0-9._+-]*$/,
};
/** rpm families and ecosystems without a dedicated rule: printable ASCII without space, quotes, angle brackets or backslash. */
const NAME_SAFE = /^[A-Za-z0-9][A-Za-z0-9._~:/+!@=,()#-]*$/;

/** True when s looks like a version (or is the OSV "0"). */
export function isVersionShape(s: unknown): s is string {
  return typeof s === "string" && (s === "0" || VERSION_RE.test(s));
}

/** True when s looks like an advisory id or alias. */
export function isIdShape(s: unknown): s is string {
  return typeof s === "string" && ID_RE.test(s);
}

/** True when name (already normalised with normalizeName) has the characters its ecosystem allows. */
export function isPackageNameShape(ecosystem: string, name: unknown): name is string {
  if (typeof name !== "string" || name.length === 0 || name.length > MAX_NAME) return false;
  const re = NAME_RES[baseEcosystem(ecosystem)] ?? NAME_SAFE;
  return re.test(name);
}

/** https only, no credentials, no spaces or control characters, at most 2048 characters. */
export function isReferenceUrl(url: unknown): url is string {
  if (typeof url !== "string" || url.length > 2048 || !/^https:\/\//i.test(url) || /[\s\u0000-\u001f\u007f-\u009f]/.test(url)) return false;
  try {
    const u = new URL(url);
    return u.protocol === "https:" && !u.username && !u.password && !!u.hostname;
  } catch {
    return false;
  }
}

export interface ParsedOsv {
  advisory: Omit<AdvisoryRow, "feedId">;
  aliases: AliasRow[];
  affected: AffectedRow[];
  references: ReferenceRow[];
  /** Text for advisory_fts. */
  ftsPackages: string;
  ftsAliases: string;
  /** affected entries dropped for an unexpected ecosystem or package-name shape (counted, never stored). */
  rejectedAffected: number;
}

/**
 * Marker range for an affected entry whose source had a version of an unexpected shape. Its single event is
 * not a valid version in any scheme, so the scanner reports every version of the package as needs_review
 * ("unparsed range") instead of silence. Stored in the existing JSON column: no schema change.
 */
export function unreadableRange(): OsvRange {
  return { type: "ECOSYSTEM", events: [{ introduced: "" }] };
}

export function isUnreadableRange(r: OsvRange): boolean {
  return r.type === "ECOSYSTEM" && r.events.length === 1 && r.events[0]!.introduced === "";
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

function time(v: unknown): number | null {
  const s = str(v);
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

/** Returns null when the record fails shape validation (it is then skipped and counted). */
export function parseOsv(rec: unknown): ParsedOsv | null {
  if (!isObj(rec)) return null;
  const id = str(rec.id);
  if (!id || !ID_RE.test(id)) return null;
  const modified = time(rec.modified);
  if (modified === null) return null; // required by the schema
  if (rec.affected !== undefined && !Array.isArray(rec.affected)) return null;
  if (rec.aliases !== undefined && !Array.isArray(rec.aliases)) return null;
  if (rec.references !== undefined && !Array.isArray(rec.references)) return null;

  const dbs = isObj(rec.database_specific) ? rec.database_specific : {};
  const isMal = idFamily(id) === "MAL";

  // ---- severity
  let severity: Severity = "unknown";
  let cvssScore: number | null = null;
  let cvssVector: string | null = null;
  const sevList = arr(rec.severity).filter(isObj);
  const v3 = sevList.find((s) => s.type === "CVSS_V3" && typeof s.score === "string");
  const v4 = sevList.find((s) => s.type === "CVSS_V4" && typeof s.score === "string");
  if (v3) {
    const c = cvss3(v3.score as string);
    cvssVector = v3.score as string;
    if (c) {
      cvssScore = c.score;
      severity = c.severity;
    }
  } else if (v4) {
    cvssVector = v4.score as string;
  }
  const ghsaSev = typeof dbs.severity === "string" ? mapTextSeverity(dbs.severity) : null;
  if (ghsaSev) severity = ghsaSev;
  if (severity === "unknown") {
    // Ubuntu publishes {type:"Ubuntu", score:"medium"}.
    const textual = sevList.find((s) => s.type === "Ubuntu" && typeof s.score === "string");
    if (textual) severity = mapTextSeverity(textual.score as string) ?? "unknown";
  }
  if (isMal) severity = "critical";

  // ---- CWE
  const cwe = new Set<string>();
  for (const c of arr(dbs.cwe_ids)) addCwe(cwe, c);

  // ---- aliases
  const aliases: AliasRow[] = [];
  const seenAlias = new Set<string>([id]);
  const pushAlias = (list: unknown, kind: AliasRow["kind"]) => {
    for (const a of arr(list)) {
      const s = str(a);
      if (!s || !isIdShape(s) || seenAlias.has(s) || aliases.length >= MAX_ALIASES) continue;
      seenAlias.add(s);
      aliases.push({ advisoryId: id, alias: s, kind });
    }
  };
  pushAlias(rec.aliases, "alias");
  pushAlias(rec.upstream, "upstream");
  pushAlias(rec.related, "related");

  // ---- affected
  const affected: AffectedRow[] = [];
  const packages = new Set<string>();
  let rejectedAffected = 0;
  for (const a of arr(rec.affected)) {
    if (affected.length >= MAX_AFFECTED) break;
    if (!isObj(a) || !isObj(a.package)) continue;
    const ecoFull = str(a.package.ecosystem);
    const rawName = str(a.package.name);
    if (!ecoFull || !rawName) continue;
    const base = baseEcosystem(ecoFull);
    // "Debian:12", "Red Hat:enterprise_linux:9::appstream", "Packagist:https://packages.drupal.org/8"
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._:/+-]{0,126}$/.test(ecoFull)) {
      rejectedAffected++;
      continue;
    }
    const ecosystem = resolveEcosystem(base)?.id ?? base;
    const name = normalizeName(ecosystem, rawName);
    // A name outside the ecosystem's alphabet is not a package anyone can install: the entry is dropped and counted.
    if (!isPackageNameShape(ecosystem, name)) {
      rejectedAffected++;
      continue;
    }
    // Set when a version had an unexpected shape: the entry then answers needs_review for every version
    // (UNREADABLE_RANGE) instead of silently matching less than the source meant.
    let unreadable = false;
    const ranges: OsvRange[] = [];
    for (const r of arr(a.ranges)) {
      if (!isObj(r)) continue;
      const type = r.type;
      if (type !== "SEMVER" && type !== "ECOSYSTEM" && type !== "GIT") continue;
      const events: OsvRange["events"] = [];
      let bad = false;
      for (const ev of arr(r.events)) {
        if (!isObj(ev)) continue;
        const e: OsvRange["events"][number] = {};
        for (const k of ["introduced", "fixed", "last_affected", "limit"] as const) {
          const v = str(ev[k]);
          if (!v) continue;
          // "*" is the OSV "no limit" marker
          if (isVersionShape(v) || (k === "limit" && v === "*")) e[k] = v;
          else bad = true;
        }
        if (Object.keys(e).length === 1) events.push(e);
      }
      // One unreadable event changes the meaning of the whole range (a lost "fixed" widens it, a lost
      // "introduced" narrows it): the range is dropped as a whole and the entry is marked.
      if (bad) {
        if (type !== "GIT") unreadable = true;
        continue;
      }
      if (!events.length) continue;
      const range: OsvRange = { type, events };
      const repo = str(r.repo);
      if (repo && isReferenceUrl(repo)) range.repo = repo;
      ranges.push(range);
    }
    const rawVersions = arr(a.versions).filter((v): v is string => typeof v === "string" && v.length > 0);
    let versions = rawVersions.filter((v) => isVersionShape(v));
    if (versions.length !== rawVersions.length) unreadable = true;
    const evaluable = ranges.some((r) => r.type === "SEMVER" || r.type === "ECOSYSTEM");
    if (evaluable && versions.length > MAX_VERSIONS_WITH_RANGES) versions = [];
    if (unreadable) ranges.push(unreadableRange());
    // A package with neither ranges nor versions affects nothing we can match: skip it.
    if (!ranges.length && !versions.length) continue;
    const fixed = sortVersions(unique(ranges.filter((r) => r.type !== "GIT").flatMap((r) => r.events.map((e) => e.fixed).filter((f): f is string => !!f))));
    const ads = isObj(a.database_specific) ? a.database_specific : {};
    for (const c of arr(ads.cwes)) if (isObj(c)) addCwe(cwe, c.cweId);
    const purl = str(a.package.purl);
    affected.push({ advisoryId: id, ecosystem, ecosystemFull: ecoFull, name, purl: purl && purl.length <= 512 && /^pkg:[\x21-\x7e]+$/.test(purl) ? purl : null, ranges, versions, fixed });
    // Search text keeps the published spelling when it is plain (it is never shown to an agent as a sentence).
    packages.add(`${ecosystem}/${/^[\x21-\x7e]+$/.test(rawName) && rawName.length <= MAX_NAME ? rawName : name}`);
  }

  // ---- references (https only; anything else never reaches the panel or an agent)
  const references: ReferenceRow[] = [];
  const seenUrl = new Set<string>();
  for (const r of arr(rec.references)) {
    if (references.length >= MAX_REFERENCES) break;
    if (!isObj(r)) continue;
    const url = str(r.url);
    if (!url || !isReferenceUrl(url) || seenUrl.has(url)) continue;
    seenUrl.add(url);
    references.push({ advisoryId: id, type: (str(r.type) ?? "WEB").toUpperCase().slice(0, 32), url });
  }

  const detailsRaw = str(rec.details);
  // Malicious-package reports repeat the same boilerplate hundreds of thousands of times; a short excerpt
  // is enough (the link leads to the full text) and keeps the database and its full-text index small.
  const details = detailsRaw ? (id.startsWith("MAL-") ? shortenMalDetails(id, detailsRaw.slice(0, MAX_DETAILS)) : detailsRaw.slice(0, MAX_DETAILS)) : null;
  let summary = str(rec.summary);
  if (!summary && details) summary = firstSentence(details);
  if (summary && summary.length > MAX_SUMMARY) summary = summary.slice(0, MAX_SUMMARY);

  return {
    advisory: {
      id,
      source: idFamily(id),
      summary,
      details,
      published: time(rec.published),
      modified,
      withdrawn: time(rec.withdrawn),
      severity,
      cvssScore,
      cvssVector,
      cwe: [...cwe].sort(),
      // CWE-506 = embedded malicious code: how GHSA files malware published inside a real package
      malicious: isMal || cwe.has("CWE-506"),
    },
    aliases,
    affected,
    references,
    ftsPackages: [...packages].join(" "),
    ftsAliases: aliases.map((a) => a.alias).join(" "),
    rejectedAffected,
  };
}

function mapTextSeverity(s: string): Severity | null {
  switch (s.trim().toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
    case "IMPORTANT":
      return "high";
    case "MODERATE":
    case "MEDIUM":
      return "medium";
    case "LOW":
    case "NEGLIGIBLE":
      return "low";
    default:
      return null;
  }
}

function addCwe(set: Set<string>, v: unknown): void {
  if (typeof v !== "string") return;
  const m = /^CWE-(\d{1,5})$/i.exec(v.trim());
  if (m) set.add(`CWE-${Number(m[1])}`);
}

function unique<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}

/** Natural, scheme-agnostic order ("1.10" after "1.9"). Exact ordering per scheme belongs to the scanner. */
export function sortVersions(vs: string[]): string[] {
  return [...vs].sort((a, b) => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" }));
}

function firstSentence(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  const m = /^(.{20,300}?[.!?])(\s|$)/.exec(flat);
  return (m ? m[1]! : flat.slice(0, 200)).trim();
}
