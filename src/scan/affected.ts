// OSV affected-range evaluation (https://ossf.github.io/osv-schema/#evaluation).
// A version is affected when it is listed in `versions` or falls inside any SEMVER/ECOSYSTEM range.
// GIT ranges are skipped (no commit data locally). Unknown or unparsable versions give "needs_review".

import type { AffectedCheck, VersionScheme } from "../core/contracts.ts";
import type { OsvRange } from "../core/types.ts";
import { schemeForEcosystem, semver } from "./versions/index.ts";

type Ev = { kind: "introduced" | "fixed" | "last_affected" | "limit"; v: string };

const MAX_EVENTS = 2000;
const MAX_RANGE_TEXT = 300;

function eventsOf(r: OsvRange): Ev[] {
  const out: Ev[] = [];
  for (const e of (Array.isArray(r.events) ? r.events : []).slice(0, MAX_EVENTS)) {
    if (!e || typeof e !== "object") continue;
    if (typeof e.introduced === "string") out.push({ kind: "introduced", v: e.introduced });
    else if (typeof e.fixed === "string") out.push({ kind: "fixed", v: e.fixed });
    else if (typeof e.last_affected === "string") out.push({ kind: "last_affected", v: e.last_affected });
    else if (typeof e.limit === "string") out.push({ kind: "limit", v: e.limit });
  }
  return out;
}

const isZero = (e: Ev) => e.kind === "introduced" && e.v === "0";

/** Events sorted by version ("0" first). Null when some event version is not valid in the scheme. */
function sortedEvents(evs: Ev[], s: VersionScheme): Ev[] | null {
  for (const e of evs) if (!isZero(e) && !(e.kind === "limit" && e.v === "*") && !s.valid(e.v)) return null;
  return [...evs].sort((a, b) => {
    if (isZero(a)) return isZero(b) ? 0 : -1;
    if (isZero(b)) return 1;
    if (a.kind === "limit" && a.v === "*") return 1;
    if (b.kind === "limit" && b.v === "*") return -1;
    return s.compare(a.v, b.v);
  });
}

interface Segment {
  from: string | null; // null = from the beginning
  to: string | null; // null = open
  toKind: "fixed" | "last_affected" | null;
}

/** Affected segments of one range in event order, for readable output. */
function segments(sorted: Ev[]): Segment[] {
  const out: Segment[] = [];
  let open: Segment | null = null;
  for (const e of sorted) {
    if (e.kind === "introduced") {
      if (!open) open = { from: isZero(e) ? null : e.v, to: null, toKind: null };
    } else if ((e.kind === "fixed" || e.kind === "last_affected") && open) {
      open.to = e.v;
      open.toKind = e.kind;
      out.push(open);
      open = null;
    }
  }
  if (open) out.push(open);
  return out;
}

function describe(seg: Segment): string {
  const parts: string[] = [];
  if (seg.from !== null) parts.push(`>=${seg.from}`);
  if (seg.to !== null) parts.push(seg.toKind === "fixed" ? `<${seg.to}` : `<=${seg.to}`);
  return parts.length ? parts.join(" ") : "*";
}

/** OSV algorithm on one sorted event list. Returns the matching segment, or null when not affected. */
function evaluate(version: string, sorted: Ev[], s: VersionScheme): Segment | null {
  let affected = false;
  let seg = null as Segment | null;
  for (const e of sorted) {
    if (e.kind === "introduced") {
      if (isZero(e) || s.compare(version, e.v) >= 0) {
        if (!affected) seg = { from: isZero(e) ? null : e.v, to: null, toKind: null };
        affected = true;
      }
    } else if (e.kind === "fixed") {
      if (s.compare(version, e.v) >= 0) affected = false;
      else if (affected && seg && seg.to === null) seg = { ...seg, to: e.v, toKind: "fixed" };
    } else if (e.kind === "last_affected") {
      if (s.compare(version, e.v) > 0) affected = false;
      else if (affected && seg && seg.to === null) seg = { ...seg, to: e.v, toKind: "last_affected" };
    }
  }
  if (!affected) return null;
  const limits = sorted.filter((e) => e.kind === "limit" && e.v !== "*");
  if (limits.length && !limits.some((l) => s.compare(version, l.v) < 0)) return null;
  return seg ?? { from: null, to: null, toKind: null };
}

function schemeFor(ecosystem: string, r: OsvRange): VersionScheme {
  return r.type === "SEMVER" ? semver : schemeForEcosystem(ecosystem);
}

function clip(s: string): string {
  return s.length > MAX_RANGE_TEXT ? s.slice(0, MAX_RANGE_TEXT - 1) + "…" : s;
}

function equalVersion(a: string, b: string, s: VersionScheme): boolean {
  if (a === b) return true;
  try {
    return s.valid(a) && s.valid(b) && s.compare(a, b) === 0;
  } catch {
    return false;
  }
}

/** Core check without the fixed-version search (used to test fix candidates too). */
function check(ecosystem: string, version: string, entry: { ranges: OsvRange[]; versions: string[] }): { hit: string | null; unevaluable: boolean; evaluatedAny: boolean } {
  const eco = schemeForEcosystem(ecosystem);
  for (const v of entry.versions ?? []) if (typeof v === "string" && equalVersion(version, v, eco)) return { hit: `=${v}`, unevaluable: false, evaluatedAny: true };
  let unevaluable = false;
  let evaluatedAny = false;
  for (const r of entry.ranges ?? []) {
    if (!r || r.type === "GIT") continue;
    const s = schemeFor(ecosystem, r);
    if (!s.valid(version)) {
      unevaluable = true;
      continue;
    }
    const sorted = sortedEvents(eventsOf(r), s);
    if (!sorted) {
      unevaluable = true;
      continue;
    }
    evaluatedAny = true;
    const seg = evaluate(version, sorted, s);
    if (seg) return { hit: describe(seg), unevaluable: false, evaluatedAny };
  }
  return { hit: null, unevaluable, evaluatedAny };
}

/** All fixed versions of evaluable ranges, ascending in the ecosystem scheme. */
function fixedVersions(ecosystem: string, ranges: OsvRange[]): string[] {
  const eco = schemeForEcosystem(ecosystem);
  const set = new Set<string>();
  for (const r of ranges ?? []) {
    if (!r || r.type === "GIT") continue;
    for (const e of eventsOf(r)) if (e.kind === "fixed" && eco.valid(e.v)) set.add(e.v);
  }
  return [...set].sort((a, b) => eco.compare(a, b));
}

function allSegmentsText(ecosystem: string, ranges: OsvRange[], versions: string[]): string | null {
  const parts: string[] = [];
  for (const r of ranges ?? []) {
    if (!r || r.type === "GIT") continue;
    const sorted = sortedEvents(eventsOf(r), schemeFor(ecosystem, r));
    if (sorted) for (const seg of segments(sorted)) parts.push(describe(seg));
    else parts.push("unparsed range");
  }
  if (!parts.length && versions?.length) parts.push(`${versions.length} listed versions`);
  return parts.length ? clip(parts.join(" || ")) : null;
}

/** Open end of a range: every version from `from` up is affected (null = every version). */
interface OpenTail {
  from: string | null;
  scheme: VersionScheme;
  text: string;
}

/**
 * Ranges whose last affected segment never ends: no fixed/last_affected after the last introduced event and no
 * limit (other than "*"). OSV ranges are a union, so one such range is enough: "introduced: 0" alone means every
 * version of the package (a malicious package, MAL-*), whatever `versions` lists.
 */
function openTails(ecosystem: string, ranges: OsvRange[]): OpenTail[] {
  const out: OpenTail[] = [];
  for (const r of ranges ?? []) {
    if (!r || r.type === "GIT") continue;
    const s = schemeFor(ecosystem, r);
    const sorted = sortedEvents(eventsOf(r), s);
    if (!sorted || sorted.some((e) => e.kind === "limit" && e.v !== "*")) continue;
    const segs = segments(sorted);
    const last = segs[segs.length - 1];
    if (last && last.to === null) out.push({ from: last.from, scheme: s, text: describe(last) });
  }
  return out;
}

/** "1", "1.2" -> "1.0.0", "1.2.0" when the scheme wants three numbers (semver); null when still not valid. */
function asVersion(raw: string, s: VersionScheme): string | null {
  const t = raw.trim().replace(/^v(?=\d)/i, "");
  if (!t) return null;
  if (s.valid(t)) return t;
  const parts = /^\d+(\.\d+)?$/.test(t) ? t.split(".") : null;
  if (!parts) return null;
  while (parts.length < 3) parts.push("0");
  const padded = parts.join(".");
  return s.valid(padded) ? padded : null;
}

/**
 * Lowest version every alternative of a version range admits, or null when some alternative has no lower bound
 * (or a part we do not read). Reads the common operators of npm, PEP 440, RubyGems, Cargo and Composer:
 * ">=1.0,<2", ">1.2 <3", "^2", "~1.4", "~> 2.1", "~=1.4", "==1.2.*", "1.x", "1.0 - 2.0", "a || b", "a | b".
 * Upper bounds and exclusions (<, <=, !=) never lower the bound, so they are ignored.
 */
export function rangeLowerBound(spec: string, s: VersionScheme): string | null {
  if (typeof spec !== "string" || !spec.trim() || spec.length > 200) return null;
  let overall: string | null = null;
  for (const alt of spec.split(/\|\|?/)) {
    const norm = alt.trim().replace(/(>=|<=|~>|~=|===|==|!=|\^|~|>|<|=)\s+/g, "$1");
    if (!norm) return null;
    const tokens = norm.split(/[\s,]+/).filter(Boolean);
    const hyphen = tokens.indexOf("-");
    const candidates: string[] = [];
    if (hyphen > 0) {
      const v = asVersion(tokens[0]!, s);
      if (!v) return null;
      candidates.push(v);
    } else {
      for (const tok of tokens) {
        if (/^(<=|<|!=)/.test(tok)) continue;
        const m = /^(>=|~>|~=|===|==|\^|~|>|=)?v?(\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.+-]*)?)((?:\.[x*])*)$/i.exec(tok);
        if (!m) return null; // "*", "latest", a tag, a Maven bracket range: no lower bound we can trust
        const v = asVersion(m[2]!, s);
        if (!v) return null;
        candidates.push(v);
      }
    }
    if (!candidates.length) return null; // only upper bounds: unbounded below
    const low = candidates.reduce((a, b) => (s.compare(a, b) >= 0 ? a : b));
    overall = overall === null || s.compare(low, overall) < 0 ? low : overall;
  }
  return overall;
}

/** Spec that is a range rather than one version ("^2", ">=1.0,<2", "*", "latest"). */
const looksLikeRange = (v: string) => /[<>=^~*,|\s]|\.x\b|^latest$/i.test(v);

/**
 * OSV semantics: affected if version is in versions[] or inside any SEMVER/ECOSYSTEM range.
 * version null or unparsable -> affected with confidence "needs_review" (the entry concerns the package), except:
 * - an entry whose range covers every version (introduced "0" with no end, MAL-*) is "confirmed" for any version,
 *   known or not: a malicious package named in requirements.txt without a version is malicious for sure (N-01);
 * - a version that is a range ("^2", ">=1.0,<2") is "confirmed" when its lower bound lies inside an open-ended
 *   affected range, so every version it admits is affected.
 * The engine passes `component.version ?? component.spec` to use the second rule.
 */
export function isAffected(ecosystem: string, version: string | null, entry: { ranges: OsvRange[]; versions: string[] }): AffectedCheck {
  const ranges = Array.isArray(entry?.ranges) ? entry.ranges : [];
  const versions = Array.isArray(entry?.versions) ? entry.versions : [];
  const v = typeof version === "string" ? version.trim() : "";
  const fixes = fixedVersions(ecosystem, ranges);
  const tails = openTails(ecosystem, ranges);
  const everyVersion = tails.find((t) => t.from === null);
  if (!v) {
    if (everyVersion) return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: everyVersion.text };
    return { affected: true, confidence: "needs_review", fixedVersion: fixes[fixes.length - 1] ?? null, matchedRange: allSegmentsText(ecosystem, ranges, versions) };
  }
  const res = check(ecosystem, v, { ranges, versions });
  const eco = schemeForEcosystem(ecosystem);
  if (!res.hit) {
    // a range we could not evaluate, or a version nothing could read, cannot be ruled out
    if (res.unevaluable || (!res.evaluatedAny && !eco.valid(v))) {
      if (everyVersion) return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: everyVersion.text };
      if (!eco.valid(v) && looksLikeRange(v)) {
        for (const t of tails) {
          const low = rangeLowerBound(v, t.scheme);
          if (low !== null && (t.from === null || t.scheme.compare(low, t.from) >= 0)) {
            return { affected: true, confidence: "confirmed", fixedVersion: null, matchedRange: t.text };
          }
        }
      }
      return { affected: true, confidence: "needs_review", fixedVersion: fixes[fixes.length - 1] ?? null, matchedRange: allSegmentsText(ecosystem, ranges, versions) };
    }
    return { affected: false, confidence: "confirmed", fixedVersion: null, matchedRange: null };
  }
  let fixedVersion: string | null = null;
  if (eco.valid(v)) {
    for (const f of fixes) {
      if (eco.compare(f, v) <= 0) continue;
      if (!check(ecosystem, f, { ranges, versions }).hit) {
        fixedVersion = f;
        break;
      }
    }
  }
  return { affected: true, confidence: "confirmed", fixedVersion, matchedRange: clip(res.hit) };
}
