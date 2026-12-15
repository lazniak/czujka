// Matching (ARCHITEKTURA §5.3): component -> affected rows -> scanner.isAffected -> merged hits with KEV and EPSS.
// One Matcher per operation: it caches advisory metadata and package lookups for that run only.

import type { Statement } from "bun:sqlite";
import type { Db } from "../core/db.ts";
import { parseJson } from "../core/db.ts";
import type { AffectedCheck, ScannerModule } from "../core/contracts.ts";
import { normalizeName } from "../core/ecosystems.ts";
import type { Confidence, EolRow, OsvRange, Severity } from "../core/types.ts";
import { bestScore, CveDataQuery } from "./cvedata.ts";
import { DAY_MS, bestConfidence, cveIds, localDate, maxSeverity, preferredId } from "./util.ts";
import { looksPrerelease, releaseLine } from "./versions.ts";

export interface AdvisoryMeta {
  id: string;
  source: string;
  summary: string | null;
  severity: Severity;
  cvssScore: number | null;
  malicious: boolean;
  withdrawn: number | null;
  published: number | null;
  modified: number | null;
  /** Aliases that name the same vulnerability (kind alias or upstream). */
  aliases: string[];
  /** id + aliases. */
  ids: string[];
  kev: boolean;
  epss: number | null;
  /** Feed ("cvelist", "nvd") that filled cvssScore and/or severity because the record has none (cvedata.ts). */
  enrichedFrom?: string;
}

export interface AffectedEntry {
  rowId: number;
  advisoryId: string;
  ecosystemFull: string;
  ranges: OsvRange[];
  versions: string[];
  fixed: string[];
}

export interface HitGroup {
  /** Advisory row shown for the group (GHSA preferred, then CVE, then the rest). */
  refId: string;
  /** Stable group id across feeds: preferred id over all ids and aliases. */
  groupId: string;
  advisoryIds: string[];
  ids: string[];
  severity: Severity;
  cvssScore: number | null;
  malicious: boolean;
  kev: boolean;
  epss: number | null;
  confidence: Confidence;
  fixedVersion: string | null;
  matchedRange: string | null;
  summary: string | null;
}

interface AdvisoryRowRaw {
  id: string;
  source: string;
  summary: string | null;
  severity: string;
  cvss_score: number | null;
  malicious: number;
  cwe: string | null;
  withdrawn: number | null;
  published: number | null;
  modified: number | null;
}

/** Prepared statements shared by matcher and public queries. Created once per engine. */
export class Queries {
  readonly affectedByPkg: Statement<{ id: number; advisory_id: string; ecosystem_full: string; ranges: string; versions: string; fixed: string }, [string, string]>;
  readonly advisoryById: Statement<AdvisoryRowRaw, [string]>;
  readonly aliasesOf: Statement<{ alias: string; kind: string }, [string]>;
  readonly advisoriesByAlias: Statement<{ advisory_id: string }, [string]>;
  readonly kevById: Statement<{ cve_id: string }, [string]>;
  readonly epssById: Statement<{ score: number }, [string]>;
  readonly eolProducts: Statement<{ product: string; label: string; aliases: string; link: string | null; category: string | null }, []>;
  readonly eolCycles: Statement<{ product: string; cycle: string; label: string | null; release_date: string | null; eol_from: string | null; is_eol: number; is_maintained: number; lts: number; latest: string | null; latest_date: string | null; link: string | null }, [string]>;

  constructor(readonly db: Db) {
    this.affectedByPkg = db.query("SELECT id, advisory_id, ecosystem_full, ranges, versions, fixed FROM affected WHERE ecosystem = ? AND name = ?");
    this.advisoryById = db.query("SELECT id, source, summary, severity, cvss_score, malicious, cwe, withdrawn, published, modified FROM advisory WHERE id = ?");
    this.aliasesOf = db.query("SELECT alias, kind FROM alias WHERE advisory_id = ?");
    this.advisoriesByAlias = db.query("SELECT advisory_id FROM alias WHERE alias = ?");
    this.kevById = db.query("SELECT cve_id FROM kev WHERE cve_id = ?");
    this.epssById = db.query("SELECT score FROM epss WHERE cve_id = ?");
    this.eolProducts = db.query("SELECT product, label, aliases, link, category FROM eol_product");
    this.eolCycles = db.query("SELECT product, cycle, label, release_date, eol_from, is_eol, is_maintained, lts, latest, latest_date, link FROM eol WHERE product = ?");
  }
}

/**
 * U-28: a git commit hash (7 to 40 hexadecimal characters with at least one letter and one digit), never offered
 * as a version in any ecosystem.
 */
export function looksLikeCommit(v: string): boolean {
  return /^[0-9a-f]{7,40}$/i.test(v) && /[a-f]/i.test(v) && /[0-9]/.test(v);
}

export function eolRowFrom(r: ReturnType<Queries["eolCycles"]["all"]>[number]): EolRow {
  return {
    product: r.product,
    cycle: r.cycle,
    label: r.label,
    releaseDate: r.release_date,
    eolFrom: r.eol_from,
    isEol: !!r.is_eol,
    isMaintained: !!r.is_maintained,
    lts: !!r.lts,
    latest: r.latest,
    latestDate: r.latest_date,
    link: r.link,
  };
}

/** Common names that endoflife.date spells differently. Only used when the feed's own aliases miss. */
const EOL_FALLBACK: Record<string, string> = {
  node: "nodejs",
  "node.js": "nodejs",
  postgres: "postgresql",
  golang: "go",
  ".net": "dotnet",
  "dotnet-core": "dotnet",
  "dotnet-sdk": "dotnet",
  k8s: "kubernetes",
  mariadb: "mariadb",
  mongo: "mongodb",
  "alpine-linux": "alpine-linux",
  alpine: "alpine-linux",
  rhel: "rhel",
  "red hat enterprise linux": "rhel",
  macos: "macos",
  darwin: "macos",
  windows: "windows",
  httpd: "apache-http-server",
  apache: "apache-http-server",
  php: "php",
  python3: "python",
  ruby: "ruby",
  openjdk: "openjdk-builds-from-oracle",
  temurin: "eclipse-temurin",
  "eclipse-temurin": "eclipse-temurin",
  docker: "docker-engine",
};

const keyOf = (s: string) => s.trim().toLowerCase();

/** endoflife.date lookup by slug, label and aliases; cycle by version prefix. */
export class EolIndex {
  private byName: Map<string, { product: string; label: string; link: string | null; category: string | null }> | null = null;
  private cycles = new Map<string, EolRow[]>();

  constructor(private q: Queries) {}

  private load() {
    if (this.byName) return this.byName;
    const m = new Map<string, { product: string; label: string; link: string | null; category: string | null }>();
    const rows = this.q.eolProducts.all();
    // slugs first, then labels, then aliases: an alias never overrides a real slug
    for (const r of rows) m.set(keyOf(r.product), r);
    for (const r of rows) if (!m.has(keyOf(r.label))) m.set(keyOf(r.label), r);
    for (const r of rows) for (const a of parseJson<string[]>(r.aliases, [])) if (typeof a === "string" && !m.has(keyOf(a))) m.set(keyOf(a), r);
    this.byName = m;
    return m;
  }

  product(name: string): { product: string; label: string; link: string | null; category: string | null } | null {
    const m = this.load();
    const k = keyOf(name);
    if (!k) return null;
    const direct = m.get(k) ?? m.get(k.replace(/\s+/g, "-")) ?? m.get(k.replace(/[\s-]+/g, ""));
    if (direct) return direct;
    const fb = EOL_FALLBACK[k];
    return fb ? (m.get(fb) ?? null) : null;
  }

  cyclesOf(product: string): EolRow[] {
    let c = this.cycles.get(product);
    if (!c) {
      c = this.q.eolCycles.all(product).map(eolRowFrom);
      this.cycles.set(product, c);
    }
    return c;
  }

  /** Longest cycle that the version starts with ("18.19.0" -> "18", "3.11.4" -> "3.11", "18-alpine" -> "18"). */
  cycleFor(product: string, version: string | null): EolRow | null {
    if (!version) return null;
    const v = version.trim().replace(/^v(?=\d)/i, "").toLowerCase();
    let best: EolRow | null = null;
    for (const c of this.cyclesOf(product)) {
      const cy = c.cycle.toLowerCase();
      if (v === cy || v.startsWith(cy + ".") || v.startsWith(cy + "-") || v.startsWith(cy + "_")) {
        if (!best || cy.length > best.cycle.length) best = c;
      }
    }
    return best;
  }

  /** Newest cycle still maintained (by release date), for "upgrade to" hints. */
  newestSupported(product: string): EolRow | null {
    const list = this.cyclesOf(product).filter((c) => !c.isEol && c.isMaintained);
    list.sort((a, b) => (b.releaseDate ?? "").localeCompare(a.releaseDate ?? ""));
    return list[0] ?? null;
  }
}

/** "eol" when past end of support, "eol_soon" within 90 days, null otherwise. */
export function eolStatusOf(c: EolRow, now: number): "eol" | "eol_soon" | null {
  const today = localDate(now);
  if (c.isEol || (c.eolFrom && c.eolFrom <= today)) return "eol";
  if (c.eolFrom && c.eolFrom <= localDate(now + 90 * DAY_MS)) return "eol_soon";
  return null;
}

/** Human-readable OSV range: ">=4.0.0 <4.17.21". */
export function describeRange(r: OsvRange): string[] {
  const out: string[] = [];
  let cur = "";
  for (const e of r.events ?? []) {
    if (e.introduced !== undefined) {
      if (cur) out.push(cur.trim());
      cur = e.introduced === "0" ? "" : `>=${e.introduced} `;
    } else if (e.fixed !== undefined) {
      out.push((cur + `<${e.fixed}`).trim());
      cur = "";
    } else if (e.last_affected !== undefined) {
      out.push((cur + `<=${e.last_affected}`).trim());
      cur = "";
    } else if (e.limit !== undefined) {
      out.push((cur + `<${e.limit}`).trim());
      cur = "";
    }
  }
  if (cur.trim()) out.push(cur.trim());
  else if (out.length === 0 && (r.events ?? []).some((e) => e.introduced === "0")) out.push("*");
  return out;
}

export class Matcher {
  private meta = new Map<string, AdvisoryMeta | null>();
  private rows = new Map<string, AffectedEntry[]>();
  private blockers = new Map<string, AffectedEntry[]>();
  /** S-02 memo: eco\u0000name\u0000version -> clean (a rematch asks the same package and versions many times). */
  private clean = new Map<string, boolean>();
  /** S-02 memo: eco\u0000name -> every fixed version known for the package, sorted ascending. */
  private fixes = new Map<string, string[]>();
  private cleanFix = new Map<string, string | null>();
  private matchMemo = new Map<string, HitGroup[]>();
  private checkMemo = new Map<string, AffectedCheck>();
  /** N-17 memo: eco\u0000version -> pre-release. */
  private preMemo = new Map<string, boolean>();
  /** Safe-version memo: eco\u0000name\u0000version -> no entry touches it. */
  private untouchedMemo = new Map<string, boolean>();
  /** Per package: entries in "most recently blocking first" order (the next candidate is usually hit by the same). */
  private order = new Map<string, AffectedEntry[]>();
  /** Release-line memo: eco\u0000name\u0000version -> line key (null: unknown). */
  private lineMemo = new Map<string, string | null>();
  /** Per package: entries grouped by advisory id. */
  private byAdv = new Map<string, Map<string, AffectedEntry[]>>();
  /** Per package and advisory: valid fixed versions of all its entries, with their release lines. */
  private advFixMemo = new Map<string, Array<{ v: string; line: string | null }>>();
  /** Same-line override memo: rowId\u0000version -> superseded. */
  private supersededMemo = new Map<string, boolean>();

  private cveData: CveDataQuery;

  constructor(
    private q: Queries,
    private scanner: ScannerModule,
  ) {
    this.cveData = new CveDataQuery(q.db);
  }

  advisory(id: string): AdvisoryMeta | null {
    if (this.meta.has(id)) return this.meta.get(id)!;
    const r = this.q.advisoryById.get(id);
    let m: AdvisoryMeta | null = null;
    if (r) {
      const aliases = this.q.aliasesOf
        .all(id)
        .filter((a) => a.kind !== "related")
        .map((a) => a.alias);
      const ids = [...new Set([r.id, ...aliases])];
      const cves = cveIds(ids);
      let kev = false;
      let epss: number | null = null;
      for (const c of cves) {
        if (!kev && this.q.kevById.get(c)) kev = true;
        const e = this.q.epssById.get(c);
        if (e && (epss === null || e.score > epss)) epss = e.score;
      }
      m = {
        id: r.id,
        source: r.source,
        summary: r.summary,
        severity: (r.severity as Severity) ?? "unknown",
        cvssScore: r.cvss_score,
        malicious: !!r.malicious || /^MAL-/i.test(r.id) || (typeof r.cwe === "string" && r.cwe.includes('"CWE-506"')),
        withdrawn: r.withdrawn,
        published: r.published,
        modified: r.modified,
        aliases,
        ids,
        kev,
        epss,
      };
      // optional CVE-level feeds fill a score or severity the record lacks; its own values always win
      if ((m.cvssScore === null || m.severity === "unknown") && cves.length) {
        const best = bestScore(this.cveData.rows(cves));
        if (best) {
          if (m.cvssScore === null) m.cvssScore = best.score;
          if (m.severity === "unknown") m.severity = best.severity;
          m.enrichedFrom = best.feedId;
        }
      }
    }
    this.meta.set(id, m);
    return m;
  }

  entries(ecosystem: string, name: string): AffectedEntry[] {
    const n = normalizeName(ecosystem, name);
    const k = ecosystem + "\u0000" + n;
    let list = this.rows.get(k);
    if (!list) {
      list = this.q.affectedByPkg.all(ecosystem, n).map((r) => ({
        rowId: r.id,
        advisoryId: r.advisory_id,
        ecosystemFull: r.ecosystem_full,
        ranges: parseJson<OsvRange[]>(r.ranges, []),
        versions: parseJson<string[]>(r.versions, []),
        fixed: parseJson<string[]>(r.fixed, []),
      }));
      this.rows.set(k, list);
    }
    return list;
  }

  check(ecosystem: string, version: string | null, e: AffectedEntry): AffectedCheck {
    const k = version === null ? null : `${e.rowId}\u0000${ecosystem}\u0000${version}`;
    if (k !== null) {
      const hit = this.checkMemo.get(k);
      if (hit) return hit;
    }
    let c: AffectedCheck;
    try {
      c = this.scanner.isAffected(ecosystem, version, { ranges: e.ranges, versions: e.versions });
    } catch {
      // a scheme that cannot evaluate this entry must not hide it
      c = { affected: true, confidence: "needs_review", fixedVersion: null, matchedRange: null };
    }
    if (k !== null && this.checkMemo.size < 500_000) this.checkMemo.set(k, c);
    return c;
  }

  /**
   * The work of match() (and of its S-02 clean-fix search) cut into small units: each yield is one entry check or
   * one candidate version. Running it to the end fills the memos, so match() afterwards is cheap. Lets a background
   * rematch give the event loop back inside a package with hundreds of advisories (django, apache-airflow).
   */
  *matchSteps(ecosystem: string, name: string, version: string | null, filter?: (ecosystemFull: string) => boolean): Generator<void> {
    let maxFixed: string | null = null;
    let affected = false;
    for (const e of this.entries(ecosystem, name)) {
      if (filter && !filter(e.ecosystemFull)) continue;
      const meta = this.advisory(e.advisoryId);
      if (meta && !meta.withdrawn) {
        const c = this.check(ecosystem, version, e);
        if (c.affected) {
          affected = true;
          if (c.fixedVersion && (maxFixed === null || this.compare(ecosystem, c.fixedVersion, maxFixed) > 0)) maxFixed = c.fixedVersion;
        }
      }
      yield;
    }
    if (!affected || this.blocking(ecosystem, name).length === 0) return;
    // clean-fix search: candidates in ascending order until a clean one at or above every fix (what merge asks)
    const allowPre = this.allowPrerelease(ecosystem, version);
    let tried = 0;
    const fixes = this.knownFixes(ecosystem, name);
    // same order as cleanFixed (U-28): stable releases first
    for (const v of [...fixes.filter((x) => !this.isPrerelease(ecosystem, x)), ...(allowPre ? fixes.filter((x) => this.isPrerelease(ecosystem, x)) : [])]) {
      if (version !== null && this.compare(ecosystem, v, version) <= 0) continue;
      if (++tried > 300) break;
      const clean = this.isClean(ecosystem, name, v);
      yield;
      if (clean && (maxFixed === null || this.compare(ecosystem, v, maxFixed) >= 0)) break;
    }
  }

  compare(ecosystem: string, a: string, b: string): number {
    try {
      const s = this.scanner.scheme(ecosystem);
      if (s.valid(a) && s.valid(b)) return s.compare(a, b);
    } catch {
      // fall through
    }
    return a.localeCompare(b, "en", { numeric: true });
  }

  // ---------------------------------------------------------------- release lines (fixes for several branches)

  /** Release line of a version of the package in its scheme; null when unknown (scheme without lines, bad version). */
  lineOf(ecosystem: string, name: string, version: string | null): string | null {
    if (version === null) return null;
    const k = ecosystem + "\u0000" + name + "\u0000" + version;
    const hit = this.lineMemo.get(k);
    if (hit !== undefined) return hit;
    let line: string | null = null;
    try {
      if (this.scanner.scheme(ecosystem).valid(version)) line = releaseLine(ecosystem, version, normalizeName(ecosystem, name), this.scanner);
    } catch {
      line = null;
    }
    if (this.lineMemo.size < 200_000) this.lineMemo.set(k, line);
    return line;
  }

  private entriesByAdvisory(ecosystem: string, name: string): Map<string, AffectedEntry[]> {
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name);
    let m = this.byAdv.get(k);
    if (!m) {
      m = new Map();
      for (const e of this.entries(ecosystem, name)) {
        let l = m.get(e.advisoryId);
        if (!l) m.set(e.advisoryId, (l = []));
        l.push(e);
      }
      this.byAdv.set(k, m);
    }
    return m;
  }

  /** Fixed versions one advisory lists for the package (all its entries, never GIT hashes), with their lines. */
  advisoryFixes(ecosystem: string, name: string, advisoryId: string): Array<{ v: string; line: string | null }> {
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name) + "\u0000" + advisoryId;
    let list = this.advFixMemo.get(k);
    if (!list) {
      const set = new Set<string>();
      for (const e of this.entriesByAdvisory(ecosystem, name).get(advisoryId) ?? []) {
        for (const f of e.fixed) set.add(f);
        for (const r of e.ranges) if (r.type !== "GIT") for (const ev of r.events ?? []) if (ev.fixed) set.add(ev.fixed);
      }
      list = [...set].filter((v) => typeof v === "string" && !looksLikeCommit(v)).map((v) => ({ v, line: this.lineOf(ecosystem, name, v) }));
      this.advFixMemo.set(k, list);
    }
    return list;
  }

  /** The advisory lists fixes for two or more release lines of the package (a multi-branch record). */
  multiBranch(ecosystem: string, name: string, advisoryId: string): boolean {
    const lines = new Set<string>();
    for (const f of this.advisoryFixes(ecosystem, name, advisoryId)) if (f.line !== null) lines.add(f.line);
    return lines.size >= 2;
  }

  /**
   * Same release line: entry e (advisory X) affects `version`, but another record of the same vulnerability (it
   * shares an id with X) lists fixes for several release lines, one of them on the version's own line at or below
   * it, and none of its entries affects the version; X itself lists no fix on that line. X then only misses the
   * branch fix (an older or coarser record: "< 5.1.3" where the branch record says "< 4.2.9, >= 5.0.0 < 5.1.3"),
   * so its claim on this version is set aside. Never for a malicious record; unknown lines change nothing.
   */
  superseded(ecosystem: string, name: string, e: AffectedEntry, version: string | null): boolean {
    if (version === null) return false;
    const mk = e.rowId + "\u0000" + version;
    const memo = this.supersededMemo.get(mk);
    if (memo !== undefined) return memo;
    let out = false;
    const line = this.lineOf(ecosystem, name, version);
    const x = this.advisory(e.advisoryId);
    if (line !== null && x && !x.malicious && !this.advisoryFixes(ecosystem, name, x.id).some((f) => f.line === line)) {
      const xIds = new Set(x.ids.map((i) => i.toUpperCase()));
      for (const [yId, yEntries] of this.entriesByAdvisory(ecosystem, name)) {
        if (yId === x.id) continue;
        const y = this.advisory(yId);
        if (!y || y.withdrawn || y.malicious || !y.ids.some((i) => xIds.has(i.toUpperCase()))) continue;
        if (!this.multiBranch(ecosystem, name, yId)) continue;
        if (!this.advisoryFixes(ecosystem, name, yId).some((f) => f.line === line && this.compare(ecosystem, f.v, version) <= 0)) continue;
        if (yEntries.some((ye) => this.check(ecosystem, version, ye).affected)) continue;
        out = true;
        break;
      }
    }
    if (this.supersededMemo.size < 200_000) this.supersededMemo.set(mk, out);
    return out;
  }

  /** A confirmed hit of e on version that a branch record of the same vulnerability overrides (see superseded). */
  private hitSetAside(ecosystem: string, name: string, e: AffectedEntry, version: string, c: AffectedCheck): boolean {
    return c.affected && c.confidence === "confirmed" && this.superseded(ecosystem, name, e, version);
  }

  /** Lowest fix the advisory lists on the version's own release line above it; null when none or line unknown. */
  lineFix(ecosystem: string, name: string, advisoryId: string, version: string | null): string | null {
    const line = this.lineOf(ecosystem, name, version);
    if (line === null || version === null) return null;
    let best: string | null = null;
    for (const f of this.advisoryFixes(ecosystem, name, advisoryId)) {
      if (f.line !== line || this.compare(ecosystem, f.v, version) <= 0) continue;
      if (best === null || this.compare(ecosystem, f.v, best) < 0) best = f.v;
    }
    return best;
  }

  /**
   * Entries that rule a version out as an upgrade target (S-02): malicious-package records and known high or
   * critical advisories of the package, not withdrawn.
   */
  blocking(ecosystem: string, name: string): AffectedEntry[] {
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name);
    let list = this.blockers.get(k);
    if (!list) {
      list = this.entries(ecosystem, name).filter((e) => {
        const m = this.advisory(e.advisoryId);
        return !!m && !m.withdrawn && (m.malicious || m.severity === "critical" || m.severity === "high");
      });
      this.blockers.set(k, list);
    }
    return list;
  }

  /**
   * No malicious record and no known high/critical advisory flags this version. U-28: an entry whose range cannot be
   * evaluated for it (affected with needs_review) flags it too: a version is never proposed on a guess.
   */
  isClean(ecosystem: string, name: string, version: string): boolean {
    if (looksLikeCommit(version)) return false;
    const blockers = this.blocking(ecosystem, name);
    if (blockers.length === 0) return true;
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name) + "\u0000" + version;
    let v = this.clean.get(k);
    if (v === undefined) {
      v = blockers.every((e) => {
        const c = this.check(ecosystem, version, e);
        return !c.affected || this.hitSetAside(ecosystem, name, e, version, c);
      });
      this.clean.set(k, v);
    }
    return v;
  }

  /** U-28: some non-withdrawn entry of the package cannot say whether this version is affected (needs_review). */
  unsure(ecosystem: string, name: string, version: string): boolean {
    for (const e of this.entries(ecosystem, name)) {
      const m = this.advisory(e.advisoryId);
      if (!m || m.withdrawn) continue;
      const c = this.check(ecosystem, version, e);
      if (c.affected && c.confidence !== "confirmed") return true;
    }
    return false;
  }

  /** Every fixed version known for the package (all its entries), sorted ascending, cached. */
  knownFixes(ecosystem: string, name: string): string[] {
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name);
    let list = this.fixes.get(k);
    if (!list) {
      const cands = new Set<string>();
      for (const e of this.entries(ecosystem, name)) {
        for (const f of e.fixed) cands.add(f);
        // GIT ranges carry commit hashes, not versions: a hash is "clean" for every advisory and must never be offered
        for (const r of e.ranges) if (r.type !== "GIT") for (const ev of r.events) if (ev.fixed) cands.add(ev.fixed);
      }
      // only strings the ecosystem's scheme reads as a version (a 40-hex hash or free text is not an upgrade target)
      let valid: (v: string) => boolean = () => true;
      try {
        const s = this.scanner.scheme(ecosystem);
        valid = (v) => s.valid(v);
      } catch {
        // unknown scheme: keep the candidates, compare() falls back to a text order
      }
      list = [...cands].filter((v) => !looksLikeCommit(v) && valid(v)).sort((a, b) => this.compare(ecosystem, a, b));
      this.fixes.set(k, list);
    }
    return list;
  }

  /** N-17: the version is a pre-release in the ecosystem's scheme (memoised). */
  isPrerelease(ecosystem: string, version: string): boolean {
    const k = ecosystem + "\u0000" + version;
    let v = this.preMemo.get(k);
    if (v === undefined) {
      v = looksPrerelease(ecosystem, version, this.scanner);
      if (this.preMemo.size < 200_000) this.preMemo.set(k, v);
    }
    return v;
  }

  /** Pre-releases may be offered only to a component that is on a pre-release already (N-17). */
  allowPrerelease(ecosystem: string, current: string | null): boolean {
    return current !== null && this.isPrerelease(ecosystem, current);
  }

  /**
   * No entry of the package touches this version: no confirmed match of any non-withdrawn advisory (whatever its
   * severity) and no match at all of a malicious record (an unevaluable malicious range counts as a match).
   */
  untouched(ecosystem: string, name: string, version: string): boolean {
    const pk = ecosystem + "\u0000" + normalizeName(ecosystem, name);
    const k = pk + "\u0000" + version;
    const memo = this.untouchedMemo.get(k);
    if (memo !== undefined) return memo;
    let list = this.order.get(pk);
    if (!list) {
      list = this.entries(ecosystem, name).filter((e) => {
        const m = this.advisory(e.advisoryId);
        return !!m && !m.withdrawn;
      });
      this.order.set(pk, list);
    }
    let ok = true;
    for (let i = 0; i < list.length; i++) {
      const e = list[i]!;
      const c = this.check(ecosystem, version, e);
      if (c.affected && (c.confidence === "confirmed" || this.advisory(e.advisoryId)?.malicious) && !this.hitSetAside(ecosystem, name, e, version, c)) {
        ok = false;
        // move to front: neighbouring candidates are usually touched by the same entry
        if (i > 0) {
          list.splice(i, 1);
          list.unshift(e);
        }
        break;
      }
    }
    if (this.untouchedMemo.size < 200_000) this.untouchedMemo.set(k, ok);
    return ok;
  }

  /**
   * The given fixed version when it is clean, else the lowest clean fixed version above it known for the
   * package, else null ("no_clean_version"). Never a version a MAL-* record marks. Without allowPre a pre-release
   * is never returned (N-17): the next clean release above it is.
   */
  cleanFixed(ecosystem: string, name: string, fixed: string, allowPre = true): string | null {
    if (looksLikeCommit(fixed)) return null;
    const k = ecosystem + "\u0000" + normalizeName(ecosystem, name) + "\u0000" + fixed + "\u0000" + (allowPre ? "1" : "0");
    if (this.cleanFix.has(k)) return this.cleanFix.get(k)!;
    // U-28: a clean stable release always wins over a pre-release, also for a component on a pre-release
    const above = [fixed, ...this.knownFixes(ecosystem, name).filter((v) => this.compare(ecosystem, v, fixed) > 0)];
    const stable = above.filter((v) => !this.isPrerelease(ecosystem, v));
    const pre = allowPre ? above.filter((v) => this.isPrerelease(ecosystem, v)) : [];
    let found: string | null = null;
    for (const list of [stable, pre]) {
      let tried = 0;
      for (const v of list) {
        if (++tried > 300) break;
        if (this.isClean(ecosystem, name, v)) {
          found = v;
          break;
        }
      }
      if (found !== null) break;
    }
    this.cleanFix.set(k, found);
    return found;
  }

  /** Every non-withdrawn advisory that affects (ecosystem, name, version), merged by shared ids. */
  match(ecosystem: string, name: string, version: string | null, filter?: (ecosystemFull: string) => boolean, filterKey?: string): HitGroup[] {
    // memo (a background rematch warms it in small slices, then reconciles in one short transaction)
    const mk = filter && filterKey === undefined ? null : `${ecosystem}\u0000${name}\u0000${version ?? ""}\u0000${filterKey ?? ""}`;
    if (mk !== null) {
      const hit = this.matchMemo.get(mk);
      if (hit) return hit;
    }
    const groups = this.matchRaw(ecosystem, name, version, filter);
    if (mk !== null && this.matchMemo.size < 200_000) this.matchMemo.set(mk, groups);
    return groups;
  }

  private matchRaw(ecosystem: string, name: string, version: string | null, filter?: (ecosystemFull: string) => boolean): HitGroup[] {
    const perAdv = new Map<string, { meta: AdvisoryMeta; check: AffectedCheck }>();
    for (const e of this.entries(ecosystem, name)) {
      if (filter && !filter(e.ecosystemFull)) continue;
      const meta = this.advisory(e.advisoryId);
      if (!meta || meta.withdrawn) continue;
      let c = this.check(ecosystem, version, e);
      if (!c.affected) continue;
      // a coarser record of a vulnerability whose branch record says this version's line is fixed (same line)
      if (version !== null && this.hitSetAside(ecosystem, name, e, version, c)) continue;
      // needs_review falls back to the highest fix; with a readable version, the fix on its own line is the answer
      if (c.confidence !== "confirmed" && c.fixedVersion) {
        const lf = this.lineFix(ecosystem, name, meta.id, version);
        if (lf !== null && lf !== c.fixedVersion) c = { ...c, fixedVersion: lf };
      }
      const prev = perAdv.get(meta.id);
      if (!prev) perAdv.set(meta.id, { meta, check: c });
      else if (prev.check.confidence !== "confirmed" && c.confidence === "confirmed") perAdv.set(meta.id, { meta, check: c });
    }
    return this.merge(ecosystem, [...perAdv.values()], name, version);
  }

  /**
   * Union of hits whose id sets intersect (GHSA-x and PYSEC-y both aliasing CVE-z become one). `version` is the
   * component's version: a pre-release fix is offered only to a component on a pre-release (N-17).
   */
  merge(ecosystem: string, hits: Array<{ meta: AdvisoryMeta; check: AffectedCheck }>, name?: string, version: string | null = null): HitGroup[] {
    if (hits.length === 0) return [];
    const allowPre = this.allowPrerelease(ecosystem, version);
    const parent = hits.map((_, i) => i);
    const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i]!)));
    const owner = new Map<string, number>();
    hits.forEach((h, i) => {
      for (const id of h.meta.ids) {
        const k = id.toUpperCase();
        const o = owner.get(k);
        if (o === undefined) owner.set(k, i);
        else parent[find(i)] = find(o);
      }
    });
    const groups = new Map<number, Array<{ meta: AdvisoryMeta; check: AffectedCheck }>>();
    hits.forEach((h, i) => {
      const r = find(i);
      let g = groups.get(r);
      if (!g) groups.set(r, (g = []));
      g.push(h);
    });
    const out: HitGroup[] = [];
    for (const members of groups.values()) {
      const advisoryIds = members.map((m) => m.meta.id).sort();
      const ids = [...new Set(members.flatMap((m) => m.meta.ids))].sort();
      let severity: Severity = "unknown";
      let cvss: number | null = null;
      let confidence: Confidence = "needs_review";
      let fixed: string | null = null;
      let kev = false;
      let epss: number | null = null;
      let malicious = false;
      for (const m of members) {
        severity = maxSeverity(severity, m.meta.severity);
        if (m.meta.cvssScore !== null && (cvss === null || m.meta.cvssScore > cvss)) cvss = m.meta.cvssScore;
        confidence = bestConfidence(confidence, m.check.confidence);
        // U-28: a commit hash is never a version (any ecosystem)
        if (m.check.fixedVersion && !looksLikeCommit(m.check.fixedVersion) && (fixed === null || this.compare(ecosystem, m.check.fixedVersion, fixed) > 0)) fixed = m.check.fixedVersion;
        kev ||= m.meta.kev;
        if (m.meta.epss !== null && (epss === null || m.meta.epss > epss)) epss = m.meta.epss;
        malicious ||= m.meta.malicious;
      }
      // Same release line: when a member that fixes the component on its own line lists fixes for several lines,
      // members whose fix lies on another line only miss the branch fix; the group's
      // fix is the highest of the own-line fixes (4.2.1 -> 4.2.9, not 5.1.3). Unknown line: the highest fix, as before.
      if (name !== undefined && version !== null && members.length > 1) {
        const line = this.lineOf(ecosystem, name, version);
        if (line !== null) {
          const fixOf = (m: { check: AffectedCheck }) => (m.check.fixedVersion && !looksLikeCommit(m.check.fixedVersion) ? m.check.fixedVersion : null);
          const own = members.filter((m) => {
            const f = fixOf(m);
            return f !== null && this.lineOf(ecosystem, name, f) === line;
          });
          const other = members.some((m) => {
            const f = fixOf(m);
            return f !== null && this.lineOf(ecosystem, name, f) !== line;
          });
          if (own.length && other && own.some((m) => this.multiBranch(ecosystem, name, m.meta.id))) {
            fixed = null;
            for (const m of own) {
              const f = fixOf(m)!;
              if (fixed === null || this.compare(ecosystem, f, fixed) > 0) fixed = f;
            }
          }
        }
      }
      const refId = malicious ? (advisoryIds.find((i) => /^MAL-/i.test(i)) ?? preferredId(advisoryIds)) : preferredId(advisoryIds);
      const ref = members.find((m) => m.meta.id === refId) ?? members[0]!;
      out.push({
        refId,
        groupId: malicious ? refId : preferredId(ids),
        advisoryIds,
        ids,
        severity: malicious && severity === "unknown" ? "critical" : severity,
        cvssScore: cvss,
        malicious,
        kev,
        epss,
        confidence,
        // S-02: the upgrade target must not be a version another record calls malicious (or high/critical)
        fixedVersion:
          malicious || fixed === null
            ? null
            : name !== undefined
              ? this.cleanFixed(ecosystem, name, fixed, allowPre)
              : !allowPre && this.isPrerelease(ecosystem, fixed)
                ? null
                : fixed,
        matchedRange: ref.check.matchedRange,
        summary: ref.meta.summary,
      });
    }
    return out;
  }
}
