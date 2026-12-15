// Questions about the public data: package checks, technology checks, the explorer, advisory cards, stats.

import type { Db } from "../core/db.ts";
import { parseJson } from "../core/db.ts";
import { LIMITS } from "../core/config.ts";
import type { AdvisoryDetail, AdvisoryListItem, AdvisorySearch, FeedsModule, Page, ScannerModule, Stats } from "../core/contracts.ts";
import { advisoryLink, normalizeName, registryLink, resolveEcosystem } from "../core/ecosystems.ts";
import {
  CzujkaError,
  type AffectedRow,
  type AliasRow,
  type Component,
  type FeedInfo,
  type FindingStatus,
  type KevRow,
  type LookalikeNote,
  type OsvRange,
  type PackageCheck,
  type PackageHit,
  type PackageQuery,
  type ReferenceRow,
  type Severity,
  type TechCheck,
} from "../core/types.ts";
import { bestCwe, bestScore, CveDataQuery, cpeCovers, cpePairs, cpeRangeText, severityOfScore, type CpeRow } from "./cvedata.ts";
import { buildFtsQuery } from "./fts.ts";
import { AFFECTS_ME, TOTAL_CAP, fastSearch, type AdvisoryPage, type SearchParams, type SearchResult } from "./query.ts";
import type { SearchIndex } from "./search.ts";
import type { StatsJob } from "./stats.ts";
import type { LookalikeIndex } from "./lookalike.ts";
import { EolIndex, Matcher, describeRange, eolStatusOf, type HitGroup, type Queries } from "./match.ts";
import { crossesMajor } from "./versions.ts";
import {
  DAY_MS,
  PRIORITIES,
  SEVERITIES,
  SEVERITY_RANK,
  clampLimit,
  clampOffset,
  cveIds,
  dateToMs,
  emptyPriorityCounts,
  hostOf,
  idVariants,
  isIsoDate,
  likeContains,
  localDate,
  maxSeverity,
  safeHttps,
} from "./util.ts";

export interface PublicCtx {
  db: Db;
  q: Queries;
  scanner: ScannerModule;
  feeds: FeedsModule;
  now(): number;
  /** Search helpers (migration 2). Absent or not ready: the old queries are used. */
  search?: SearchIndex;
  /** Well-known package names for typosquatting hints. Absent or not read yet: no hint (it is informational). */
  lookalike?: LookalikeIndex;
}

const bad = (field: string, code = "validation.invalid"): never => {
  throw new CzujkaError(code, 400, { field });
};

/** OSV feed of an ecosystem, by label ("osv:npm" style ids). */
export function osvFeedFor(list: FeedInfo[], ecosystem: string): FeedInfo | null {
  return list.find((f) => f.sourceId === "osv" && (f.label === ecosystem || f.id === `osv:${ecosystem}`)) ?? null;
}

const REF_ORDER: Record<string, number> = { ADVISORY: 0, FIX: 1 };

export class PublicData {
  private refsOf;
  private advSummary;
  private pkgsOf;

  constructor(private c: PublicCtx) {
    this.refsOf = c.db.query<{ type: string; url: string }, [string]>("SELECT type, url FROM reference WHERE advisory_id = ?");
    this.advSummary = c.db.query<{ summary: string | null }, [string]>("SELECT summary FROM advisory WHERE id = ?");
    this.pkgsOf = c.db.query<{ ecosystem: string; name: string }, [string]>("SELECT DISTINCT ecosystem, name FROM affected WHERE advisory_id = ? LIMIT 20");
  }

  /** Direct links for a set of advisories: own pages first, then ADVISORY, FIX, then the rest. https only, unique. */
  links(advisoryIds: string[], extraIds: string[] = [], max = 30): Array<{ label: string; url: string; type: string }> {
    const out: Array<{ label: string; url: string; type: string }> = [];
    const seen = new Set<string>();
    const push = (url: string, type: string) => {
      const u = safeHttps(url);
      if (!u || seen.has(u) || out.length >= max) return;
      seen.add(u);
      out.push({ label: hostOf(u), url: u, type });
    };
    for (const id of advisoryIds) push(advisoryLink(id), "ADVISORY");
    const refs: Array<{ type: string; url: string }> = [];
    for (const id of advisoryIds) refs.push(...this.refsOf.all(id));
    refs.sort((a, b) => (REF_ORDER[a.type] ?? 2) - (REF_ORDER[b.type] ?? 2));
    for (const r of refs) push(r.url, r.type);
    for (const id of cveIds(extraIds)) push(advisoryLink(id), "ALIAS");
    return out;
  }

  // ------------------------------------------------------------ check_packages

  checkPackages(queries: PackageQuery[]): PackageCheck[] {
    if (!Array.isArray(queries)) bad("packages", "validation.type");
    if (queries.length > LIMITS.maxBatchPackages) throw new CzujkaError("check.too_many", 400, { max: LIMITS.maxBatchPackages });
    const matcher = new Matcher(this.c.q, this.c.scanner);
    let feedList: FeedInfo[] = [];
    try {
      feedList = this.c.feeds.list();
    } catch {
      feedList = [];
    }
    // a check never switches feeds on: the set of downloads does not depend on what is asked
    return queries.map((raw, i) => this.checkOne(raw, `packages[${i}]`, matcher, feedList));
  }

  private checkOne(raw: PackageQuery, field: string, matcher: Matcher, feedList: FeedInfo[]): PackageCheck {
    if (typeof raw !== "object" || raw === null) bad(field, "validation.type");
    if (typeof raw.ecosystem !== "string" || !raw.ecosystem.trim() || raw.ecosystem.length > 50) bad(`${field}.ecosystem`);
    if (typeof raw.name !== "string" || !raw.name.trim() || raw.name.length > 300) bad(`${field}.name`);
    if (raw.version !== undefined && raw.version !== null && (typeof raw.version !== "string" || raw.version.length > 100)) bad(`${field}.version`);
    const version = typeof raw.version === "string" && raw.version.trim() ? raw.version.trim() : null;
    const query: PackageQuery = { ecosystem: raw.ecosystem, name: raw.name, version };
    const eco = resolveEcosystem(raw.ecosystem);
    if (!eco) return { query, verdict: "unknown_ecosystem", severity: "unknown", hits: [], safeVersion: null, feedAgeMinutes: null, notes: ["ecosystem.unknown"] };
    const name = normalizeName(eco.id, raw.name);
    const notes: string[] = [];
    const now = this.c.now();
    const feed = osvFeedFor(feedList, eco.id);
    const missing = !feed || !feed.enabled || feed.lastSuccessAt === null;
    if (missing) notes.push("feed.missing");
    if (feed && !feed.enabled) notes.push("feed_disabled_by_user");
    const feedAgeMinutes = feed?.lastSuccessAt ? Math.max(0, Math.floor((now - feed.lastSuccessAt) / 60_000)) : null;
    if (feed && (feed.status === "stale" || (feedAgeMinutes !== null && feedAgeMinutes > 3 * feed.intervalMinutes))) notes.push("feed.stale");
    if (feed?.status === "error") notes.push("feed.error");

    let groups: HitGroup[];
    if (version) {
      let valid = true;
      try {
        valid = this.c.scanner.scheme(eco.id).valid(version);
      } catch {
        valid = false;
      }
      if (!valid) notes.push("version.unparsed");
      groups = matcher.match(eco.id, name, version);
    } else {
      notes.push("version.missing");
      groups = this.packageLevel(matcher, eco.id, name);
    }
    const hits = groups.map((g) => this.toHit(g)).sort(compareHits);
    const severity = hits.reduce<Severity>((s, h) => maxSeverity(s, h.severity), "unknown");
    const verdict = hits.some((h) => h.malicious) ? "malicious" : hits.length ? "vulnerable" : missing ? "feed_missing" : "clean";
    const safeVersion = verdict === "malicious" ? null : this.safeVersion(matcher, eco.id, name, version, groups, notes);
    if (verdict === "vulnerable" && safeVersion === null) notes.push("no_clean_version");
    const lookalike = this.lookalikeOf(eco.id, raw.name);
    if (lookalike) notes.push(`name.lookalike:${lookalike.name}`);
    return { query, verdict, severity, hits, safeVersion, feedAgeMinutes, notes, lookalike };
  }

  /** Typosquatting hint (lookalike.ts): informational, so a failure only drops the hint. */
  private lookalikeOf(ecosystem: string, name: string): LookalikeNote | null {
    try {
      return this.c.lookalike?.check(ecosystem, name) ?? null;
    } catch {
      return null;
    }
  }

  /** No version given: report what holds for every version (malicious, or no fix at all), as needs_review. */
  private packageLevel(matcher: Matcher, ecosystem: string, name: string): HitGroup[] {
    const hits = [];
    const seen = new Set<string>();
    for (const e of matcher.entries(ecosystem, name)) {
      const meta = matcher.advisory(e.advisoryId);
      if (!meta || meta.withdrawn || seen.has(meta.id)) continue;
      const unfixed = e.fixed.length === 0 && !e.ranges.some((r) => r.events.some((ev) => ev.fixed !== undefined || ev.last_affected !== undefined));
      if (!meta.malicious && !unfixed) continue;
      seen.add(meta.id);
      hits.push({ meta, check: { affected: true, confidence: "needs_review" as const, fixedVersion: null, matchedRange: null } });
    }
    return matcher.merge(ecosystem, hits);
  }

  /**
   * The smallest step out of every known problem: candidates are the fixed versions known for the package (all its
   * entries, ECOSYSTEM/SEMVER ranges, never GIT hashes, only valid versions of the scheme), above the current one,
   * in ascending order; the first that NO entry touches wins (no confirmed advisory of any severity, no malicious
   * record), so django 2.2.10 gets the lowest clean version of the lowest line that is still clean, not the
   * newest line. Pre-releases only for a component on a pre-release already (N-17); when only a pre-release would
   * be clean: null and "only_prerelease_fix". A step over a major version adds "major_upgrade".
   */
  private safeVersion(matcher: Matcher, ecosystem: string, name: string, version: string | null, groups: HitGroup[], notes: string[]): string | null {
    // with a version: only when something is confirmed (an unparsed version says nothing about what to leave);
    // without one: the lowest version every known entry leaves alone, as a "use at least" hint
    if (version ? !groups.some((g) => g.confidence === "confirmed") : matcher.entries(ecosystem, name).length === 0) return null;
    let scheme;
    try {
      scheme = this.c.scanner.scheme(ecosystem);
    } catch {
      return null;
    }
    const current = version && scheme.valid(version) ? version : null;
    const allowPre = matcher.allowPrerelease(ecosystem, version);
    const above = matcher.knownFixes(ecosystem, name).filter((v) => !current || scheme.compare(v, current) > 0);
    // U-28: stable releases first, also for a component on a pre-release; a pre-release only when no stable is clean
    const stable = above.filter((v) => !matcher.isPrerelease(ecosystem, v));
    const releases = allowPre ? [...stable, ...above.filter((v) => matcher.isPrerelease(ecosystem, v))] : stable;
    for (const v of releases.slice(0, 300)) {
      if (!matcher.untouched(ecosystem, name, v)) continue;
      // U-28: an entry that cannot be evaluated for this version is never skipped: no proposal, a note instead
      if (matcher.unsure(ecosystem, name, v)) {
        notes.push("needs_review");
        return null;
      }
      if (crossesMajor(current, v)) notes.push("major_upgrade");
      return v;
    }
    if (!allowPre && releases.length < above.length) {
      for (const v of above.filter((x) => matcher.isPrerelease(ecosystem, x)).slice(0, 300)) {
        if (matcher.untouched(ecosystem, name, v)) {
          notes.push("only_prerelease_fix");
          break;
        }
      }
    }
    return null;
  }

  private toHit(g: HitGroup): PackageHit {
    return {
      advisoryId: g.refId,
      aliases: g.ids.filter((i) => i !== g.refId),
      summary: g.summary,
      severity: g.severity,
      cvssScore: g.cvssScore,
      malicious: g.malicious,
      kev: g.kev,
      epss: g.epss,
      fixedVersion: g.fixedVersion,
      confidence: g.confidence,
      links: this.links([g.refId, ...g.advisoryIds.filter((i) => i !== g.refId)], g.ids, 5).map((l) => l.url),
    };
  }

  // ------------------------------------------------------------ check_technology

  checkTechnology(name: string, version: string | null): TechCheck {
    if (typeof name !== "string" || !name.trim() || name.length > 100) bad("name");
    if (version !== null && version !== undefined && (typeof version !== "string" || version.length > 100)) bad("version");
    const v = typeof version === "string" && version.trim() ? version.trim() : null;
    const n = name.trim();
    const eol = new EolIndex(this.c.q);
    const prod = eol.product(n);
    const res: TechCheck = { query: { name: n, version: v }, product: null, cycle: null, status: "unknown", eolFrom: null, latest: null, kev: [], links: [] };
    const links: string[] = [];
    if (prod) {
      res.product = prod.product;
      const cycle = eol.cycleFor(prod.product, v);
      if (cycle) {
        res.cycle = cycle.cycle;
        res.status = eolStatusOf(cycle, this.c.now()) ?? "supported";
        res.eolFrom = cycle.eolFrom;
        res.latest = cycle.latest;
        if (cycle.link) links.push(cycle.link);
      } else {
        res.latest = eol.newestSupported(prod.product)?.latest ?? null;
      }
      const newest = eol.newestSupported(prod.product);
      res.newestSupported = newest ? { cycle: newest.cycle, latest: newest.latest ?? null } : null;
      links.unshift(prod.link ?? `https://endoflife.date/${encodeURIComponent(prod.product)}`);
    }
    const terms = new Set([n.toLowerCase()]);
    if (prod) terms.add(prod.label.toLowerCase());
    const patterns = [...terms].filter((t) => t.length >= 3);
    if (patterns.length) {
      const where = patterns.map(() => "(lower(product) LIKE ? ESCAPE '\\' OR lower(vendor || ' ' || product) LIKE ? ESCAPE '\\')").join(" OR ");
      const params = patterns.flatMap((p) => [likeContains(p), likeContains(p)]);
      const rows = this.c.db
        .query<{ cve_id: string; name: string; date_added: string; ransomware: number }, string[]>(
          `SELECT cve_id, name, date_added, ransomware FROM kev WHERE ${where} ORDER BY date_added DESC, cve_id LIMIT 50`,
        )
        .all(...params);
      res.kev = rows.map((r) => ({ cveId: r.cve_id, name: r.name, dateAdded: r.date_added, ransomware: !!r.ransomware }));
      if (rows.length) links.push("https://www.cisa.gov/known-exploited-vulnerabilities-catalog");
    }
    this.cpeMatches(res, n, prod, v);
    res.links = [...new Set(links.map((l) => safeHttps(l)).filter((l): l is string => !!l))];
    return res;
  }

  /**
   * NVD CPE ranges that cover this product version (cvedata.ts): information for a person or an agent choosing a
   * version, always needs_review, never a finding. Needs NVD data and a version with at least two numbers.
   */
  private cpeMatches(res: TechCheck, name: string, prod: { product: string; label: string } | null, version: string | null): void {
    const v = version?.replace(/^v(?=\d)/i, "") ?? null;
    if (!v || !/^\d+(\.\d+)+/.test(v)) return;
    if (!this.c.db.query("SELECT 1 FROM cve_cpe LIMIT 1").get()) return;
    const pairs = cpePairs([name, ...(prod ? [prod.product, prod.label] : [])]);
    const q = this.c.db.query<CpeRow, [string, string]>(
      "SELECT cve_id, vendor, product, version, start_incl, start_excl, end_incl, end_excl FROM cve_cpe WHERE product = ? AND vendor = ? LIMIT 20000",
    );
    const hits = new Map<string, { cpe: string; range: string }>();
    for (const [vendor, product] of pairs) {
      for (const row of q.all(product, vendor)) {
        if (!hits.has(row.cve_id) && cpeCovers(row, v)) hits.set(row.cve_id, { cpe: `${row.vendor}:${row.product}`, range: cpeRangeText(row) });
      }
    }
    const info = this.c.db.query<{ state: string | null; cvss3_score: number | null; cvss4_score: number | null }, [string]>(
      "SELECT state, cvss3_score, cvss4_score FROM cve_info WHERE cve_id = ? AND feed_id = 'nvd'",
    );
    const list: NonNullable<TechCheck["cves"]> = [];
    for (const [cveId, h] of hits) {
      const i = info.get(cveId);
      if (i && /^rejected$/i.test(i.state ?? "")) continue;
      const score = i?.cvss3_score ?? i?.cvss4_score ?? null;
      list.push({ cveId, severity: score === null ? "unknown" : severityOfScore(score), cvssScore: score, kev: !!this.c.q.kevById.get(cveId), ...h });
    }
    list.sort((a, b) => Number(b.kev) - Number(a.kev) || (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || b.cveId.localeCompare(a.cveId));
    res.cves = list.slice(0, 50);
    res.cvesTotal = list.length;
  }

  // ------------------------------------------------------------ explorer

  searchAdvisories(s: AdvisorySearch): AdvisoryPage {
    const p = this.parseSearch(s);
    if (p.empty) return { items: [], total: 0, limit: p.limit, offset: p.offset };
    const res = this.c.search?.ready ? fastSearch(this.c.db, this.c.search, p) : this.legacySearch(p);
    const hits = this.localHitCounts();
    const matcher = new Matcher(this.c.q, this.c.scanner);
    const one = this.c.db.query<
      { id: string; source: string; summary: string | null; published: number | null; modified: number | null; withdrawn: number | null; severity: string; cvss_score: number | null; cwe: string; malicious: number },
      [string]
    >("SELECT id, source, summary, published, modified, withdrawn, severity, cvss_score, cwe, malicious FROM advisory WHERE id = ?");
    const items: AdvisoryListItem[] = [];
    for (const id of res.ids) {
      const r = one.get(id);
      if (!r) continue;
      const meta = matcher.advisory(r.id);
      items.push({
        id: r.id,
        source: r.source,
        summary: r.summary,
        published: r.published,
        modified: r.modified,
        withdrawn: r.withdrawn,
        severity: r.severity as Severity,
        cvssScore: r.cvss_score,
        cwe: parseJson<string[]>(r.cwe, []),
        malicious: !!r.malicious,
        aliases: meta?.aliases ?? [],
        kev: meta?.kev ?? false,
        epss: meta?.epss ?? null,
        packages: this.pkgsOf.all(r.id),
        localHits: hits.get(r.id) ?? 0,
      });
    }
    const out: AdvisoryPage = { items, total: res.total, limit: p.limit, offset: p.offset };
    if (res.totalCapped) out.totalCapped = true;
    if (res.totalApprox) out.totalApprox = true;
    if (res.rankApprox) out.rankApprox = true;
    if (res.partial) out.partial = true;
    return out;
  }

  /** Validates an explorer query into plain values. Throws CzujkaError(400) like before. */
  private parseSearch(s: AdvisorySearch): SearchParams {
    if (typeof s !== "object" || s === null) bad("query", "validation.type");
    const p: SearchParams = {
      limit: clampLimit(s.limit, 50, LIMITS.maxPageSize),
      offset: clampOffset(s.offset),
      q: typeof s.q === "string" ? s.q.trim().slice(0, 500) : "",
      match: null,
      idHits: [],
      ecosystem: null,
      pkg: null,
      severity: null,
      kev: null,
      malicious: null,
      epssMin: null,
      cwe: null,
      source: null,
      publishedFrom: null,
      publishedTo: null,
      modifiedFrom: null,
      affectsMe: !!s.affectsMe,
      sort: "modified",
      dir: "DESC",
      empty: false,
    };
    if (p.q) {
      // exact id or alias first
      const idHits = new Set<string>();
      if (/^[A-Za-z][A-Za-z0-9]*-[\w.:-]+$/.test(p.q)) {
        for (const v of idVariants(p.q)) {
          if (this.c.q.advisoryById.get(v)) idHits.add(v);
          for (const a of this.c.q.advisoriesByAlias.all(v)) idHits.add(a.advisory_id);
        }
      }
      p.idHits = [...idHits];
      p.match = buildFtsQuery(p.q);
      if (!p.match && p.idHits.length === 0) p.empty = true;
    }
    if (s.ecosystem !== undefined && s.ecosystem !== null && s.ecosystem !== "") {
      const eco = resolveEcosystem(String(s.ecosystem));
      if (!eco) throw new CzujkaError("ecosystem.unknown", 400, { field: "ecosystem" });
      p.ecosystem = eco.id;
      if (s.package) p.pkg = normalizeName(eco.id, String(s.package));
    } else if (s.package) {
      p.pkg = String(s.package).trim();
    }
    if (s.severity !== undefined) {
      const sev = Array.isArray(s.severity) ? s.severity : [s.severity];
      if (sev.some((x) => !SEVERITIES.includes(x))) bad("severity", "validation.enum");
      if (sev.length) p.severity = [...new Set(sev)];
    }
    if (s.kev === true || s.kev === false) p.kev = s.kev;
    if (s.malicious === true || s.malicious === false) p.malicious = s.malicious;
    if (s.epssMin !== undefined && s.epssMin !== null) {
      if (typeof s.epssMin !== "number" || !(s.epssMin >= 0 && s.epssMin <= 1)) bad("epssMin");
      p.epssMin = s.epssMin;
    }
    if (s.cwe) {
      const m = /^(?:CWE-)?(\d{1,6})$/i.exec(String(s.cwe).trim());
      if (!m) bad("cwe");
      // cwe is a JSON array of quoted ids: the quoted form cannot match a longer id
      p.cwe = `%"CWE-${m![1]}"%`;
    }
    if (s.source) {
      if (!/^[A-Za-z][A-Za-z0-9]{0,19}$/.test(String(s.source))) bad("source");
      p.source = String(s.source).toUpperCase();
    }
    for (const [key, end] of [
      ["publishedFrom", false],
      ["publishedTo", true],
      ["modifiedFrom", false],
    ] as const) {
      const v = s[key];
      if (v === undefined || v === null || v === "") continue;
      if (!isIsoDate(v)) bad(key);
      p[key] = dateToMs(v, end);
    }
    const sort = s.sort ?? (p.q ? "relevance" : "modified");
    if (!["relevance", "published", "modified", "severity", "epss"].includes(sort)) bad("sort", "validation.enum");
    const order = s.order ?? (sort === "relevance" ? "asc" : "desc");
    if (order !== "asc" && order !== "desc") bad("order", "validation.enum");
    p.sort = sort;
    p.dir = order === "asc" ? "ASC" : "DESC";
    return p;
  }

  /** The 0.1 queries straight on advisory (used until the search helpers are built). Slow on a big database. */
  private legacySearch(p: SearchParams): SearchResult {
    const where: string[] = [];
    const params: Array<string | number> = [];
    let from = "advisory adv";
    let rankExpr = "NULL";
    const ctes: string[] = [];
    const cteParams: Array<string | number> = [];
    if (p.q) {
      const parts: string[] = [];
      if (p.match) {
        // materialised: bm25() must run directly on the FTS table, not inside a flattened compound query
        const T = this.c.search?.ftsTable ?? "advisory_fts";
        ctes.push(`fts AS MATERIALIZED (SELECT id, bm25(${T}) AS rank FROM ${T} WHERE ${T} MATCH ?)`);
        parts.push("SELECT id, rank FROM fts");
        cteParams.push(p.match);
      }
      if (p.idHits.length) {
        parts.push("SELECT value AS id, -1e9 AS rank FROM json_each(?)");
        cteParams.push(JSON.stringify(p.idHits));
      }
      ctes.push(`m(id, rank) AS (${parts.join(" UNION ALL ")})`, "mm AS (SELECT id, min(rank) AS rank FROM m GROUP BY id)");
      from = "mm JOIN advisory adv ON adv.id = mm.id";
      rankExpr = "mm.rank";
    }
    if (p.ecosystem) {
      if (p.pkg) {
        where.push("adv.id IN (SELECT advisory_id FROM affected WHERE ecosystem = ? AND name = ?)");
        params.push(p.ecosystem, p.pkg);
      } else {
        where.push("EXISTS (SELECT 1 FROM affected a WHERE a.advisory_id = adv.id AND a.ecosystem = ?)");
        params.push(p.ecosystem);
      }
    } else if (p.pkg) {
      where.push("adv.id IN (SELECT advisory_id FROM affected WHERE name = ? OR name = ?)");
      params.push(p.pkg, p.pkg.toLowerCase());
    }
    if (p.severity) {
      where.push(`adv.severity IN (${p.severity.map(() => "?").join(",")})`);
      params.push(...p.severity);
    }
    const kevSet = "(SELECT cve_id FROM kev UNION SELECT al.advisory_id FROM kev k CROSS JOIN alias al ON al.alias = k.cve_id WHERE al.kind != 'related')";
    if (p.kev === true) where.push(`adv.id IN ${kevSet}`);
    else if (p.kev === false) where.push(`adv.id NOT IN ${kevSet}`);
    if (p.malicious !== null) where.push(`adv.malicious = ${p.malicious ? 1 : 0}`);
    const epssExpr =
      "max(coalesce((SELECT score FROM epss WHERE cve_id = adv.id), -1), coalesce((SELECT max(e.score) FROM alias al JOIN epss e ON e.cve_id = al.alias WHERE al.advisory_id = adv.id AND al.kind != 'related'), -1))";
    if (p.epssMin !== null) {
      where.push(
        "adv.id IN (SELECT cve_id FROM epss WHERE score >= ? UNION SELECT al.advisory_id FROM epss e CROSS JOIN alias al ON al.alias = e.cve_id WHERE e.score >= ? AND al.kind != 'related')",
      );
      params.push(p.epssMin, p.epssMin);
    }
    if (p.cwe) {
      where.push("adv.cwe LIKE ?");
      params.push(p.cwe);
    }
    if (p.source) {
      where.push("adv.source = ?");
      params.push(p.source);
    }
    if (p.publishedFrom !== null) where.push(`adv.published >= ${p.publishedFrom}`);
    if (p.publishedTo !== null) where.push(`adv.published <= ${p.publishedTo}`);
    if (p.modifiedFrom !== null) where.push(`adv.modified >= ${p.modifiedFrom}`);
    if (p.affectsMe) where.push(`adv.id IN ${AFFECTS_ME}`);
    const dir = p.dir;
    const sevCase = "CASE adv.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";
    let orderBy: string;
    switch (p.sort) {
      case "relevance":
        // bm25: lower is better, so "asc" means best first
        orderBy = p.q ? `${rankExpr} ${dir}, adv.id` : `adv.modified DESC, adv.id DESC`;
        break;
      case "published":
      case "modified":
        orderBy = dir === "DESC" ? `adv.${p.sort} DESC, adv.id DESC` : `adv.${p.sort} IS NULL, adv.${p.sort} ASC, adv.id ASC`;
        break;
      case "severity":
        orderBy = `${sevCase} ${dir}, adv.cvss_score IS NULL, adv.cvss_score ${dir}, adv.id`;
        break;
      default:
        orderBy = `${epssExpr} ${dir}, adv.id`;
    }
    const withSql = ctes.length ? `WITH ${ctes.join(", ")} ` : "";
    const whereSql = where.length ? ` WHERE ${where.join(" AND ")}` : "";
    const allParams = [...cteParams, ...params];
    const n = this.c.db
      .query<{ n: number }, Array<string | number>>(`${withSql}SELECT count(*) AS n FROM (SELECT 1 FROM ${from}${whereSql} LIMIT ${TOTAL_CAP + 1})`)
      .get(...allParams)!.n;
    const ids = this.c.db
      .query<{ id: string }, Array<string | number>>(`${withSql}SELECT adv.id FROM ${from}${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`)
      .all(...allParams, p.limit, p.offset)
      .map((r) => r.id);
    return { ids, total: Math.min(n, TOTAL_CAP), totalCapped: n > TOTAL_CAP };
  }

  /** advisory id -> number of unresolved local findings it is part of. */
  localHitCounts(): Map<string, number> {
    const rows = this.c.db
      .query<{ id: string; n: number }, []>(
        "SELECT j.value AS id, count(*) AS n FROM finding f, json_each(f.evidence, '$.advisories') j WHERE f.status != 'fixed' GROUP BY j.value",
      )
      .all();
    return new Map(rows.map((r) => [r.id, r.n]));
  }

  /** Resolves an id or alias to the stored advisory id (GHSA preferred when an alias names several). */
  resolveAdvisoryId(idOrAlias: string): string | null {
    if (typeof idOrAlias !== "string" || !idOrAlias.trim() || idOrAlias.length > 200) return null;
    const vars = idVariants(idOrAlias);
    for (const v of vars) if (this.c.q.advisoryById.get(v)) return v;
    const cands = new Set<string>();
    for (const v of vars) for (const a of this.c.q.advisoriesByAlias.all(v)) cands.add(a.advisory_id);
    const list = [...cands].sort();
    return list.find((i) => /^GHSA-/i.test(i)) ?? list.find((i) => /^CVE-/i.test(i)) ?? list[0] ?? null;
  }

  getAdvisory(idOrAlias: string): AdvisoryDetail | null {
    const id = this.resolveAdvisoryId(idOrAlias);
    if (!id) return null;
    const r = this.c.db
      .query<{ id: string; feed_id: string; source: string; summary: string | null; details: string | null; published: number | null; modified: number | null; withdrawn: number | null; severity: string; cvss_score: number | null; cvss_vector: string | null; cwe: string; malicious: number }, [string]>(
        "SELECT id, feed_id, source, summary, details, published, modified, withdrawn, severity, cvss_score, cvss_vector, cwe, malicious FROM advisory WHERE id = ?",
      )
      .get(id);
    if (!r) return null;
    const aliases = this.c.db.query<{ alias: string; kind: string }, [string]>("SELECT alias, kind FROM alias WHERE advisory_id = ? ORDER BY alias").all(id);
    const aliasRows: AliasRow[] = aliases.map((a) => ({ advisoryId: id, alias: a.alias, kind: a.kind as AliasRow["kind"] }));
    const affected: AffectedRow[] = this.c.db
      .query<{ ecosystem: string; ecosystem_full: string; name: string; purl: string | null; ranges: string; versions: string; fixed: string }, [string]>(
        "SELECT ecosystem, ecosystem_full, name, purl, ranges, versions, fixed FROM affected WHERE advisory_id = ? ORDER BY ecosystem, name",
      )
      .all(id)
      .map((a) => ({
        advisoryId: id,
        ecosystem: a.ecosystem,
        ecosystemFull: a.ecosystem_full,
        name: a.name,
        purl: a.purl,
        ranges: parseJson<OsvRange[]>(a.ranges, []),
        versions: parseJson<string[]>(a.versions, []),
        fixed: parseJson<string[]>(a.fixed, []),
      }));
    const references: ReferenceRow[] = this.refsOf
      .all(id)
      .filter((x) => safeHttps(x.url))
      .sort((a, b) => (REF_ORDER[a.type] ?? 2) - (REF_ORDER[b.type] ?? 2))
      .map((x) => ({ advisoryId: id, type: x.type, url: x.url }));
    const ids = [id, ...aliases.filter((a) => a.kind !== "related").map((a) => a.alias)];
    const cves = cveIds(ids);
    let kev: KevRow | null = null;
    let epss: AdvisoryDetail["epss"] = null;
    for (const c of cves) {
      if (!kev) {
        const k = this.c.db
          .query<{ cve_id: string; vendor: string; product: string; name: string; date_added: string; due_date: string | null; ransomware: number; required_action: string | null; notes: string | null }, [string]>(
            "SELECT * FROM kev WHERE cve_id = ?",
          )
          .get(c);
        if (k)
          kev = { cveId: k.cve_id, vendor: k.vendor, product: k.product, name: k.name, dateAdded: k.date_added, dueDate: k.due_date, ransomware: !!k.ransomware, requiredAction: k.required_action, notes: k.notes };
      }
      const e = this.c.db.query<{ cve_id: string; score: number; percentile: number; date: string }, [string]>("SELECT * FROM epss WHERE cve_id = ?").get(c);
      if (e && (!epss || e.score > epss.score)) epss = { cveId: e.cve_id, score: e.score, percentile: e.percentile, date: e.date };
    }
    // optional CVE-level feeds (NVD, CVE List): shown as their own block; they fill only what the record lacks
    const cveData = new CveDataQuery(this.c.db).rows(cves);
    const enriched: NonNullable<AdvisoryDetail["enriched"]> = {};
    let severity = r.severity as Severity;
    let cvssScore = r.cvss_score;
    let cvssVector = r.cvss_vector;
    let cweList = parseJson<string[]>(r.cwe, []);
    if (cvssScore === null || severity === "unknown") {
      const best = bestScore(cveData);
      if (best) {
        if (cvssScore === null) {
          cvssScore = best.score;
          cvssVector = best.vector;
          enriched.cvss = best.feedId;
        }
        if (severity === "unknown") {
          severity = best.severity;
          enriched.severity = best.feedId;
        }
      }
    }
    if (cweList.length === 0) {
      const c = bestCwe(cveData);
      if (c) {
        cweList = c.cwe;
        enriched.cwe = c.feedId;
      }
    }
    const cweName = this.c.db.query<{ name: string }, [string]>("SELECT name FROM cwe WHERE id = ?");
    const cweInfo = cweList.map((c) => ({ id: c, name: cweName.get(c)?.name ?? null }));
    const local = this.c.db
      .query<{ fid: number; project_id: string; pname: string; status: string; component: string | null }, [string]>(
        `SELECT f.id AS fid, f.project_id, p.name AS pname, f.status, f.component FROM finding f JOIN project p ON p.id = f.project_id, json_each(f.evidence, '$.advisories') j
         WHERE j.value = ? AND f.status != 'fixed' ORDER BY p.name, f.id LIMIT 500`,
      )
      .all(id)
      .filter((x) => x.component)
      .map((x) => ({ projectId: x.project_id, projectName: x.pname, component: parseJson<Component>(x.component, null as unknown as Component), findingId: x.fid, status: x.status as FindingStatus }));
    const sourceId = this.sourceOfFeed(r.feed_id);
    const src = this.safeSources().find((s) => s.id === sourceId);
    return {
      id: r.id,
      feedId: r.feed_id,
      source: r.source,
      summary: r.summary,
      details: r.details,
      published: r.published,
      modified: r.modified,
      withdrawn: r.withdrawn,
      severity,
      cvssScore,
      cvssVector,
      cwe: cweList,
      malicious: !!r.malicious,
      aliases: aliasRows,
      affected,
      references,
      kev,
      epss,
      cweInfo,
      links: this.links([id], ids),
      local,
      origin: { sourceId, feedId: r.feed_id, licence: src?.licenceName ?? "", licenceUrl: (src && safeHttps(src.licenceUrl)) ?? "" },
      cveData,
      enriched,
    };
  }

  private safeSources() {
    try {
      return this.c.feeds.sources();
    } catch {
      return [];
    }
  }

  private sourceOfFeed(feedId: string): string {
    try {
      const f = this.c.feeds.list().find((x) => x.id === feedId);
      if (f) return f.sourceId;
    } catch {
      // fall through
    }
    const i = feedId.indexOf(":");
    return i < 0 ? feedId : feedId.slice(0, i);
  }

  packageHistory(ecosystem: string, name: string): ReturnType<import("../core/contracts.ts").EngineModule["packageHistory"]> {
    if (typeof ecosystem !== "string" || typeof name !== "string" || !name.trim() || name.length > 300) bad("name");
    const eco = resolveEcosystem(ecosystem);
    if (!eco) throw new CzujkaError("ecosystem.unknown", 400, { field: "ecosystem" });
    const n = normalizeName(eco.id, name);
    const rows = this.c.db
      .query<{ advisory_id: string; ranges: string; versions: string; fixed: string }, [string, string]>(
        `SELECT a.advisory_id, a.ranges, a.versions, a.fixed FROM affected a JOIN advisory adv ON adv.id = a.advisory_id
         WHERE a.ecosystem = ? AND a.name = ? ORDER BY adv.published IS NULL, adv.published DESC, adv.id LIMIT 1000`,
      )
      .all(eco.id, n);
    const byAdv = new Map<string, { ranges: string[]; fixed: string[] }>();
    for (const r of rows) {
      let e = byAdv.get(r.advisory_id);
      if (!e) byAdv.set(r.advisory_id, (e = { ranges: [], fixed: [] }));
      for (const rg of parseJson<OsvRange[]>(r.ranges, [])) if (rg.type !== "GIT") e.ranges.push(...describeRange(rg));
      const versions = parseJson<string[]>(r.versions, []);
      if (e.ranges.length === 0 && versions.length) {
        if (versions.length <= 10) e.ranges.push(...versions.map((v) => `=${v}`));
        else e.ranges.push(`versions:${versions.length}`);
      }
      e.fixed.push(...parseJson<string[]>(r.fixed, []));
    }
    const matcher = new Matcher(this.c.q, this.c.scanner);
    const hits = this.localHitCounts();
    const advisories = [...byAdv.entries()].map(([id, e]) => {
      const r = this.c.db
        .query<{ id: string; source: string; summary: string | null; published: number | null; modified: number | null; withdrawn: number | null; severity: string; cvss_score: number | null; cwe: string; malicious: number }, [string]>(
          "SELECT id, source, summary, published, modified, withdrawn, severity, cvss_score, cwe, malicious FROM advisory WHERE id = ?",
        )
        .get(id)!;
      const meta = matcher.advisory(id);
      return {
        id,
        source: r.source,
        summary: r.summary,
        published: r.published,
        modified: r.modified,
        withdrawn: r.withdrawn,
        severity: r.severity as Severity,
        cvssScore: r.cvss_score,
        cwe: parseJson<string[]>(r.cwe, []),
        malicious: !!r.malicious,
        aliases: meta?.aliases ?? [],
        kev: meta?.kev ?? false,
        epss: meta?.epss ?? null,
        packages: this.pkgsOf.all(id),
        localHits: hits.get(id) ?? 0,
        ranges: [...new Set(e.ranges)],
        fixed: [...new Set(e.fixed)],
      };
    });
    const usedBy = this.c.db
      .query<{ project_id: string; pname: string; version: string | null }, [string, string]>(
        "SELECT DISTINCT c.project_id, p.name AS pname, c.version FROM component c JOIN project p ON p.id = c.project_id WHERE c.ecosystem = ? AND c.name = ? ORDER BY p.name, c.version",
      )
      .all(eco.id, n)
      .map((u) => ({ projectId: u.project_id, projectName: u.pname, version: u.version }));
    return { ecosystem: eco.id, name: n, registryUrl: registryLink(eco.id, n), advisories, usedBy, lookalike: this.lookalikeOf(eco.id, name) };
  }

  // ------------------------------------------------------------ stats

  /**
   * Statistics: the public part comes from the stats job (precomputed, meta "stats.public"), the local part is
   * counted live. Extra fields: computedAt (when the public part was computed), pending (not computed yet).
   */
  stats(job: StatsJob): Stats & { computedAt: number | null; pending?: boolean } {
    const db = this.c.db;
    const now = this.c.now();
    const pub = job.get();
    const projects = db.query<{ n: number }, []>("SELECT count(*) AS n FROM project").get()!.n;
    const components = db.query<{ n: number }, []>("SELECT count(*) AS n FROM component").get()!.n;
    const compByEco = db.query<{ ecosystem: string; count: number }, []>("SELECT ecosystem, count(*) AS count FROM component GROUP BY ecosystem ORDER BY count DESC").all();
    const openByPriority = emptyPriorityCounts();
    for (const r of db.query<{ priority: string; n: number }, []>("SELECT priority, count(*) AS n FROM finding WHERE status IN ('open','acknowledged') GROUP BY priority").all()) {
      if ((PRIORITIES as readonly string[]).includes(r.priority)) openByPriority[r.priority as keyof typeof openByPriority] = r.n;
    }
    const fixedLast30d = db.query<{ n: number }, [number]>("SELECT count(*) AS n FROM finding WHERE status = 'fixed' AND ifnull(fix_reason, '') != 'advisory.withdrawn' AND resolved_at >= ?").get(now - 30 * DAY_MS)!.n;
    const days = db
      .query<{ d: number }, []>("SELECT (resolved_at - first_seen) / 86400000.0 AS d FROM finding WHERE status = 'fixed' AND ifnull(fix_reason, '') != 'advisory.withdrawn' AND resolved_at IS NOT NULL ORDER BY resolved_at DESC LIMIT 2000")
      .all()
      .map((r) => r.d)
      .sort((a, b) => a - b);
    let median: number | null = null;
    if (days.length) {
      const mid = days.length >> 1;
      median = days.length % 2 ? days[mid]! : (days[mid - 1]! + days[mid]!) / 2;
      median = Math.round(median * 10) / 10;
    }
    const out: Stats & { computedAt: number | null; pending?: boolean } = {
      ...pub.value,
      local: { projects, components, byEcosystem: compByEco, openByPriority, fixedLast30d, medianDaysToFix: median },
      computedAt: pub.at,
    };
    if (pub.pending) out.pending = true;
    return out;
  }
}

export function compareHits(a: PackageHit, b: PackageHit): number {
  return (
    Number(b.malicious) - Number(a.malicious) ||
    Number(b.kev) - Number(a.kev) ||
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
    Number(b.confidence === "confirmed") - Number(a.confidence === "confirmed") ||
    a.advisoryId.localeCompare(b.advisoryId)
  );
}
