// Explorer queries on the search helpers (adv_search). Every plan here is bounded: at most one pass over the narrow
// table (about 20 MB, 50-100 ms on the reference database) per statement, an index walk that stops early, or a
// bounded number of FTS probes. Numbers and the reasoning behind each limit: docs/research/wydajnosc-zapytan.md.

import type { Db } from "../core/db.ts";
import type { AdvisoryListItem, Page } from "../core/contracts.ts";
import type { Severity } from "../core/types.ts";
import { ECO_OVERFLOW_BIT, SEV_RANK, type SearchIndex } from "./search.ts";

/** Counts stop here; the answer says "10 000+" (totalCapped). */
export const TOTAL_CAP = 10_000;
/** Up to this many FTS hits the query is evaluated exactly (join + bm25). Above it see "broad" below. */
export const FTS_EXACT_MAX = 15_000;
/** Broad FTS queries check at most this many candidate rows against the FTS index (about 0.4 ms each). */
export const PROBE_MAX = 200;
/** An index walk for ORDER BY is used only when it is expected to read fewer rows than this. */
const WALK_MAX_ROWS = 30_000;
/** Below this many matches a full pass + sort beats walking the sort index. */
const SMALL_RESULT = 3_000;

export const AFFECTS_ME =
  "(SELECT j.value FROM finding f, json_each(f.evidence, '$.advisories') j WHERE f.status != 'fixed' AND f.kind IN ('vulnerability','malicious'))";

/**
 * searchAdvisories result. Extra fields (not in the contract yet, docs/research/uwagi-engine.md):
 * totalCapped: there are more than `total` matches; totalApprox: total is an estimate (broad full-text query with
 * filters); rankApprox: relevance could not be computed for this many matches, newest first instead;
 * partial: a broad query found fewer matches than requested within its probe budget.
 */
export type AdvisoryPage = Page<AdvisoryListItem> & { totalCapped?: boolean; totalApprox?: boolean; rankApprox?: boolean; partial?: boolean };

export interface SearchParams {
  limit: number;
  offset: number;
  q: string;
  /** FTS5 MATCH expression (already escaped) or null. */
  match: string | null;
  /** Advisory ids that the query names directly (id or alias). */
  idHits: string[];
  ecosystem: string | null;
  pkg: string | null;
  severity: Severity[] | null;
  kev: boolean | null;
  malicious: boolean | null;
  epssMin: number | null;
  cwe: string | null;
  source: string | null;
  publishedFrom: number | null;
  publishedTo: number | null;
  modifiedFrom: number | null;
  affectsMe: boolean;
  sort: "relevance" | "published" | "modified" | "severity" | "epss";
  dir: "ASC" | "DESC";
  /** Nothing can match (empty query text). */
  empty: boolean;
}

export interface SearchResult {
  ids: string[];
  total: number;
  totalCapped?: boolean;
  totalApprox?: boolean;
  rankApprox?: boolean;
  partial?: boolean;
}

type Params = Array<string | number>;

/**
 * WHERE terms on adv_search (alias a). With noIndex every column gets a unary +, so SQLite cannot drive the query
 * from a filter index and walks the ORDER BY index instead.
 */
function filters(p: SearchParams, search: SearchIndex, a: string, noIndex: boolean): { sql: string[]; params: Params } {
  const c = (col: string) => `${noIndex ? "+" : ""}${a}.${col}`;
  const sql: string[] = [];
  const params: Params = [];
  if (p.ecosystem) {
    if (p.pkg) {
      sql.push(`${c("id")} IN (SELECT advisory_id FROM affected WHERE ecosystem = ? AND name = ?)`);
      params.push(p.ecosystem, p.pkg);
    } else {
      const bit = search.ecoBits().get(p.ecosystem);
      if (bit !== undefined) sql.push(`((${a}.ecos >> ${bit}) & 1) = 1`);
      else {
        sql.push(`((${a}.ecos >> ${ECO_OVERFLOW_BIT}) & 1) = 1 AND EXISTS (SELECT 1 FROM affected x WHERE x.advisory_id = ${a}.id AND x.ecosystem = ?)`);
        params.push(p.ecosystem);
      }
    }
  } else if (p.pkg) {
    const bits = search.ecoBits();
    if (bits.size < ECO_OVERFLOW_BIT) {
      // (ecosystem, name) index for every known ecosystem instead of a scan of affected
      sql.push(`${c("id")} IN (SELECT advisory_id FROM affected WHERE ecosystem IN (SELECT ecosystem FROM eco_bit) AND name IN (?, ?))`);
    } else {
      sql.push(`${c("id")} IN (SELECT advisory_id FROM affected WHERE name IN (?, ?))`);
    }
    params.push(p.pkg, p.pkg.toLowerCase());
  }
  if (p.severity) sql.push(`${c("sev")} IN (${p.severity.map((s) => SEV_RANK[s] ?? 0).join(",")})`);
  if (p.kev !== null) sql.push(`${c("kev")} = ${p.kev ? 1 : 0}`);
  if (p.malicious !== null) sql.push(`${c("malicious")} = ${p.malicious ? 1 : 0}`);
  if (p.epssMin !== null) {
    sql.push(`${c("epss")} >= ?`);
    params.push(p.epssMin);
  }
  if (p.cwe) {
    sql.push(`${a}.cwe LIKE ?`);
    params.push(p.cwe);
  }
  if (p.source) {
    sql.push(`${c("source")} = ?`);
    params.push(p.source);
  }
  if (p.publishedFrom !== null) sql.push(`${c("published")} >= ${p.publishedFrom}`);
  if (p.publishedTo !== null) sql.push(`${c("published")} <= ${p.publishedTo}`);
  if (p.modifiedFrom !== null) sql.push(`${c("modified")} >= ${p.modifiedFrom}`);
  if (p.affectsMe) sql.push(`${c("id")} IN ${AFFECTS_ME}`);
  return { sql, params };
}

/** ORDER BY on adv_search columns. DESC orders match an index exactly (same-direction id tiebreak). */
export function orderBy(sort: SearchParams["sort"], dir: "ASC" | "DESC", a: string): string {
  switch (sort) {
    case "published":
    case "modified":
      return dir === "DESC" ? `${a}.${sort} DESC, ${a}.id DESC` : `${a}.${sort} IS NULL, ${a}.${sort} ASC, ${a}.id ASC`;
    case "severity":
      return dir === "DESC" ? `${a}.sev DESC, ${a}.cvss DESC, ${a}.id DESC` : `${a}.sev ASC, ${a}.cvss IS NULL, ${a}.cvss ASC, ${a}.id ASC`;
    case "epss":
      // no EPSS sorts as lowest (first in ASC, last in DESC), like the 0.1 "-1"
      return dir === "DESC" ? `${a}.epss DESC, ${a}.id DESC` : `${a}.epss ASC, ${a}.id ASC`;
    default:
      return `${a}.modified DESC, ${a}.id DESC`;
  }
}

const where = (terms: string[]) => (terms.length ? ` WHERE ${terms.join(" AND ")}` : "");

function rowCount(db: Db): number {
  return db.query<{ n: number | null }, []>("SELECT max(rowid) AS n FROM adv_search").get()?.n ?? 0;
}

/** count(*) of the filters, stopping at TOTAL_CAP + 1. One pass over the narrow table at most. */
function countFiltered(db: Db, p: SearchParams, search: SearchIndex): number {
  const f = filters(p, search, "s", false);
  return db.query<{ n: number }, Params>(`SELECT count(*) AS n FROM (SELECT 1 FROM adv_search s NOT INDEXED${where(f.sql)} LIMIT ${TOTAL_CAP + 1})`).get(...f.params)!.n;
}

export function fastSearch(db: Db, search: SearchIndex, p: SearchParams): SearchResult {
  if (p.q) return p.match ? ftsSearch(db, search, p) : idOnlySearch(db, search, p);
  const n = countFiltered(db, p, search);
  if (n === 0) return { ids: [], total: 0 };
  const total = Math.min(n, TOTAL_CAP);
  if (p.offset >= n) return { ids: [], total, totalCapped: n > TOTAL_CAP };
  const ids = pageFiltered(db, search, p, n, p.sort === "relevance" ? "modified" : p.sort, p.sort === "relevance" ? "DESC" : p.dir);
  return { ids, total, totalCapped: n > TOTAL_CAP };
}

/** One page of filter-only matches; n is the (capped) number of matches. */
function pageFiltered(db: Db, search: SearchIndex, p: SearchParams, n: number, sort: SearchParams["sort"], dir: "ASC" | "DESC"): string[] {
  const need = p.offset + p.limit;
  const indexable = dir === "DESC" || sort === "epss";
  // expected rows an index walk reads before it has `need` matches
  const walkRows = (need * Math.max(1, rowCount(db))) / Math.max(1, n);
  const walk = indexable && n > SMALL_RESULT && walkRows <= WALK_MAX_ROWS;
  const f = filters(p, search, "s", walk);
  return db
    .query<{ id: string }, Params>(`SELECT s.id FROM adv_search s${walk ? "" : " NOT INDEXED"}${where(f.sql)} ORDER BY ${orderBy(sort, dir, "s")} LIMIT ? OFFSET ?`)
    .all(...f.params, p.limit, p.offset)
    .map((r) => r.id);
}

/** Query text that is only an id (no FTS words left): the id hits plus the filters. */
function idOnlySearch(db: Db, search: SearchIndex, p: SearchParams): SearchResult {
  const f = filters(p, search, "s", false);
  const terms = ["s.id IN (SELECT value FROM json_each(?))", ...f.sql];
  const sort = p.sort === "relevance" ? "modified" : p.sort;
  const dir = p.sort === "relevance" ? "DESC" : p.dir;
  const ids = db
    .query<{ id: string }, Params>(`SELECT s.id FROM adv_search s${where(terms)} ORDER BY ${orderBy(sort, dir, "s")}`)
    .all(JSON.stringify(p.idHits), ...f.params)
    .map((r) => r.id);
  return { ids: ids.slice(p.offset, p.offset + p.limit), total: ids.length };
}

function ftsSearch(db: Db, search: SearchIndex, p: SearchParams): SearchResult {
  const T = search.ftsTable; // advisory_fts, or the old table while migration 6 copies rows
  const hits = db.query<{ n: number }, [string]>(`SELECT count(*) AS n FROM ${T} WHERE ${T} MATCH ?`).get(p.match!)!.n;
  if (hits <= FTS_EXACT_MAX) return ftsExact(db, search, p);
  return ftsBroad(db, search, p, hits);
}

/**
 * Up to FTS_EXACT_MAX hits: every hit is joined to adv_search (via the fts index), bm25 is computed only when the
 * sort needs it. Rows without an FTS mapping (written by raw SQL, never by the importer) are matched by id.
 */
function ftsExact(db: Db, search: SearchIndex, p: SearchParams): SearchResult {
  const relevance = p.sort === "relevance";
  const unmapped = search.hasUnmapped();
  const build = (rank: boolean): { sql: string; params: Params } => {
    const T = search.ftsTable;
    const r = rank ? `bm25(${T})` : "0";
    const parts = [`SELECT s.rowid AS sid, ${r} AS rank FROM ${T} CROSS JOIN adv_search s ON s.fts = ${T}.rowid WHERE ${T} MATCH ?`];
    const params: Params = [p.match!];
    if (unmapped) {
      parts.push(`SELECT s.rowid AS sid, ${r} AS rank FROM ${T} CROSS JOIN adv_search s ON s.id = ${T}.id WHERE ${T} MATCH ? AND s.fts IS NULL`);
      params.push(p.match!);
    }
    const ctes = parts.map((sql, i) => `f${i} AS MATERIALIZED (${sql})`);
    const union = parts.map((_, i) => `SELECT sid, rank FROM f${i}`);
    if (p.idHits.length) {
      union.push("SELECT s.rowid AS sid, -1e9 AS rank FROM adv_search s WHERE s.id IN (SELECT value FROM json_each(?))");
      params.push(JSON.stringify(p.idHits));
    }
    return { sql: `WITH ${ctes.join(", ")}, mm AS (SELECT sid, min(rank) AS rank FROM (${union.join(" UNION ALL ")}) GROUP BY sid) `, params };
  };
  const f = filters(p, search, "s", false);
  const c = build(false);
  const n = db
    .query<{ n: number }, Params>(`${c.sql}SELECT count(*) AS n FROM (SELECT 1 FROM mm CROSS JOIN adv_search s ON s.rowid = mm.sid${where(f.sql)} LIMIT ${TOTAL_CAP + 1})`)
    .get(...c.params, ...f.params)!.n;
  const total = Math.min(n, TOTAL_CAP);
  if (n === 0 || p.offset >= n) return { ids: [], total, totalCapped: n > TOTAL_CAP };
  const w = build(relevance);
  // bm25: lower is better, so "asc" means best first
  const order = relevance ? `mm.rank ${p.dir}, s.id` : orderBy(p.sort, p.dir, "s");
  const ids = db
    .query<{ id: string }, Params>(`${w.sql}SELECT s.id FROM mm CROSS JOIN adv_search s ON s.rowid = mm.sid${where(f.sql)} ORDER BY ${order} LIMIT ? OFFSET ?`)
    .all(...w.params, ...f.params, p.limit, p.offset)
    .map((r) => r.id);
  return { ids, total, totalCapped: n > TOTAL_CAP };
}

/**
 * Broad full-text query (more hits than FTS_EXACT_MAX, e.g. "code" is in 86% of the records): joining every hit
 * costs seconds. Instead the filters pick candidates in the requested order and each candidate is checked against
 * the FTS index (a rowid probe), at most PROBE_MAX of them. Relevance is not computed (newest first, rankApprox).
 * The page is exact when enough candidates match; the total is exact without filters (the FTS count) or when every
 * filtered candidate was probed, otherwise estimated from the hit rate (totalApprox).
 */
function ftsBroad(db: Db, search: SearchIndex, p: SearchParams, hits: number): SearchResult {
  const rankApprox = p.sort === "relevance";
  const sort = rankApprox ? "modified" : p.sort;
  const dir = rankApprox ? "DESC" : p.dir;
  const f = filters(p, search, "s", false);
  const hasFilters = f.sql.length > 0;
  const rCount = hasFilters ? countFiltered(db, p, search) : rowCount(db);
  const need = p.offset + p.limit;
  const density = Math.min(1, hits / Math.max(1, rowCount(db)));  // share of all records that match the text
  const k = Math.min(PROBE_MAX, Math.max(need + 10, Math.ceil((need / Math.max(density, 0.01)) * 1.5)));
  const idParam = JSON.stringify(p.idHits);
  const T = search.ftsTable;
  const probe = `((c.fts > 0 AND EXISTS (SELECT 1 FROM ${T} WHERE ${T} MATCH ? AND rowid = c.fts)) OR c.id IN (SELECT value FROM json_each(?)))`;
  const n = rowCount(db);
  const walk = (dir === "DESC" || sort === "epss") && rCount > SMALL_RESULT && (k * n) / Math.max(1, rCount) <= WALK_MAX_ROWS;
  const fc = filters(p, search, "s", walk);
  const rows = db
    .query<{ id: string }, Params>(
      `WITH c AS MATERIALIZED (SELECT s.id, s.fts, s.sev, s.cvss, s.published, s.modified, s.epss FROM adv_search s${walk ? "" : " NOT INDEXED"}${where(fc.sql)}
         ORDER BY ${orderBy(sort, dir, "s")} LIMIT ${k})
       SELECT c.id FROM c WHERE ${probe} ORDER BY ${orderBy(sort, dir, "c")}`,
    )
    .all(...fc.params, p.match!, idParam)
    .map((r) => r.id);
  const probedAll = k >= rCount;
  let total: number;
  let totalApprox = false;
  if (!hasFilters) total = Math.max(hits, p.idHits.length);
  else if (probedAll) total = rows.length;
  else {
    total = Math.round((rCount * rows.length) / k);
    totalApprox = true;
  }
  const capped = total > TOTAL_CAP || (totalApprox && rCount > TOTAL_CAP);
  const out: SearchResult = { ids: rows.slice(p.offset, p.offset + p.limit), total: Math.min(total, TOTAL_CAP) };
  if (capped) out.totalCapped = true;
  if (totalApprox) out.totalApprox = true;
  if (rankApprox) out.rankApprox = true;
  if (rows.length < need && !probedAll) out.partial = true;
  return out;
}
