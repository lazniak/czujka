// CVE-level data of the optional feeds (NVD, CVE List V5; tables cve_info and cve_cpe, migration 7).
//
// How it is used (docs/ARCHITEKTURA.md §5.3):
//  - Enrichment: an advisory (any feed) that has a CVE id or a CVE alias but no CVSS score, no severity or no CWE of
//    its own gets them from this data. The record's own values always win. Order: CVSS v3.x of the CVE List record
//    (the CNA, author of the CVE, or CISA-ADP), then NVD's v3.x, then the v4.0 scores in the same order; rejected
//    CVEs are never used. No advisory, finding or package match is ever made from this data alone, so nothing is
//    counted twice: the finding stays the one of the OSV record, only its severity (and with it the priority) can
//    rise from "unknown".
//  - CPE: only the technology check (check_technology, GET /api/v1/tech) lists CVEs whose NVD CPE criteria cover a
//    given product version, as needs_review information. CPE names do not map reliably to package names, so CPE
//    never produces package findings or findings of any kind.

import type { Db } from "../core/db.ts";
import { parseJson } from "../core/db.ts";
import type { CveData, Severity } from "../core/types.ts";

const SOURCE_OF_FEED: Record<string, string> = { nvd: "nvd", cvelist: "cve" };
/** Feed preference for filling fields: the CVE record's author first. */
const FEED_ORDER = ["cvelist", "nvd"];

export function severityOfScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score >= 0) return "low";
  return "unknown";
}

interface Raw {
  cve_id: string;
  feed_id: string;
  state: string | null;
  published: number | null;
  modified: number | null;
  cvss3_score: number | null;
  cvss3_vector: string | null;
  cvss4_score: number | null;
  cvss4_vector: string | null;
  cwe: string;
  summary: string | null;
}

export class CveDataQuery {
  private q;
  /** False while both optional feeds are empty: every lookup is skipped. */
  private any: boolean | null = null;

  constructor(private db: Db) {
    this.q = db.query<Raw, [string]>(
      "SELECT cve_id, feed_id, state, published, modified, cvss3_score, cvss3_vector, cvss4_score, cvss4_vector, cwe, summary FROM cve_info WHERE cve_id = ?",
    );
  }

  private hasData(): boolean {
    if (this.any === null) this.any = !!this.db.query("SELECT 1 FROM cve_info LIMIT 1").get();
    return this.any;
  }

  /** Rows for up to 10 CVE ids, preferred feed first. */
  rows(cves: string[]): CveData[] {
    if (!cves.length || !this.hasData()) return [];
    const out: CveData[] = [];
    for (const c of cves.slice(0, 10)) {
      for (const r of this.q.all(c)) {
        out.push({
          cveId: r.cve_id,
          feedId: r.feed_id,
          sourceId: SOURCE_OF_FEED[r.feed_id] ?? r.feed_id,
          state: r.state,
          rejected: /^rejected$/i.test(r.state ?? ""),
          published: r.published,
          modified: r.modified,
          cvss3Score: r.cvss3_score,
          cvss3Vector: r.cvss3_vector,
          cvss4Score: r.cvss4_score,
          cvss4Vector: r.cvss4_vector,
          cwe: parseJson<string[]>(r.cwe, []),
          summary: r.summary,
        });
      }
    }
    return out.sort((a, b) => rank(a.feedId) - rank(b.feedId) || a.cveId.localeCompare(b.cveId));
  }
}

const rank = (feedId: string) => {
  const i = FEED_ORDER.indexOf(feedId);
  return i < 0 ? FEED_ORDER.length : i;
};

/** Best score for an advisory without its own: v3.x before v4.0, CVE List before NVD, rejected never. */
export function bestScore(rows: CveData[]): { score: number; vector: string | null; severity: Severity; feedId: string } | null {
  const usable = rows.filter((r) => !r.rejected);
  for (const v of [3, 4] as const) {
    for (const r of usable) {
      const s = v === 3 ? r.cvss3Score : r.cvss4Score;
      if (s !== null) return { score: s, vector: v === 3 ? r.cvss3Vector : r.cvss4Vector, severity: severityOfScore(s), feedId: r.feedId };
    }
  }
  return null;
}

/** CWE ids for an advisory without its own: the first usable row that has any. */
export function bestCwe(rows: CveData[]): { cwe: string[]; feedId: string } | null {
  for (const r of rows) if (!r.rejected && r.cwe.length) return { cwe: r.cwe, feedId: r.feedId };
  return null;
}

// ---------------------------------------------------------------- CPE (technology check only)

/**
 * endoflife.date slugs and common names to NVD CPE vendor:product pairs. Names not listed fall back to
 * "<name>:<name>" (the usual CPE spelling of a project that is its own vendor, e.g. redis:redis).
 */
const CPE_PRODUCTS: Record<string, Array<[string, string]>> = {
  nodejs: [["nodejs", "node.js"]],
  node: [["nodejs", "node.js"]],
  "node.js": [["nodejs", "node.js"]],
  python: [["python", "python"]],
  php: [["php", "php"]],
  postgresql: [["postgresql", "postgresql"]],
  postgres: [["postgresql", "postgresql"]],
  mysql: [["oracle", "mysql"]],
  mariadb: [["mariadb", "mariadb"]],
  nginx: [["f5", "nginx"], ["nginx", "nginx"]],
  "apache-http-server": [["apache", "http_server"]],
  httpd: [["apache", "http_server"]],
  tomcat: [["apache", "tomcat"]],
  "apache-tomcat": [["apache", "tomcat"]],
  openssl: [["openssl", "openssl"]],
  openssh: [["openbsd", "openssh"]],
  redis: [["redis", "redis"]],
  mongodb: [["mongodb", "mongodb"]],
  go: [["golang", "go"]],
  golang: [["golang", "go"]],
  ruby: [["ruby-lang", "ruby"]],
  git: [["git-scm", "git"]],
  sqlite: [["sqlite", "sqlite"]],
  django: [["djangoproject", "django"]],
  jenkins: [["jenkins", "jenkins"]],
  grafana: [["grafana", "grafana"]],
  elasticsearch: [["elastic", "elasticsearch"]],
  kubernetes: [["kubernetes", "kubernetes"]],
  haproxy: [["haproxy", "haproxy"]],
  squid: [["squid-cache", "squid"]],
  bind: [["isc", "bind"]],
  samba: [["samba", "samba"]],
  exim: [["exim", "exim"]],
  traefik: [["traefik", "traefik"]],
  deno: [["deno", "deno"]],
  electron: [["electronjs", "electron"]],
  rabbitmq: [["vmware", "rabbitmq"], ["pivotal_software", "rabbitmq"]],
  dotnet: [["microsoft", ".net"]],
};

/** Names whose CPE product is the name itself under another vendor. */
const VENDOR_OF: Record<string, string> = { curl: "haxx" };

export function cpePairs(names: string[]): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const seen = new Set<string>();
  const push = (p: [string, string]) => {
    const k = p.join(":");
    if (!seen.has(k)) {
      seen.add(k);
      out.push(p);
    }
  };
  for (const n of names) {
    const k = n.toLowerCase().trim();
    for (const p of CPE_PRODUCTS[k] ?? []) push(p);
    if (VENDOR_OF[k]) push([VENDOR_OF[k]!, k]);
  }
  if (out.length === 0) {
    for (const n of names) {
      const k = n.toLowerCase().trim().replace(/\s+/g, "_");
      if (/^[a-z0-9][a-z0-9._-]{1,60}$/.test(k)) push([k, k]);
    }
  }
  return out;
}

/** Loose version order for CPE ranges: numeric runs as numbers, the rest as text ("1.1.1k" < "1.1.1l" < "3.0"). */
export function compareLoose(a: string, b: string): number {
  const ta = a.toLowerCase().split(/[.\-_+~:]/).flatMap((p) => p.match(/\d+|[a-z]+/g) ?? []);
  const tb = b.toLowerCase().split(/[.\-_+~:]/).flatMap((p) => p.match(/\d+|[a-z]+/g) ?? []);
  for (let i = 0; i < Math.max(ta.length, tb.length); i++) {
    const x = ta[i];
    const y = tb[i];
    if (x === undefined) return /^\d/.test(y!) ? -1 : 1; // 1.2 < 1.2.1, but 1.2 > 1.2rc
    if (y === undefined) return /^\d/.test(x) ? 1 : -1;
    const nx = /^\d/.test(x);
    const ny = /^\d/.test(y);
    if (nx && ny) {
      const d = Number(x) - Number(y);
      if (d) return d < 0 ? -1 : 1;
    } else if (nx !== ny) return nx ? 1 : -1;
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

export interface CpeRow {
  cve_id: string;
  vendor: string;
  product: string;
  version: string | null;
  start_incl: string | null;
  start_excl: string | null;
  end_incl: string | null;
  end_excl: string | null;
}

export function cpeCovers(row: CpeRow, v: string): boolean {
  if (row.version !== null && compareLoose(v, row.version) !== 0) return false;
  if (row.start_incl !== null && compareLoose(v, row.start_incl) < 0) return false;
  if (row.start_excl !== null && compareLoose(v, row.start_excl) <= 0) return false;
  if (row.end_incl !== null && compareLoose(v, row.end_incl) > 0) return false;
  if (row.end_excl !== null && compareLoose(v, row.end_excl) >= 0) return false;
  return true;
}

export function cpeRangeText(row: CpeRow): string {
  if (row.version !== null) return `=${row.version}`;
  const parts: string[] = [];
  if (row.start_incl !== null) parts.push(`>=${row.start_incl}`);
  if (row.start_excl !== null) parts.push(`>${row.start_excl}`);
  if (row.end_incl !== null) parts.push(`<=${row.end_incl}`);
  if (row.end_excl !== null) parts.push(`<${row.end_excl}`);
  return parts.join(" ");
}
