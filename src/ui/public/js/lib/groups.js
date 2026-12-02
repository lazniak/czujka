// Grouping of findings for people: one card per component (all vulnerabilities and malicious code of the same
// package version in one project), one card per configuration file, end-of-life findings alone.
// For a person the task is "upgrade jackson-databind", not "50 vulnerabilities". Pure: importable in Bun tests.

import { compareLoose } from "./data.js";

const PRANK = /** @type {Record<string, number>} */ ({ P1: 1, P2: 2, P3: 3, P4: 4 });
const SRANK = /** @type {Record<string, number>} */ ({ critical: 4, high: 3, medium: 2, low: 1, unknown: 0 });

/** @typedef {"component" | "file" | "single"} GroupType */
/**
 * @typedef {{
 *   type: GroupType, key: string, projectId: string, component: any, file: string | null, findings: any[],
 *   count: number, priority: string, dueAt: number | null, kev: boolean, kevCount: number, malicious: boolean,
 *   epss: number | null, severity: string, needsReview: boolean, status: "open" | "acknowledged" | "ignored" | "mixed",
 *   open: number, fixedVersions: string[], maxFixed: string | null, allFixed: boolean, sourceFiles: string[],
 *   direct: boolean, dev: boolean
 * }} Group
 */

/** Configuration file of a config finding. @param {any} f */
export function configFile(f) {
  const ev = f?.evidence ?? {};
  const file = typeof ev.file === "string" ? ev.file : f?.component?.sourceFile;
  return typeof file === "string" && file ? file : null;
}

/** Key of a component inside a project: ecosystem, name, version. @param {any} f */
export function componentKey(f) {
  const c = f?.component;
  if (!c || !c.name) return null;
  return `${f.projectId ?? ""}|${String(c.ecosystem ?? "").toLowerCase()}|${c.name}|${c.version ?? c.spec ?? ""}`;
}

/** Rank helpers (lower = more urgent). @param {string} p */
export const prioRank = (p) => PRANK[p] ?? 9;
/** @param {string} s */
export const sevRank = (s) => SRANK[s] ?? 0;

/** Entries inside a group: most urgent first. @param {any} a @param {any} b */
function compareFindings(a, b) {
  return (
    prioRank(a.priority) - prioRank(b.priority) ||
    Number(!!b.kev) - Number(!!a.kev) ||
    Number(b.kind === "malicious") - Number(a.kind === "malicious") ||
    sevRank(b.severity) - sevRank(a.severity) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    (a.dueAt ?? Infinity) - (b.dueAt ?? Infinity) ||
    String(a.refId).localeCompare(String(b.refId)) ||
    (a.id ?? 0) - (b.id ?? 0)
  );
}

/** Groups: priority, nearest deadline, KEV, malicious, severity, EPSS, size. @param {Group} a @param {Group} b */
export function compareGroups(a, b) {
  return (
    prioRank(a.priority) - prioRank(b.priority) ||
    (a.dueAt ?? Infinity) - (b.dueAt ?? Infinity) ||
    Number(b.malicious) - Number(a.malicious) ||
    Number(b.kev) - Number(a.kev) ||
    sevRank(b.severity) - sevRank(a.severity) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    b.count - a.count ||
    a.key.localeCompare(b.key)
  );
}

/**
 * Aggregates of a list of findings.
 * @param {GroupType} type
 * @param {string} key
 * @param {any[]} list
 * @param {string | null} file
 * @returns {Group}
 */
export function aggregate(type, key, list, file = null) {
  const findings = [...list].sort(compareFindings);
  const first = findings[0] ?? {};
  let priority = "P4";
  /** @type {number | null} */
  let dueAt = null;
  let kevCount = 0;
  let malicious = false;
  /** @type {number | null} */
  let epss = null;
  let severity = "unknown";
  let needsReview = false;
  let open = 0;
  const statuses = new Set();
  const fixed = new Set();
  let allFixed = findings.length > 0;
  const files = new Set();
  let direct = false;
  let dev = findings.length > 0;
  for (const f of findings) {
    if (prioRank(f.priority) < prioRank(priority)) priority = f.priority;
    if (typeof f.dueAt === "number" && (dueAt === null || f.dueAt < dueAt)) dueAt = f.dueAt;
    if (f.kev) kevCount++;
    if (f.kind === "malicious") malicious = true;
    if (typeof f.epss === "number" && (epss === null || f.epss > epss)) epss = f.epss;
    if (sevRank(f.severity) > sevRank(severity)) severity = f.severity;
    if (f.confidence === "needs_review") needsReview = true;
    if (f.status === "open") open++;
    statuses.add(f.status);
    if (f.fixedVersion) fixed.add(String(f.fixedVersion));
    else if (f.kind !== "malicious") allFixed = false;
    const sf = f.component?.sourceFile ?? configFile(f);
    if (sf) files.add(sf);
    if (f.component?.direct) direct = true;
    if (!f.component?.dev) dev = false;
  }
  const fixedVersions = [...fixed].sort(compareLoose);
  return {
    type,
    key,
    projectId: first.projectId ?? "",
    component: first.component ?? null,
    file,
    findings,
    count: findings.length,
    priority,
    dueAt,
    kev: kevCount > 0,
    kevCount,
    malicious,
    epss,
    severity,
    needsReview,
    status: statuses.size === 1 ? /** @type {any} */ ([...statuses][0]) : "mixed",
    open,
    fixedVersions,
    maxFixed: fixedVersions.length ? /** @type {string} */ (fixedVersions[fixedVersions.length - 1]) : null,
    allFixed: allFixed && fixedVersions.length > 0,
    sourceFiles: [...files].sort(),
    direct,
    dev,
  };
}

/**
 * Groups findings. Vulnerabilities and malicious code by component (ecosystem + name + version, per project),
 * configuration rules by file, the rest alone. A group of one becomes a single item.
 * @param {any[]} findings
 * @param {{ byComponent?: boolean, byFile?: boolean, minGroup?: number }} [o]
 * @returns {Group[]}
 */
export function groupFindings(findings, o = {}) {
  const byComponent = o.byComponent !== false;
  const byFile = o.byFile !== false;
  const minGroup = Math.max(1, o.minGroup ?? 2);
  /** @type {Map<string, { type: GroupType, file: string | null, list: any[] }>} */
  const buckets = new Map();
  /** @type {Array<{ type: GroupType, key: string, file: string | null, list: any[] }>} */
  const order = [];
  for (const f of findings ?? []) {
    if (!f) continue;
    /** @type {string | null} */
    let key = null;
    /** @type {GroupType} */
    let type = "single";
    /** @type {string | null} */
    let file = null;
    if (byComponent && (f.kind === "vulnerability" || f.kind === "malicious")) {
      const ck = componentKey(f);
      if (ck) {
        key = "c:" + ck;
        type = "component";
      }
    } else if (byFile && f.kind === "config") {
      file = configFile(f);
      if (file) {
        key = `f:${f.projectId ?? ""}|${file}`;
        type = "file";
      }
    }
    if (!key) {
      order.push({ type: "single", key: "s:" + (f.id ?? f.key ?? order.length), file: null, list: [f] });
      continue;
    }
    let b = buckets.get(key);
    if (!b) {
      b = { type, file, list: [] };
      buckets.set(key, b);
      order.push({ type, key, file, list: b.list });
    }
    b.list.push(f);
  }
  const out = order.map((x) => (x.type !== "single" && x.list.length < minGroup ? aggregate("single", "s:" + (x.list[0]?.id ?? x.key), x.list, null) : aggregate(x.type, x.key, x.list, x.file)));
  return out.sort(compareGroups);
}

/**
 * Numbers for the headline: things to fix (groups, not findings), urgent ones and their nearest deadline.
 * @param {Group[]} groups
 * @param {number} now
 */
export function summarize(groups, now) {
  let todo = 0;
  let urgent = 0;
  /** @type {number | null} */
  let urgentDue = null;
  let later = 0;
  let overdue = 0;
  let findings = 0;
  for (const g of groups) {
    findings += g.count;
    if (g.priority === "P4") later++;
    else todo++;
    if (g.priority === "P1") {
      urgent++;
      if (g.dueAt !== null && (urgentDue === null || g.dueAt < urgentDue)) urgentDue = g.dueAt;
    }
    if (g.dueAt !== null && g.dueAt < now) overdue++;
  }
  return { things: groups.length, todo, later, urgent, urgentDue, overdue, findings };
}

/**
 * Package queries for POST /check: one per component group with a known version (malicious packages are removed,
 * so they need no safe version). At most max entries.
 * @param {Group[]} groups
 * @param {number} [max]
 * @returns {Array<{ ecosystem: string, name: string, version: string }>}
 */
export function checkQueries(groups, max = 500) {
  const seen = new Set();
  const out = [];
  for (const g of groups) {
    const c = g.component;
    if (g.type !== "component" || g.malicious || !c?.version || !c.name || !c.ecosystem) continue;
    const k = checkKey(c.ecosystem, c.name, c.version);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ ecosystem: String(c.ecosystem), name: String(c.name), version: String(c.version) });
    if (out.length >= max) break;
  }
  return out;
}

/** @param {string} eco @param {string} name @param {string | null | undefined} version */
export function checkKey(eco, name, version) {
  return `${String(eco).toLowerCase()}|${name}|${version ?? ""}`;
}

/**
 * Deadline bucket of a group: 0 overdue, 1 within 7 days, 2 later, 3 at the next update.
 * @param {{ dueAt: number | null }} g
 * @param {number} now
 * @param {(dueAt: number | null, now: number) => { state: string, days: number | null }} describeDue
 */
export function dueBucket(g, now, describeDue) {
  const d = describeDue(g.dueAt, now);
  return d.state === "overdue" ? 0 : d.state === "none" ? 3 : (d.days ?? 99) <= 7 ? 1 : 2;
}

/**
 * Reads every page of a paged endpoint (limit 200) until the total is reached or the ceiling is hit.
 * @param {(offset: number, limit: number) => Promise<{ items: any[], total: number, totalCapped?: boolean }>} getPage
 * @param {{ pageSize?: number, max?: number }} [o]
 * @returns {Promise<{ items: any[], total: number, capped: boolean, totalCapped: boolean }>}
 */
export async function fetchAllPages(getPage, o = {}) {
  const size = Math.min(200, Math.max(1, o.pageSize ?? 200));
  const max = Math.max(size, o.max ?? 2000);
  /** @type {any[]} */
  const items = [];
  let total = 0;
  let totalCapped = false;
  for (let offset = 0; offset < max; offset += size) {
    const r = await getPage(offset, Math.min(size, max - offset));
    const page = Array.isArray(r?.items) ? r.items : [];
    total = typeof r?.total === "number" ? r.total : offset + page.length;
    totalCapped = totalCapped || r?.totalCapped === true;
    items.push(...page);
    if (page.length < Math.min(size, max - offset) || items.length >= total) break;
  }
  return { items, total: Math.max(total, items.length), capped: items.length < total, totalCapped };
}
