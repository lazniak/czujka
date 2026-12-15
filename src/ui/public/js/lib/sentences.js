// Sentences built from machine codes (Z8: the server returns codes, the panel writes the words).
// Pure functions: they take a translate function t(key, params), so Bun tests can pass a fake one.

import { describeDue, fmtDate } from "./format.js";
import { fixCommand, removeCommand } from "./fix.js";

/** @typedef {(key: string, params?: Record<string, unknown>) => string} T */

/** Product names are proper nouns: the same in every language. */
export const PRODUCT_LABELS = {
  nodejs: "Node.js", python: "Python", postgresql: "PostgreSQL", openssl: "OpenSSL", ubuntu: "Ubuntu", go: "Go",
  java: "Java", dotnet: ".NET", php: "PHP", ruby: "Ruby", debian: "Debian", alpine: "Alpine Linux", nginx: "nginx",
  mysql: "MySQL", redis: "Redis", "docker-engine": "Docker Engine", git: "Git", windows: "Windows", bun: "Bun", deno: "Deno",
};

/** @param {string} product */
export function productLabel(product) {
  return /** @type {Record<string,string>} */ (PRODUCT_LABELS)[product] ?? product;
}

/**
 * "eol:nodejs:16" -> { product: "nodejs", cycle: "16" }
 * @param {string} ref
 */
export function parseEolRef(ref) {
  const m = /^eol:([^:]+):(.+)$/.exec(String(ref));
  return m ? { product: /** @type {string} */ (m[1]), cycle: /** @type {string} */ (m[2]) } : null;
}

/** Short name of a package for sentences: Maven "group:artifact" shows the artifact. @param {string} eco @param {string} name */
export function shortName(eco, name) {
  if (String(eco).toLowerCase() === "maven" && name.includes(":")) return name.slice(name.indexOf(":") + 1);
  return name;
}

/**
 * @param {{ component: any }} f
 * @param {T} t
 */
export function componentLabel(f, t) {
  const c = f.component;
  if (!c) return "";
  const n = shortName(c.ecosystem, c.name);
  return c.version ? `${n} ${c.version}` : c.spec ? `${n} ${c.spec}` : t("finding.versionUnknown", { name: n });
}

/**
 * One sentence: what is this.
 * @param {any} f Finding
 * @param {T} t
 * @param {string} lang
 */
export function findingWhat(f, t, lang) {
  const pkg = componentLabel(f, t);
  switch (f.kind) {
    case "malicious":
      return t("what.malicious", { pkg });
    case "eol": {
      const e = parseEolRef(f.refId);
      const product = e ? productLabel(e.product) : f.component?.name ?? f.refId;
      const date = f.evidence && typeof f.evidence.eolFrom === "string" ? fmtDate(f.evidence.eolFrom, lang) : "";
      return date ? t("what.eol", { product, cycle: e?.cycle ?? f.component?.version ?? "", date }) : t("what.eolNoDate", { product, cycle: e?.cycle ?? "" });
    }
    case "config": {
      const key = "rule." + f.refId + ".title";
      const title = t(key);
      const file = f.evidence?.file ?? f.component?.sourceFile ?? "";
      return title === key ? t("what.config", { rule: f.refId, file }) : t("what.configKnown", { title, file });
    }
    default: {
      const sev = f.severity && f.severity !== "unknown" ? t("sevAdj." + f.severity) : null;
      return sev ? t("what.vulnerability", { sev, pkg }) : t("what.vulnerabilityUnknown", { pkg });
    }
  }
}

/**
 * What to do, with an optional command to copy.
 * @param {any} f Finding
 * @param {T} t
 * @returns {{ text: string, command: string | null }}
 */
export function findingTodo(f, t) {
  const c = f.component;
  const name = c ? shortName(c.ecosystem, c.name) : "";
  if (f.kind === "malicious") {
    return { text: t("todo.malicious", { name }), command: c ? removeCommand(c.ecosystem, c.name, { sourceFile: c.sourceFile }) : null };
  }
  if (f.kind === "eol") {
    const e = parseEolRef(f.refId);
    const product = e ? productLabel(e.product) : name;
    return { text: f.fixedVersion ? t("todo.eol", { product, latest: f.fixedVersion }) : t("todo.eolNoLatest", { product }), command: null };
  }
  if (f.kind === "config") {
    const key = "rule." + f.refId + ".fix";
    const fix = t(key);
    const where = f.evidence?.line ? t("todo.configWhere", { file: f.evidence.file ?? "", line: f.evidence.line }) : t("todo.configFile", { file: f.evidence?.file ?? c?.sourceFile ?? "" });
    return { text: fix === key ? where : `${fix} ${where}`, command: null };
  }
  if (c && !c.version) return { text: t("todo.review", { name, spec: c.spec ?? "" }), command: null };
  if (f.fixedVersion && c) {
    return { text: t("todo.upgrade", { name, version: f.fixedVersion }), command: fixCommand(c.ecosystem, c.name, f.fixedVersion, { sourceFile: c.sourceFile, dev: c.dev }) };
  }
  return { text: t("todo.noFix"), command: null };
}

/**
 * Deadline as words: "do piątku", "dziś", "3 dni po terminie", "przy najbliższej aktualizacji".
 * @param {number | null | undefined} dueAt
 * @param {number} now
 * @param {T} t
 * @param {string} lang
 */
export function dueText(dueAt, now, t, lang) {
  const d = describeDue(dueAt, now);
  if (d.key === "due.weekday") return t("due.weekday", { by: t("day.by." + d.params.weekday), n: d.params.n });
  if (d.key === "due.inDays") return t("due.inDays", { n: d.params.n, date: fmtDate(/** @type {number} */ (dueAt), lang) });
  return t(d.key, d.params);
}

/**
 * Short "by when" phrase for the headline.
 * @param {number | null | undefined} dueAt
 * @param {number} now
 * @param {T} t
 * @param {string} lang
 */
export function byPhrase(dueAt, now, t, lang) {
  const d = describeDue(dueAt, now);
  switch (d.state) {
    case "overdue": return t("by.overdue");
    case "today": return t("by.today");
    case "tomorrow": return t("by.tomorrow");
    case "soon": return t("day.by." + d.params.weekday);
    case "later": return t("by.date", { date: fmtDate(/** @type {number} */ (dueAt), lang) });
    default: return t("by.update");
  }
}

/**
 * Headline of the Start screen.
 * @param {{ light: string, open: Record<string, number>, projects: any[] }} ov Overview
 * @param {number | null} nearestP1Due
 * @param {number} now
 * @param {T} t
 * @param {string} lang
 * @returns {{ title: string, tone: "ok"|"warn"|"alert"|"unknown" }}
 */
export function headline(ov, nearestP1Due, now, t, lang) {
  if (!ov.projects.length) return { title: t("start.headline.noProjects"), tone: "unknown" };
  if (ov.light === "unknown") return { title: t("start.headline.notScanned"), tone: "unknown" };
  const todo = (ov.open.P1 ?? 0) + (ov.open.P2 ?? 0) + (ov.open.P3 ?? 0);
  if (!todo) return { title: t("start.headline.ok"), tone: "ok" };
  const todoText = t("start.todo", { n: todo });
  if (ov.open.P1) return { title: t("start.headline.urgent", { todo: todoText, urgent: t("start.urgent", { n: ov.open.P1, by: byPhrase(nearestP1Due, now, t, lang) }) }), tone: "alert" };
  return { title: t("start.headline.todo", { todo: todoText }), tone: "warn" };
}

/**
 * Translated priority reasons: "kev" -> "w katalogu KEV". Unknown codes stay as they are.
 * @param {string} code
 * @param {T} t
 */
export function reasonText(code, t) {
  const key = "reason." + String(code).replace(/[^a-z0-9]+/gi, "_").replace(/^_|_$/g, "");
  const out = t(key);
  return out === key ? code : out;
}

// ---------------------------------------------------------------- groups (one card per component or file)

/**
 * Label of a group's component: "log4j-core 2.14.1".
 * @param {{ component: any }} g
 * @param {T} t
 */
export function groupLabel(g, t) {
  return componentLabel({ component: g.component }, t);
}

/**
 * One sentence for a component group: "log4j-core 2.14.1 ma 4 znane podatności, jedna jest wykorzystywana w atakach."
 * @param {{ type: string, component: any, count: number, kevCount: number, malicious: boolean, file: string | null }} g
 * @param {T} t
 */
export function groupWhat(g, t) {
  if (g.type === "file") return t("grp.fileWhat", { file: g.file ?? "", n: g.count });
  const pkg = groupLabel(g, t);
  if (g.malicious) return t("grp.malicious", { pkg, n: g.count });
  const what = t("grp.vulns", { pkg, n: g.count });
  return g.kevCount ? t("grp.whatKev", { what, kev: t("grp.kevPart", { n: g.kevCount }) }) : t("grp.whatEnd", { what });
}

/**
 * What to do for a component group.
 * safe: undefined while POST /check runs, a string with the version that closes every confirmed hit,
 * null when no such version exists, "review" when an entry cannot be evaluated for the candidate (a person judges),
 * "error" when the check could not run.
 * @param {{ component: any, malicious: boolean, maxFixed: string | null, allFixed: boolean, dev: boolean }} g
 * @param {string | null | undefined} safe
 * @param {T} t
 * @returns {{ text: string, command: string | null, pending: boolean }}
 */
export function groupTodo(g, safe, t) {
  const c = g.component;
  const name = c ? shortName(c.ecosystem, c.name) : "";
  if (g.malicious) return { text: t("todo.malicious", { name }), command: c ? removeCommand(c.ecosystem, c.name, { sourceFile: c.sourceFile }) : null, pending: false };
  if (c && !c.version) return { text: t("todo.review", { name, spec: c.spec ?? "" }), command: null, pending: false };
  if (safe === undefined) return { text: t("grp.todo.checking"), command: null, pending: true };
  // U-28: some entry cannot be evaluated for the candidate version: no proposal, a person judges
  if (safe === "review") return { text: t("grp.todo.needsReview", { name }), command: null, pending: false };
  if (typeof safe === "string" && safe !== "error" && c) {
    return { text: t("grp.todo.upgrade", { name, version: safe }), command: fixCommand(c.ecosystem, c.name, safe, { sourceFile: c.sourceFile, dev: g.dev }), pending: false };
  }
  if (safe === null) return { text: t("grp.todo.noSafe"), command: null, pending: false };
  if (g.allFixed && g.maxFixed && c) {
    return { text: t("grp.todo.upgradeAtLeast", { name, version: g.maxFixed }), command: fixCommand(c.ecosystem, c.name, g.maxFixed, { sourceFile: c.sourceFile, dev: g.dev }), pending: false };
  }
  return { text: t("todo.noFix"), command: null, pending: false };
}

/**
 * Headline of the Start screen in things to do (groups), not findings: "14 rzeczy do poprawienia, 3 pilne do soboty."
 * @param {{ light: string, projects: any[] }} ov Overview
 * @param {{ todo: number, urgent: number, urgentDue: number | null }} sum from groups.summarize()
 * @param {number} now
 * @param {T} t
 * @param {string} lang
 * @returns {{ title: string, tone: "ok"|"warn"|"alert"|"unknown" }}
 */
export function headlineGroups(ov, sum, now, t, lang) {
  if (!ov.projects.length) return { title: t("start.headline.noProjects"), tone: "unknown" };
  if (ov.light === "unknown") return { title: t("start.headline.notScanned"), tone: "unknown" };
  if (!sum.todo) {
    // U-06: nothing to do in the stored results, but a repository changed after its scan (or was not checked in time)
    const repos = ov.projects.filter((p) => p.kind === "repo" && p.lastScanAt);
    if (repos.some((p) => p.stale === true)) return { title: t("start.headline.stale"), tone: "unknown" };
    if (repos.some((p) => p.stale === null)) return { title: t("start.headline.unchecked"), tone: "unknown" };
    return { title: t("start.headline.ok"), tone: "ok" };
  }
  const todoText = t("start.things", { n: sum.todo });
  if (sum.urgent) return { title: t("start.headline.urgent", { todo: todoText, urgent: t("start.urgent", { n: sum.urgent, by: byPhrase(sum.urgentDue, now, t, lang) }) }), tone: "alert" };
  return { title: t("start.headline.todo", { todo: todoText }), tone: "warn" };
}
