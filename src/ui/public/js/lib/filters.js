// Address state: routes after "#", filter state in the query part. Pure functions: importable in Bun tests.

/**
 * "#/explore?q=log4j&sev=critical" -> { path: "/explore", params }
 * @param {string} hash
 */
export function parseHash(hash) {
  let h = String(hash ?? "");
  if (h.startsWith("#")) h = h.slice(1);
  if (!h.startsWith("/")) h = "/" + h;
  const qi = h.indexOf("?");
  const rawPath = qi < 0 ? h : h.slice(0, qi);
  const query = qi < 0 ? "" : h.slice(qi + 1);
  const path = rawPath.replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1");
  return { path, params: new URLSearchParams(query) };
}

/**
 * @param {string} path
 * @param {Record<string, string | number | boolean | null | undefined> | URLSearchParams | string} [params]
 */
export function buildHash(path, params) {
  let q = "";
  if (typeof params === "string") q = params.replace(/^\?/, "");
  else if (params instanceof URLSearchParams) q = params.toString();
  else if (params) {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v === null || v === undefined || v === "" || v === false) continue;
      sp.set(k, v === true ? "1" : String(v));
    }
    q = sp.toString();
  }
  return "#" + path + (q ? "?" + q : "");
}

/** Path segments decoded; invalid encoding gives null. @param {string} path */
export function segments(path) {
  try {
    return path.split("/").filter(Boolean).map(decodeURIComponent);
  } catch {
    return null;
  }
}

export const SEVERITIES = /** @type {const} */ (["critical", "high", "medium", "low", "unknown"]);
export const SORTS = /** @type {const} */ (["relevance", "published", "modified", "severity", "epss"]);
export const ID_FAMILIES = /** @type {const} */ (["GHSA", "CVE", "MAL", "PYSEC", "RUSTSEC", "GO", "EUVD", "DSA", "USN", "OSV"]);
export const PAGE_SIZES = /** @type {const} */ ([25, 50, 100, 200]);

export const EXPLORER_DEFAULTS = Object.freeze({
  q: "", eco: "", pkg: "", sev: /** @type {string[]} */ ([]), kev: false, mal: false, epss: 0, cwe: "", src: "",
  from: "", to: "", mod: "", me: false, sort: "relevance", order: "desc", page: 1, size: 50,
});

/** @typedef {{ q: string, eco: string, pkg: string, sev: string[], kev: boolean, mal: boolean, epss: number, cwe: string, src: string, from: string, to: string, mod: string, me: boolean, sort: string, order: string, page: number, size: number }} ExplorerState */

const DATE = /^\d{4}-\d{2}-\d{2}$/;
/** @param {string | null} v */
const bool = (v) => v === "1" || v === "true";
/** @param {string | null} v @param {number} max */
const text = (v, max) => (v ?? "").slice(0, max);

/**
 * Reads and validates the explorer filters. Unknown or broken values fall back to defaults.
 * @param {URLSearchParams} p
 * @returns {ExplorerState}
 */
export function explorerFromParams(p) {
  const sev = (p.get("sev") ?? "").split(",").filter((s) => /** @type {readonly string[]} */ (SEVERITIES).includes(s));
  const epssRaw = Number(p.get("epss"));
  const epss = Number.isFinite(epssRaw) ? Math.min(1, Math.max(0, Math.round(epssRaw * 100) / 100)) : 0;
  const pageRaw = Math.floor(Number(p.get("page")));
  const sizeRaw = Number(p.get("size"));
  const sort = p.get("sort") ?? "";
  const src = (p.get("src") ?? "").toUpperCase();
  const cwe = (p.get("cwe") ?? "").trim().toUpperCase();
  return {
    q: text(p.get("q"), 300),
    eco: text(p.get("eco"), 40),
    pkg: text(p.get("pkg"), 214),
    sev: [...new Set(sev)],
    kev: bool(p.get("kev")),
    mal: bool(p.get("mal")),
    epss,
    cwe: /^(CWE-)?\d{1,5}$/.test(cwe) ? (cwe.startsWith("CWE-") ? cwe : "CWE-" + cwe) : "",
    src: /** @type {readonly string[]} */ (ID_FAMILIES).includes(src) ? src : "",
    from: DATE.test(p.get("from") ?? "") ? /** @type {string} */ (p.get("from")) : "",
    to: DATE.test(p.get("to") ?? "") ? /** @type {string} */ (p.get("to")) : "",
    mod: DATE.test(p.get("mod") ?? "") ? /** @type {string} */ (p.get("mod")) : "",
    me: bool(p.get("me")),
    sort: /** @type {readonly string[]} */ (SORTS).includes(sort) ? sort : "relevance",
    order: p.get("order") === "asc" ? "asc" : "desc",
    page: Number.isFinite(pageRaw) && pageRaw >= 1 ? Math.min(pageRaw, 10_000) : 1,
    size: /** @type {readonly number[]} */ (PAGE_SIZES).includes(sizeRaw) ? sizeRaw : 50,
  };
}

/**
 * Explorer state to the address query (defaults left out, so addresses stay short).
 * @param {ExplorerState} s
 */
export function explorerToParams(s) {
  const sp = new URLSearchParams();
  const d = EXPLORER_DEFAULTS;
  if (s.q) sp.set("q", s.q);
  if (s.eco) sp.set("eco", s.eco);
  if (s.pkg) sp.set("pkg", s.pkg);
  if (s.sev.length) sp.set("sev", s.sev.join(","));
  if (s.kev) sp.set("kev", "1");
  if (s.mal) sp.set("mal", "1");
  if (s.epss) sp.set("epss", String(s.epss));
  if (s.cwe) sp.set("cwe", s.cwe);
  if (s.src) sp.set("src", s.src);
  if (s.from) sp.set("from", s.from);
  if (s.to) sp.set("to", s.to);
  if (s.mod) sp.set("mod", s.mod);
  if (s.me) sp.set("me", "1");
  if (s.sort !== d.sort) sp.set("sort", s.sort);
  if (s.order !== d.order) sp.set("order", s.order);
  if (s.page !== d.page) sp.set("page", String(s.page));
  if (s.size !== d.size) sp.set("size", String(s.size));
  return sp.toString();
}

/**
 * Explorer state to GET /advisories parameters (names from AdvisorySearch).
 * @param {ExplorerState} s
 * @returns {Record<string, string>}
 */
export function explorerToApi(s) {
  /** @type {Record<string, string>} */
  const out = { limit: String(s.size), offset: String((s.page - 1) * s.size) };
  if (s.q) out.q = s.q;
  if (s.eco) out.ecosystem = s.eco;
  if (s.pkg) out.package = s.pkg;
  if (s.sev.length) out.severity = s.sev.join(",");
  if (s.kev) out.kev = "true";
  if (s.mal) out.malicious = "true";
  if (s.epss) out.epssMin = String(s.epss);
  if (s.cwe) out.cwe = s.cwe;
  if (s.src) out.source = s.src;
  if (s.from) out.publishedFrom = s.from;
  if (s.to) out.publishedTo = s.to;
  if (s.mod) out.modifiedFrom = s.mod;
  if (s.me) out.affectsMe = "true";
  if (s.sort !== "relevance") {
    out.sort = s.sort;
    out.order = s.order;
  }
  return out;
}

/**
 * Splits a search query into terms the way the engine reads them: words, "quoted phrases", prefix*.
 * @param {string} q
 * @returns {Array<{ kind: "word" | "phrase" | "prefix", text: string }>}
 */
export function parseQuery(q) {
  const out = [];
  for (const m of String(q).matchAll(/"([^"]*)"|(\S+)/g)) {
    if (m[1] !== undefined) {
      if (m[1].trim()) out.push({ kind: /** @type {const} */ ("phrase"), text: m[1].trim() });
    } else if (m[2]) {
      const w = m[2];
      out.push(w.endsWith("*") && w.length > 1 ? { kind: /** @type {const} */ ("prefix"), text: w.slice(0, -1) } : { kind: /** @type {const} */ ("word"), text: w });
    }
  }
  return out;
}

/**
 * Generic list filters for simple pages (KEV, events): only known keys, trimmed.
 * @param {URLSearchParams} p
 * @param {Record<string, "text" | "bool" | "page">} spec
 */
export function readParams(p, spec) {
  /** @type {Record<string, any>} */
  const out = {};
  for (const [k, kind] of Object.entries(spec)) {
    const v = p.get(k);
    if (kind === "bool") out[k] = bool(v);
    else if (kind === "page") {
      const n = Math.floor(Number(v));
      out[k] = Number.isFinite(n) && n >= 1 ? n : 1;
    } else out[k] = text(v, 200);
  }
  return out;
}
