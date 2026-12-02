// Self-check data in plain words: the reason of a skip or failure as a sentence, the rest as label and value pairs.
// Pure: takes the translator and formatters as arguments, so Bun tests can pass fakes.

/** Numbers that are identifiers, not amounts: no thousands separator. */
const PLAIN_NUMBERS = new Set(["port", "pid", "exit", "version", "expected"]);
/** Values shown in a monospaced font (identifiers, hashes, hosts, paths). */
const MONO = new Set(["advisory", "advisories", "sha256", "expected", "installed", "host", "addresses", "foreign", "never", "stale", "failed", "first", "dependencies", "loose", "broad", "integrity", "detail", "path", "sid"]);
/** Keys that never go into the table: they are the sentence above it. */
const SKIP = new Set(["reason", "error"]);
/** Millisecond timestamps. */
const TIMESTAMPS = new Set(["newestAdvisory", "now", "at", "ts"]);

/**
 * @typedef {{ t: (k: string, p?: Record<string, unknown>) => string, has: (k: string) => boolean, lang: string,
 *   fmtDate: (v: any, l: string) => string, fmtDateTime: (v: any, l: string) => string,
 *   fmtNumber: (v: any, l: string) => string, fmtDuration: (v: any, l: string) => string }} Deps
 * @typedef {{ label: string, value: string, mono?: boolean, nested?: Array<{ label: string, value: string, mono?: boolean }> }} Row
 */

/**
 * @param {string} key
 * @param {Deps} d
 * @param {string} [parent]
 */
function label(key, d, parent) {
  const k = parent ? `check.data.${parent}.${key}` : `check.data.${key}`;
  return d.has(k) ? d.t(k) : key;
}

/**
 * Value of one data field as text.
 * @param {string} key
 * @param {unknown} v
 * @param {Deps} d
 * @returns {string}
 */
export function checkValue(key, v, d) {
  if (v === null || v === undefined) return d.t("check.none");
  if (typeof v === "boolean") return d.t(v ? "bool.yes" : "bool.no");
  if (typeof v === "number") {
    if (/Ms$/.test(key)) return d.fmtDuration(v, d.lang);
    if (TIMESTAMPS.has(key) || v > 1e12) return d.fmtDateTime(v, d.lang);
    if (PLAIN_NUMBERS.has(key)) return String(v);
    return d.fmtNumber(v, d.lang);
  }
  if (typeof v === "string") {
    if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return d.fmtDate(v, d.lang);
    if (key === "verdict") return d.has("check.verdict." + v) ? d.t("check.verdict." + v) : v;
    if (key === "first" && d.has("check." + v)) return d.t("check." + v);
    return v;
  }
  if (Array.isArray(v)) {
    if (!v.length) return d.t("check.none");
    return v
      .map((x) => (x && typeof x === "object" ? Object.entries(x).map(([k, y]) => `${label(k, d)}: ${checkValue(k, y, d)}`).join(", ") : key === "failed" && d.has(`check.data.statuses.${x}`) ? d.t(`check.data.statuses.${x}`) : checkValue(key, x, d)))
      .join(key === "loose" || key === "broad" ? "; " : ", ");
  }
  if (typeof v === "object") return Object.entries(/** @type {Record<string, unknown>} */ (v)).map(([k, y]) => `${label(k, d, key)}: ${checkValue(k, y, d)}`).join(", ");
  return String(v);
}

/**
 * Sentence and table of a self-check item.
 * @param {{ id: string, status: string, data?: Record<string, unknown> }} item
 * @param {Deps} d
 * @returns {{ reason: string | null, rows: Row[] }}
 */
export function checkFacts(item, d) {
  const data = item.data && typeof item.data === "object" ? item.data : {};
  /** @type {string | null} */
  let reason = null;
  const params = /** @type {Record<string, unknown>} */ ({});
  for (const [k, v] of Object.entries(data)) params[k] = typeof v === "string" || typeof v === "number" ? checkValue(k, v, d) : Array.isArray(v) ? checkValue(k, v, d) : "";
  if (typeof data.error === "string") {
    const k = "check.error." + data.error;
    reason = d.has(k) ? d.t(k, params) : d.t("check.error.unknown", { code: data.error });
  } else if (typeof data.reason === "string") {
    const k = "check.reason." + data.reason;
    reason = d.has(k) ? d.t(k, params) : d.t("check.reason.unknown", { code: data.reason });
  }
  /** @type {Row[]} */
  const rows = [];
  for (const [k, v] of Object.entries(data)) {
    if (SKIP.has(k)) continue;
    if (k === "detail" && typeof data.error !== "string") continue;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const nested = Object.entries(/** @type {Record<string, unknown>} */ (v)).map(([nk, nv]) => ({ label: label(nk, d, k), value: checkValue(nk, nv, d), mono: MONO.has(nk) }));
      if (nested.length) rows.push({ label: label(k, d), value: "", nested });
      continue;
    }
    rows.push({ label: label(k, d), value: checkValue(k, v, d), mono: MONO.has(k) });
  }
  return { reason, rows };
}
