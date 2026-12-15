// Sentences for the audit log and for notifications, from the codes and fields the daemon really writes
// (logEvent() calls in src/, Notifier.raise() in src/engine/notify.ts). An unknown code, or a sentence that would
// keep an empty {placeholder}, falls back to the code with its most telling fields. Pure: Bun tests pass fakes.

import { fmtBytes, fmtDuration, fmtNumber, fmtDate, fmtTime } from "./format.js";
import { componentLabel, parseEolRef, productLabel } from "./sentences.js";

/** Events whose `reason` is a refusal of a cache folder (src/platform/harden.ts prepareCacheDir), not an error code. */
const CACHE_DIR_EVENTS = new Set(["settings.cache_dir_refused", "daemon.cache_rejected"]);

/**
 * "a, b, c" with at most five names, then "and N more".
 * @param {string[]} items
 * @param {Ctx} c
 */
function listOf(items, c) {
  const shown = items.slice(0, 5).join(", ");
  return items.length > 5 ? `${shown} ${c.t("event.more", { n: items.length - 5 })}` : shown;
}

/**
 * A more precise sentence for some events, picked by their fields: `event.<code>.<variant>`.
 * @param {{ code: string, data?: Record<string, any> }} e
 * @returns {string | null}
 */
function eventVariant(e) {
  const d = e.data ?? {};
  if (e.code === "feed.updated" && typeof d.acceptedShrink === "string") return "accepted";
  if (e.code === "feed.updated" && typeof d.lost === "number" && d.lost > 0) return "lost";
  if (e.code === "feeds.update_requested" && d.acceptShrink === true) return "accept";
  return null;
}

/** @typedef {(key: string, params?: Record<string, unknown>) => string} T */
/** @typedef {{ t: T, has: (key: string) => boolean, lang: string, projectName?: (id: string) => string | null }} Ctx */

/** Fields that best describe an event when there is no sentence for its code. */
const TELLING = ["projectId", "feedId", "tool", "client", "host", "path", "status", "code", "error", "reason", "id", "count", "keys", "fields"];

/** @param {string} s */
const hasHole = (s) => /\{\w+\}/.test(s);

/**
 * Short "key: value" list of the fields of an unknown event.
 * @param {Record<string, unknown>} data
 */
export function telling(data) {
  const keys = Object.keys(data ?? {});
  const ordered = [...TELLING.filter((k) => keys.includes(k)), ...keys.filter((k) => !TELLING.includes(k))];
  return ordered
    .filter((k) => data[k] !== null && data[k] !== undefined && data[k] !== "")
    .slice(0, 4)
    .map((k) => {
      const v = data[k];
      const text = Array.isArray(v) ? v.slice(0, 5).join(", ") : v && typeof v === "object" ? JSON.stringify(v).slice(0, 60) : String(v);
      return `${k}: ${text}`;
    })
    .join(", ");
}

/**
 * @param {string} code
 * @param {Ctx} c
 */
function errorWords(code, c) {
  return c.has("error." + code) ? c.t("error." + code) : c.t("error.unknown", { code });
}

/**
 * Parameters for an event sentence: raw fields plus readable versions of the usual ones.
 * @param {{ code: string, data?: Record<string, unknown> }} e
 * @param {Ctx} c
 */
export function eventParams(e, c) {
  const d = /** @type {Record<string, any>} */ ({ ...(e.data ?? {}) });
  const L = c.lang;
  /** @type {Record<string, unknown>} */
  const p = { ...d };
  if (typeof d.projectId === "string") p.project = c.projectName?.(d.projectId) ?? d.projectId;
  if (typeof d.feedId === "string") p.feed = d.feedId;
  else if (d.feedId === null && e.code === "feeds.update_requested") p.feed = c.t("event.allFeeds");
  if (typeof d.bytes === "number") p.bytes = fmtBytes(d.bytes, L);
  if (typeof d.ms === "number") p.ms = fmtDuration(d.ms, L);
  if (typeof d.durationMs === "number") p.duration = fmtDuration(d.durationMs, L);
  for (const k of ["records", "added", "changed", "removed", "invalid", "components", "newFindings", "fixedFindings", "projects", "count", "fails", "packages", "checked", "active", "lost", "withdrawn", "previous", "next", "peak", "lost30", "limit", "before", "days"]) if (typeof d[k] === "number") p[k] = fmtNumber(d[k], L);
  const err = typeof d.error === "string" ? d.error : typeof d.code === "string" && e.code !== "security.suppressed" ? d.code : null;
  p.error = err ? errorWords(err, c) : "";
  if (typeof d.reason === "string") p.reason = CACHE_DIR_EVENTS.has(e.code) && c.has("cacheDir.reason." + d.reason) ? c.t("cacheDir.reason." + d.reason) : errorWords(d.reason, c);
  // U-24: what kind of drop a person accepted, with its numbers
  if (e.code === "feed.shrink_accepted" && typeof d.code === "string") p.shrink = c.has("event.shrink." + d.code) ? c.t("event.shrink." + d.code, p) : d.code;
  // U-23: closed findings by reason ("version.changed": 2 …)
  if (d.reasons && typeof d.reasons === "object" && !Array.isArray(d.reasons)) {
    p.reasons = Object.entries(d.reasons)
      .map(([r, n]) => `${c.has("fixReason." + r) ? c.t("fixReason." + r) : r}: ${typeof n === "number" ? fmtNumber(n, L) : String(n)}`)
      .join(", ");
  }
  // source.vanished: files as strings or { file, findings }
  if (Array.isArray(d.files)) p.files = listOf(d.files.map((/** @type {any} */ x) => (typeof x === "string" ? x : typeof x?.file === "string" ? x.file : "")).filter(Boolean), c);
  // mcp.rate_limited: one row per caller and minute, with counts per tool
  if (Array.isArray(d.clients)) p.clients = listOf(d.clients.filter((/** @type {unknown} */ x) => typeof x === "string"), c);
  if (d.tools && typeof d.tools === "object" && !Array.isArray(d.tools)) p.tools = listOf(Object.entries(d.tools).map(([k, n]) => `${k} (${typeof n === "number" ? fmtNumber(n, L) : String(n)})`), c);
  if (typeof d.minute === "string" && Number.isFinite(Date.parse(d.minute))) p.minute = fmtTime(Date.parse(d.minute), L);
  if (Array.isArray(d.keys)) p.keys = d.keys.join(", ");
  // daemon.cache_foreign (U-11): entries in the cache folder that Czujka did not make
  if (Array.isArray(d.paths)) p.paths = listOf(d.paths.filter((/** @type {unknown} */ x) => typeof x === "string"), c);
  // db.snapshot_taken, db.rolled_back: feeds of the batch
  if (Array.isArray(d.feeds)) p.feeds = listOf(d.feeds.filter((/** @type {unknown} */ x) => typeof x === "string"), c);
  for (const k of ["rows", "restoredRows"]) if (typeof d[k] === "number") p[k] = fmtNumber(d[k], L);
  if (Array.isArray(d.fields)) p.fields = d.fields.join(", ");
  if (Array.isArray(d.ids)) p.ids = d.ids.join(", ");
  if (Array.isArray(d.failed)) p.failed = d.failed.length ? d.failed.map((/** @type {string} */ id) => (c.has("check." + id) ? c.t("check." + id) : id)).join(", ") : c.t("event.none");
  if (typeof d.status === "string" && (e.code === "selfcheck.finished" || e.code === "scan.finished")) p.status = c.has("event.result." + d.status) ? c.t("event.result." + d.status) : d.status;
  if (typeof d.from === "string") p.from = c.has("status." + d.from) ? c.t("status." + d.from) : d.from;
  if (typeof d.to === "string") p.to = c.has("status." + d.to) ? c.t("status." + d.to) : d.to;
  if (typeof d.until === "string") p.until = fmtDate(d.until, L);
  else p.until = "";
  // guidelines.review_expired: the gate setting whose review date passed
  if (typeof d.setting === "string") p.setting = c.has("review.key." + d.setting) ? c.t("review.key." + d.setting) : d.setting;
  if (typeof d.outcome === "string") p.outcome = c.has("event.outcome." + d.outcome) ? c.t("event.outcome." + d.outcome) : d.outcome;
  if (typeof d.kind === "string" && (e.code === "project.created" || e.code === "project.deleted" || e.code === "scan.started")) p.kind = c.has("project.kind." + d.kind) ? c.t("project.kind." + d.kind) : d.kind;
  if (e.code === "security.suppressed" && typeof d.code === "string") p.what = errorWords(d.code, c);
  if (typeof d.port === "number") p.port = String(d.port);
  if (typeof d.pid === "number") p.pid = String(d.pid);
  if (typeof d.by === "string") p.by = c.has("event.by." + d.by) ? c.t("event.by." + d.by) : d.by;
  if (typeof d.findingId === "number") p.finding = String(d.findingId);
  if (typeof d.package === "string") p.package = d.package;
  else p.package = "";
  return p;
}

/**
 * Event sentence from its code and data. Unknown codes and incomplete sentences fall back to code and fields.
 * @param {{ code: string, data?: Record<string, unknown> }} e
 * @param {Ctx} c
 */
export function eventText(e, c) {
  const fallback = () => c.t("event.unknown", { code: e.code, details: telling(e.data ?? {}) });
  const key = "event." + e.code;
  if (!c.has(key)) return fallback();
  const params = eventParams(e, c);
  const variant = eventVariant(e);
  if (variant && c.has(key + "." + variant)) {
    const precise = c.t(key + "." + variant, params);
    if (!hasHole(precise)) return precise;
  }
  const out = c.t(key, params);
  return hasHole(out) ? fallback() : out;
}

/**
 * Outbound request as parts for the log table: method, host, path, status, size, time.
 * @param {{ code: string, data?: Record<string, any> }} e
 * @param {Ctx} c
 */
export function outboundParts(e, c) {
  const d = e.data ?? {};
  return {
    method: typeof d.method === "string" ? d.method : "GET",
    host: typeof d.host === "string" ? d.host : "",
    path: typeof d.path === "string" ? d.path : "",
    status: typeof d.status === "number" ? String(d.status) : e.code === "outbound.refused" ? c.t("event.refused") : c.t("event.noResponse"),
    size: typeof d.bytes === "number" ? fmtBytes(d.bytes, c.lang) : "",
    time: typeof d.ms === "number" ? fmtDuration(d.ms, c.lang) : "",
    error: typeof d.error === "string" ? errorWords(d.error, c) : typeof d.reason === "string" ? errorWords(d.reason, c) : "",
    source: typeof d.sourceId === "string" ? d.sourceId : "",
  };
}

/**
 * What a notification is about: "jackson-databind 2.9.10", a rule title, or "Node.js 14".
 * @param {Record<string, any>} p
 * @param {Ctx} c
 */
function subject(p, c) {
  if (typeof p.package === "string" && p.package) return componentLabel({ component: { ecosystem: p.ecosystem ?? "", name: p.package, version: p.version ?? null, spec: null } }, c.t);
  if (p.kind === "config" && typeof p.refId === "string") {
    const k = "rule." + p.refId + ".title";
    return c.has(k) ? c.t(k) : p.refId;
  }
  if (p.kind === "eol" && typeof p.refId === "string") {
    const e = parseEolRef(p.refId);
    if (e) return `${productLabel(e.product)} ${e.cycle}`;
  }
  return typeof p.refId === "string" ? p.refId : "";
}

/**
 * Notification sentence from its code and parameters (real names: projectName, refId, package, version,
 * fixedVersion, priority, from, count, summary, blockAt, P1, P2, feedId, errorCode, failed, first).
 * @param {{ code: string, params?: Record<string, any> }} n
 * @param {Ctx} c
 */
export function notificationText(n, c) {
  const p = n.params ?? {};
  const L = c.lang;
  const params = {
    project: p.projectName ?? p.project ?? "",
    what: subject(p, c),
    id: p.kind === "vulnerability" || p.kind === "malicious" ? p.refId ?? p.advisory ?? "" : p.advisory ?? "",
    fixed: p.fixedVersion ?? "",
    ref: p.refId ?? p.advisory ?? "",
    until: p.until ?? "",
    priority: p.priority ?? "",
    from: p.from ?? "",
    n: typeof p.count === "number" ? p.count : 0,
    blockAt: p.blockAt ?? "",
    P1: typeof p.P1 === "number" ? fmtNumber(p.P1, L) : "0",
    P2: typeof p.P2 === "number" ? fmtNumber(p.P2, L) : "0",
    feed: p.feedId ?? p.feed ?? "",
    error: p.errorCode ? errorWords(String(p.errorCode), c) : p.error ? errorWords(String(p.error), c) : "",
    failed: typeof p.failed === "number" ? fmtNumber(p.failed, L) : "",
    first: typeof p.first === "string" && p.first ? (c.has("check." + p.first) ? c.t("check." + p.first) : p.first) : "",
    setting: typeof p.setting === "string" ? (c.has("review.key." + p.setting) ? c.t("review.key." + p.setting) : p.setting) : "",
    // mcp.old_bridge: the AI client still running an old `czujka mcp` binary, and the app's version
    client: typeof p.client === "string" ? p.client : "",
    current: typeof p.current === "string" ? p.current : "",
  };
  const candidates = [];
  if (p.summary) candidates.push(`notif.${n.code}.summary`);
  if (!p.summary && params.id && params.fixed) candidates.push(`notif.${n.code}.fix`);
  if (!p.summary && params.id) candidates.push(`notif.${n.code}.id`);
  candidates.push("notif." + n.code);
  for (const key of candidates) {
    if (!c.has(key)) continue;
    const out = c.t(key, params);
    if (!hasHole(out)) return out;
  }
  return c.t("notif.unknown", { code: n.code });
}
