// Data helpers: CVSS vectors, OSV ranges, version order, export, guidelines validation. Pure: importable in Bun tests.

/**
 * "CVSS:3.1/AV:N/AC:L/..." -> { version: "3.1", metrics: [{ key: "AV", value: "N" }, ...] }
 * @param {string | null | undefined} vector
 */
export function parseCvss(vector) {
  if (typeof vector !== "string") return null;
  const parts = vector.trim().split("/");
  const head = /^CVSS:(\d\.\d)$/.exec(parts[0] ?? "");
  const version = head ? /** @type {string} */ (head[1]) : "2.0";
  const metrics = [];
  for (const p of head ? parts.slice(1) : parts) {
    const m = /^([A-Za-z]{1,3}):([A-Za-z]{1,2})$/.exec(p);
    if (!m) return null;
    metrics.push({ key: /** @type {string} */ (m[1]), value: /** @type {string} */ (m[2]) });
  }
  return metrics.length ? { version, metrics } : null;
}

/**
 * OSV range events to readable intervals: ">= 2.0.0, < 2.15.0", "< 4.17.21", "<= 1.2.3", ">= 1.0 (no fix)".
 * @param {Array<{ type: string, events: Array<Record<string, string>> }>} ranges
 * @returns {string[]}
 */
export function rangesText(ranges) {
  const out = [];
  for (const r of ranges ?? []) {
    /** @type {string | null} */
    let lo = null;
    for (const e of r.events ?? []) {
      if (e.introduced !== undefined) lo = e.introduced;
      else if (e.fixed !== undefined) {
        out.push(lo === null || lo === "0" ? `< ${e.fixed}` : `≥ ${lo}, < ${e.fixed}`);
        lo = null;
      } else if (e.last_affected !== undefined) {
        out.push(lo === null || lo === "0" ? `≤ ${e.last_affected}` : `≥ ${lo}, ≤ ${e.last_affected}`);
        lo = null;
      } else if (e.limit !== undefined) {
        out.push(lo === null || lo === "0" ? `< ${e.limit}` : `≥ ${lo}, < ${e.limit}`);
        lo = null;
      }
    }
    if (lo !== null) out.push(lo === "0" ? "*" : `≥ ${lo}`);
  }
  return out;
}

/**
 * Loose version order for display (axis of versions). Not used for matching: the scanner does that per scheme.
 * @param {string} a
 * @param {string} b
 */
export function compareLoose(a, b) {
  const pa = String(a).split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = String(b).split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return String(a).localeCompare(String(b));
}

/**
 * CSV cell, quoted, with a guard against formula injection in spreadsheets.
 * @param {unknown} v
 */
export function csvCell(v) {
  let s = v === null || v === undefined ? "" : Array.isArray(v) ? v.join(" ") : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

/**
 * @param {string[]} header
 * @param {unknown[][]} rows
 */
export function toCsv(header, rows) {
  return [header.map(csvCell).join(","), ...rows.map((r) => r.map(csvCell).join(","))].join("\r\n") + "\r\n";
}

const SEV = ["critical", "high", "medium", "low", "unknown"];
const BLOCK = ["P1", "P2", "P3", "P4", "never"];
const KEYS = ["note", "minSeverity", "relaxDevDependencies", "blockAt", "ecosystems", "exclude", "ignores", "disabledRules", "gateExemptEcosystems", "reviewBy"];
export const MAX_IGNORE_DAYS = 180;
/** Settings that loosen the gate and carry a review date (Guidelines.reviewBy, src/engine/review.ts). */
export const REVIEWED = ["blockAt", "minSeverity", "exclude", "disabledRules", "gateExemptEcosystems"];
/** Days a review date reaches when a person renews a setting or adds one from the gate (LIMITS.defaultReviewDays). */
export const DEFAULT_REVIEW_DAYS = 90;

/**
 * Checks a Guidelines object written by hand. Returns error codes with parameters (the panel translates them).
 * @param {unknown} g
 * @param {number} now
 * @returns {Array<{ code: string, params: Record<string, string | number> }>}
 */
export function validateGuidelines(g, now) {
  /** @type {Array<{ code: string, params: Record<string, string | number> }>} */
  const errs = [];
  const add = (/** @type {string} */ code, /** @type {Record<string, string | number>} */ params = {}) => errs.push({ code, params });
  if (!g || typeof g !== "object" || Array.isArray(g)) {
    add("gl.notObject");
    return errs;
  }
  const o = /** @type {Record<string, unknown>} */ (g);
  for (const k of Object.keys(o)) if (!KEYS.includes(k)) add("gl.unknownKey", { key: k });
  if (o.note !== undefined && typeof o.note !== "string") add("gl.type", { key: "note", type: "string" });
  if (typeof o.note === "string" && o.note.length > 2000) add("gl.tooLong", { key: "note", max: 2000 });
  if (o.minSeverity !== undefined && !SEV.includes(String(o.minSeverity))) add("gl.enum", { key: "minSeverity", values: SEV.join(", ") });
  if (o.blockAt !== undefined && !BLOCK.includes(String(o.blockAt))) add("gl.enum", { key: "blockAt", values: BLOCK.join(", ") });
  if (o.relaxDevDependencies !== undefined && typeof o.relaxDevDependencies !== "boolean") add("gl.type", { key: "relaxDevDependencies", type: "boolean" });
  for (const k of ["ecosystems", "exclude", "disabledRules", "gateExemptEcosystems"]) {
    const v = o[k];
    if (v !== undefined && (!Array.isArray(v) || v.some((x) => typeof x !== "string"))) add("gl.type", { key: k, type: "string[]" });
  }
  if (o.reviewBy !== undefined) {
    if (!o.reviewBy || typeof o.reviewBy !== "object" || Array.isArray(o.reviewBy)) add("gl.type", { key: "reviewBy", type: "object" });
    else
      for (const [k, v] of Object.entries(o.reviewBy)) {
        if (!REVIEWED.includes(k)) add("gl.unknownKey", { key: "reviewBy." + k });
        else if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) add("gl.reviewDate", { key: k });
      }
  }
  if (o.ignores !== undefined) {
    if (!Array.isArray(o.ignores)) add("gl.type", { key: "ignores", type: "array" });
    else
      o.ignores.forEach((r, i) => {
        const n = i + 1;
        if (!r || typeof r !== "object") return add("gl.ignoreShape", { n });
        const rr = /** @type {Record<string, unknown>} */ (r);
        if (typeof rr.id !== "string" || !rr.id.trim()) add("gl.ignoreId", { n });
        if (typeof rr.reason !== "string" || rr.reason.trim().length < 3) add("gl.ignoreReason", { n });
        const until = untilProblem(rr.until, now);
        if (until) add(until, { n, max: MAX_IGNORE_DAYS });
      });
  }
  return errs;
}

/**
 * @param {unknown} until
 * @param {number} now
 * @returns {string | null} error code or null when the date is valid
 */
export function untilProblem(until, now) {
  if (typeof until !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(until)) return "gl.ignoreUntil";
  const t = Date.parse(until + "T23:59:59Z");
  if (!Number.isFinite(t)) return "gl.ignoreUntil";
  if (t < now) return "gl.ignorePast";
  if (t > now + (MAX_IGNORE_DAYS + 1) * 86_400_000) return "gl.ignoreTooFar";
  return null;
}

/**
 * Example arguments for a JSON schema (MCP map): required properties with sample values.
 * @param {any} schema
 */
export function exampleFromSchema(schema) {
  if (!schema || typeof schema !== "object") return {};
  /** @type {Record<string, unknown>} */
  const out = {};
  const props = schema.properties ?? {};
  const req = new Set(schema.required ?? []);
  for (const [k, p] of Object.entries(props)) {
    if (!req.has(k) && Object.keys(out).length >= 1) continue;
    out[k] = sampleValue(k, /** @type {any} */ (p));
  }
  return out;
}

/** @param {string} key @param {any} p */
function sampleValue(key, p) {
  if (p?.enum?.length) return p.enum[0];
  switch (p?.type) {
    case "array": return [sampleValue(key, p.items ?? { type: "object" })];
    case "object":
      if (p.properties) return Object.fromEntries(Object.entries(p.properties).map(([k, v]) => [k, sampleValue(k, v)]));
      return {};
    case "integer":
    case "number": return 50;
    case "boolean": return true;
    default: {
      const samples = { ecosystem: "npm", name: "lodash", version: "4.17.20", path: "/home/me/project", project: "prj_sklepweb0001", id: "CVE-2021-44228", q: "log4j", file: "Dockerfile" };
      return /** @type {Record<string, string>} */ (samples)[key] ?? "";
    }
  }
}

/** Engine ceiling of exact totals (uwagi-engine §7): a total at this value is "at least". */
export const TOTAL_CEILING = 100_000;

/**
 * True when a page's total is a lower bound: the server says so (totalCapped), or the total sits at the ceiling.
 * @param {{ total?: number, totalCapped?: boolean } | null | undefined} page
 */
export function isTotalCapped(page) {
  if (!page) return false;
  return page.totalCapped === true || (typeof page.total === "number" && page.total >= TOTAL_CEILING);
}

/**
 * State of the last scan when the gate is closed for a reason other than findings: "error" (the scan failed),
 * "partial" (it did not read the whole project), "vanished" (a file with open findings is no longer read, U-23)
 * or "data" (no vulnerability data for an ecosystem). Null otherwise.
 * @param {any} st
 * @returns {"partial" | "error" | "vanished" | "data" | null}
 */
export function incompleteScan(st) {
  const s = st?.lastScanStatus ?? st?.project?.lastScanStatus ?? null;
  if (s === "error") return "error";
  // The server's reasons decide when it sent them: a partial scan whose only gap was data that has since arrived
  // (or that a person exempted) no longer closes the gate.
  if (Array.isArray(st?.blockReasons)) {
    const why = st.blockReasons;
    if (why.includes("scan.failed")) return "error";
    if (why.includes("scan.incomplete")) return "partial";
    if (why.includes("source.vanished")) return "vanished";
    if (why.includes("data.missing")) return "data";
    return null;
  }
  return s === "partial" ? "partial" : null;
}

/**
 * True when files of the project may have changed since its last scan (GET /projects/:id sends stale: true, U-06):
 * the stored gate is then not an answer, a new scan is.
 * @param {any} st
 */
export function isStale(st) {
  return st?.stale === true;
}

/**
 * True when a list (GET /projects, overview) did not check within its time budget whether the files changed
 * (stale: null). Such a project is never shown green: nobody showed its result to be current.
 * @param {any} st
 */
export function freshnessUnknown(st) {
  return st?.stale === null;
}

/**
 * Local calendar day of a timestamp, YYYY-MM-DD (review dates are local days, like the engine's).
 * @param {number} ms
 */
export function localDay(ms) {
  const d = new Date(ms);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, "0"), String(d.getDate()).padStart(2, "0")].join("-");
}

/**
 * day + n calendar days, YYYY-MM-DD.
 * @param {string} day @param {number} n
 */
export function addDaysTo(day, n) {
  const [y, m, d] = day.split("-").map(Number);
  const x = new Date(Date.UTC(y, m - 1, d + n));
  return x.toISOString().slice(0, 10);
}

/**
 * True when the setting key of g loosens the gate (same rule as the engine's review.ts loosens).
 * @param {any} g @param {string} key
 */
export function loosensGate(g, key) {
  if (!g) return false;
  if (key === "blockAt") return g.blockAt === "never";
  if (key === "minSeverity") return typeof g.minSeverity === "string" && g.minSeverity !== "unknown";
  return Array.isArray(g[key]) && g[key].length > 0;
}

/**
 * Guidelines with a fresh review date for key (today + DEFAULT_REVIEW_DAYS): renewing it, or adding to a setting whose
 * date passed or was never set. A date still running is kept.
 * @param {any} g @param {string} key @param {number} now
 */
export function withFreshReview(g, key, now) {
  const today = localDay(now);
  const stored = g?.reviewBy?.[key];
  if (typeof stored === "string" && stored >= today) return g;
  return { ...g, reviewBy: { ...(g?.reviewBy ?? {}), [key]: addDaysTo(today, DEFAULT_REVIEW_DAYS) } };
}

/**
 * Guidelines with the loosening of key removed, together with its review date.
 * @param {any} g @param {string} key
 */
export function withoutLoosening(g, key) {
  const out = { ...g };
  delete out[key];
  if (out.reviewBy) {
    const rb = { ...out.reviewBy };
    delete rb[key];
    if (Object.keys(rb).length) out.reviewBy = rb;
    else delete out.reviewBy;
  }
  return out;
}

/**
 * Light to show for a project: never green (or grey) when the last scan failed or was incomplete, and never green
 * when the files changed after the last scan.
 * @param {any} st project status or an overview row
 * @returns {"ok" | "warn" | "alert" | "unknown"}
 */
export function effectiveLight(st) {
  const scan = incompleteScan(st);
  const light = st?.light ?? "unknown";
  if (scan && (light === "ok" || light === "unknown")) return scan === "error" ? "alert" : "warn";
  if ((isStale(st) || freshnessUnknown(st)) && light === "ok") return "unknown";
  return light;
}

/** Details of manifest.include_missing that name a kind of include, not a missing path (src/scan/parsers/python.ts). */
const INCLUDE_KINDS = new Set(["outside", "absolute", "url", "unresolved"]);
/** Details of scan.nested_repo: what the nested repository is (src/scan/nested-repo.ts, U-08). */
const NESTED_REPO_KINDS = new Set(["worktree", "submodule", "vendored"]);

/**
 * Dictionary key and parameters of one scan warning. A detail that names a kind of problem picks a more precise
 * sentence (scanWarn.CODE.VARIANT) when the dictionary has one; otherwise the sentence of the code.
 * @param {{ code: string, file?: string, detail?: string }} w
 * @param {(key: string) => boolean} has
 * @returns {{ key: string, params: Record<string, unknown> }}
 */
export function scanWarnKey(w, has) {
  const code = String(w?.code ?? "");
  const detail = typeof w?.detail === "string" ? w.detail : w?.detail === undefined || w?.detail === null ? "" : String(w.detail);
  /** @type {Record<string, unknown>} */
  const params = { file: w?.file ?? "", detail };
  let variant = "";
  const counted = /^([a-z]+):(\d+)$/.exec(detail);
  if (code === "manifest.include_missing" && INCLUDE_KINDS.has(detail)) variant = detail;
  else if (code === "scan.nested_repo" && NESTED_REPO_KINDS.has(detail)) variant = detail;
  else if (code === "manifest.unsupported" && /:dynamic$/.test(detail)) variant = "dynamic";
  else if (code === "manifest.unsupported" && (detail === "setup.py" || detail === "setup.cfg")) variant = "setup";
  else if (code === "scan.failed" && (detail === "scan.path_refused" || detail === "project.path_not_found")) variant = detail;
  else if (code === "manifest.parse_failed") {
    // detail "format:reason@line" (scan.ts reasonOf)
    const m = /^[\w-]+:([a-z_]+)(?:@(\d+))?$/.exec(detail);
    if (m) {
      variant = /** @type {string} */ (m[1]);
      if (m[2]) params.line = Number(m[2]);
    }
  } else if (code === "scan.skipped_dir_not_probed" && detail.startsWith("ref:")) {
    variant = "ref";
    params.manifest = detail.slice(4);
  } else if (counted) {
    // "outside:2", "unnamed:1", "declarations:3", "entries:5000", "unread:4"
    variant = /** @type {string} */ (counted[1]);
    params.n = Number(counted[2]);
  } else if (/^\d+$/.test(detail)) params.n = Number(detail);
  else if (code === "manifest.custom_registry") {
    const i = detail.indexOf(":");
    params.host = i >= 0 ? detail.slice(i + 1) : detail;
  }
  if (params.n === undefined) params.n = 0;
  const precise = variant ? "scanWarn." + code + "." + variant : "";
  if (precise && has(precise)) return { key: precise, params };
  if (has("scanWarn." + code)) return { key: "scanWarn." + code, params };
  return { key: "scanWarn.unknown", params: { ...params, code } };
}

/**
 * Sentence of one scan warning.
 * @param {{ code: string, file?: string, detail?: string }} w
 * @param {(key: string, params?: Record<string, unknown>) => string} t
 * @param {(key: string) => boolean} has
 */
export function scanWarnText(w, t, has) {
  const k = scanWarnKey(w, has);
  return t(k.key, k.params);
}

/**
 * Parameters of a feed error, from FeedInfo.errorDetail (the daemon stores JSON.stringify of the error data, cut at
 * 500 characters). A detail that is not a JSON object is passed as {detail}.
 * @param {string | null | undefined} detail
 * @returns {Record<string, unknown>}
 */
export function feedErrorParams(detail) {
  /** @type {Record<string, unknown>} */
  const out = { detail: typeof detail === "string" ? detail : "" };
  if (typeof detail !== "string" || !detail.startsWith("{")) return out;
  try {
    const o = JSON.parse(detail);
    if (o && typeof o === "object" && !Array.isArray(o)) {
      for (const [k, v] of Object.entries(o)) if (typeof v === "number" || typeof v === "string") out[k] = v;
      if (Array.isArray(o.paths)) out.paths = o.paths.filter((/** @type {unknown} */ x) => typeof x === "string").slice(0, 5).join(", ");
    }
  } catch {
    // cut at 500 characters or not JSON: only {detail}
  }
  return out;
}

/** Feed error codes after which a person may accept the drop in records (U-24). */
export const SHRINK_CODES = new Set(["feed.mass_drop", "feed.mass_drop_30d", "feed.mass_withdrawn"]);

/**
 * Safe version from one POST /check answer: the version, "review" when an entry cannot be evaluated for the
 * candidate version (U-28: notes has needs_review, never a guess), or null when no clean version exists.
 * @param {{ safeVersion?: string | null, notes?: string[] }} item
 * @returns {string | null}
 */
export function safeFromCheck(item) {
  if (typeof item?.safeVersion === "string" && item.safeVersion) return item.safeVersion;
  return Array.isArray(item?.notes) && item.notes.includes("needs_review") ? "review" : null;
}
