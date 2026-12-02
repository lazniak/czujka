// Formatting through Intl. Pure functions: importable in Bun tests. No text of their own: words come from the dictionary.

export const DAY = 86_400_000;

/** @param {number | string | null | undefined} v */
function toDate(v) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "number") return Number.isFinite(v) ? new Date(v) : null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return new Date(v + "T00:00:00Z");
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t) : null;
}

/** Plain "YYYY-MM-DD" values are calendar dates: format them in UTC so the day never shifts. */
/** @param {number | string | null | undefined} v */
const isPlainDate = (v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v);

/**
 * "6 października 2020" / "6 October 2020".
 * @param {number | string | null | undefined} v
 * @param {string} lang
 */
export function fmtDate(v, lang) {
  const d = toDate(v);
  if (!d) return "";
  return new Intl.DateTimeFormat(lang, { day: "numeric", month: "long", year: "numeric", ...(isPlainDate(v) ? { timeZone: "UTC" } : {}) }).format(d);
}

/**
 * "06.10.2020" in Polish, numeric short date in other languages.
 * @param {number | string | null | undefined} v
 * @param {string} lang
 */
export function fmtDateShort(v, lang) {
  const d = toDate(v);
  if (!d) return "";
  return new Intl.DateTimeFormat(lang, { day: "2-digit", month: "2-digit", year: "numeric", ...(isPlainDate(v) ? { timeZone: "UTC" } : {}) }).format(d);
}

/**
 * @param {number | null | undefined} ms
 * @param {string} lang
 */
export function fmtDateTime(ms, lang) {
  const d = toDate(ms);
  if (!d) return "";
  return new Intl.DateTimeFormat(lang, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }).format(d);
}

/**
 * @param {number | null | undefined} ms
 * @param {string} lang
 */
export function fmtTime(ms, lang) {
  const d = toDate(ms);
  if (!d) return "";
  return new Intl.DateTimeFormat(lang, { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(d);
}

/**
 * "2 godziny temu", "za 3 dni".
 * @param {number | string | null | undefined} v
 * @param {number} now
 * @param {string} lang
 */
export function fmtRelative(v, now, lang) {
  const d = toDate(v);
  if (!d) return "";
  const diff = d.getTime() - now;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: "auto" });
  if (abs < 45_000) return rtf.format(0, "second");
  if (abs < 45 * 60_000) return rtf.format(Math.round(diff / 60_000), "minute");
  if (abs < 22 * 3_600_000) return rtf.format(Math.round(diff / 3_600_000), "hour");
  if (abs < 26 * DAY) return rtf.format(Math.round(diff / DAY), "day");
  if (abs < 320 * DAY) return rtf.format(Math.round(diff / (30.44 * DAY)), "month");
  return rtf.format(Math.round(diff / (365.25 * DAY)), "year");
}

/**
 * @param {number | null | undefined} n
 * @param {string} lang
 * @param {Intl.NumberFormatOptions} [opts]
 */
export function fmtNumber(n, lang, opts) {
  if (n === null || n === undefined || !Number.isFinite(n)) return "";
  return new Intl.NumberFormat(lang, opts).format(n);
}

/**
 * 0.9436 -> "94,4%".
 * @param {number | null | undefined} x fraction 0..1
 * @param {string} lang
 * @param {number} [digits]
 */
export function fmtPercent(x, lang, digits = 1) {
  if (x === null || x === undefined || !Number.isFinite(x)) return "";
  // below 1% one more digit, so 0.4% does not read as 0%; maximum must never be lower than minimum (RangeError)
  const min = x > 0 && x < 0.01 ? Math.min(2, digits + 1) : 0;
  return new Intl.NumberFormat(lang, { style: "percent", maximumFractionDigits: Math.max(digits, min), minimumFractionDigits: min }).format(x);
}

/**
 * 412880512 -> "412,9 MB" (decimal units, as download tools show them).
 * @param {number | null | undefined} n
 * @param {string} lang
 */
export function fmtBytes(n, lang) {
  if (n === null || n === undefined || !Number.isFinite(n)) return "";
  const units = /** @type {const} */ (["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"]);
  let v = Math.max(0, n);
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return new Intl.NumberFormat(lang, { style: "unit", unit: units[i], unitDisplay: "short", maximumFractionDigits: i === 0 ? 0 : v < 10 ? 1 : 0 }).format(v);
}

/**
 * @param {number | null | undefined} ms
 * @param {string} lang
 */
export function fmtDuration(ms, lang) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "";
  if (ms < 1000) return new Intl.NumberFormat(lang, { style: "unit", unit: "millisecond", unitDisplay: "short" }).format(Math.round(ms));
  if (ms < 120_000) return new Intl.NumberFormat(lang, { style: "unit", unit: "second", unitDisplay: "short", maximumFractionDigits: 1 }).format(ms / 1000);
  return new Intl.NumberFormat(lang, { style: "unit", unit: "minute", unitDisplay: "short", maximumFractionDigits: 0 }).format(ms / 60_000);
}

/** Calendar-day difference (local time), positive = in the future. */
/** @param {number} target @param {number} now */
export function calendarDaysBetween(now, target) {
  const a = new Date(now);
  const b = new Date(target);
  const da = Date.UTC(a.getFullYear(), a.getMonth(), a.getDate());
  const db = Date.UTC(b.getFullYear(), b.getMonth(), b.getDate());
  return Math.round((db - da) / DAY);
}

/**
 * Deadline of a finding as a dictionary key and parameters.
 * @param {number | null | undefined} dueAt
 * @param {number} now
 * @returns {{ key: string, params: Record<string, number>, state: "none"|"overdue"|"today"|"tomorrow"|"soon"|"later", days: number | null }}
 */
export function describeDue(dueAt, now) {
  if (dueAt === null || dueAt === undefined) return { key: "due.onUpdate", params: {}, state: "none", days: null };
  const days = calendarDaysBetween(now, dueAt);
  if (dueAt < now && days <= 0) {
    const over = Math.max(1, -days);
    return { key: "due.overdue", params: { n: over }, state: "overdue", days };
  }
  if (days <= 0) return { key: "due.today", params: {}, state: "today", days: 0 };
  if (days === 1) return { key: "due.tomorrow", params: {}, state: "tomorrow", days };
  if (days <= 6) return { key: "due.weekday", params: { n: days, weekday: new Date(dueAt).getDay() }, state: "soon", days };
  return { key: "due.inDays", params: { n: days }, state: "later", days };
}

/** @param {number | null | undefined} ms @param {number} now */
export function isOverdue(ms, now) {
  return ms !== null && ms !== undefined && ms < now;
}

/**
 * Age of the data in words-ready form.
 * @param {number | null | undefined} ms
 * @param {number} now
 * @returns {"fresh"|"day"|"old"|"none"}
 */
export function dataAgeLevel(ms, now) {
  if (!ms) return "none";
  const h = (now - ms) / 3_600_000;
  if (h < 24) return "fresh";
  if (h < 72) return "day";
  return "old";
}

/** ISO date (YYYY-MM-DD) in local time. @param {number} ms */
export function isoDay(ms) {
  const d = new Date(ms);
  const p = (/** @type {number} */ n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}
