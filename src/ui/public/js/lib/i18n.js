// Dictionaries and translation. Pure core (translate, pickLanguage) is importable in Bun tests.
// Values are strings with {placeholders}, or plural objects keyed by Intl.PluralRules categories.

/** Registry: add a language by adding a line and a dictionary file. English is the fallback. */
export const LANGUAGES = [
  { code: "pl", label: "Polski", load: () => import("../../i18n/pl.js") },
  { code: "en", label: "English", load: () => import("../../i18n/en.js") },
];
export const FALLBACK = "en";

/** @typedef {Record<string, string | Record<string, string>>} Dict */

/**
 * @param {{ setting?: string | null, stored?: string | null, navigatorLangs?: readonly string[] }} src
 * @param {readonly string[]} [codes]
 */
export function pickLanguage(src, codes = LANGUAGES.map((l) => l.code)) {
  const ok = (/** @type {string | null | undefined} */ c) => (c && codes.includes(c) ? c : null);
  if (src.setting && src.setting !== "auto" && ok(src.setting)) return /** @type {string} */ (src.setting);
  if (ok(src.stored)) return /** @type {string} */ (src.stored);
  for (const l of src.navigatorLangs ?? []) {
    const base = String(l).toLowerCase().split("-")[0];
    if (ok(base)) return /** @type {string} */ (base);
  }
  return FALLBACK;
}

const pluralCache = new Map();
/** @param {string} lang */
function plural(lang) {
  let p = pluralCache.get(lang);
  if (!p) pluralCache.set(lang, (p = new Intl.PluralRules(lang)));
  return p;
}
const numCache = new Map();
/** @param {string} lang */
function numFmt(lang) {
  let f = numCache.get(lang);
  if (!f) numCache.set(lang, (f = new Intl.NumberFormat(lang)));
  return f;
}

/**
 * @param {Record<string, Dict>} dicts loaded dictionaries by language
 * @param {string} lang
 * @param {string} key
 * @param {Record<string, unknown>} [params]
 * @returns {string}
 */
export function translate(dicts, lang, key, params = {}) {
  let usedLang = lang;
  let v = dicts[lang]?.[key];
  if (v === undefined) {
    v = dicts[FALLBACK]?.[key];
    usedLang = FALLBACK;
  }
  if (v === undefined) return key;
  if (typeof v === "object") {
    const n = Number(params.n ?? params.count ?? 0);
    const cat = plural(usedLang).select(n);
    v = v[cat] ?? v.other ?? Object.values(v)[0] ?? key;
  }
  return interpolate(String(v), params, usedLang);
}

/**
 * @param {string} text
 * @param {Record<string, unknown>} params
 * @param {string} lang
 */
export function interpolate(text, params, lang) {
  return text.replace(/\{(\w+)\}/g, (m, name) => {
    if (!(name in params)) return m;
    const v = params[name];
    if (typeof v === "number") return numFmt(lang).format(v);
    return v === null || v === undefined ? "" : String(v);
  });
}

/** Placeholder names in a dictionary value. @param {string | Record<string, string>} v */
export function placeholders(v) {
  const texts = typeof v === "string" ? [v] : Object.values(v);
  const out = new Set();
  for (const t of texts) for (const m of t.matchAll(/\{(\w+)\}/g)) out.add(m[1]);
  return out;
}

// ---------------------------------------------------------------- runtime state (browser)

/** @type {Record<string, Dict>} */
const loaded = {};
let current = FALLBACK;
/** @type {Set<() => void>} */
const listeners = new Set();

export function lang() {
  return current;
}

/** @param {string} code */
export async function loadLanguage(code) {
  const entry = LANGUAGES.find((l) => l.code === code) ?? LANGUAGES.find((l) => l.code === FALLBACK);
  if (!entry) return;
  if (!loaded[FALLBACK] && entry.code !== FALLBACK) {
    const fb = LANGUAGES.find((l) => l.code === FALLBACK);
    if (fb) loaded[FALLBACK] = (await fb.load()).default;
  }
  if (!loaded[entry.code]) loaded[entry.code] = (await entry.load()).default;
  current = entry.code;
  document.documentElement.lang = current;
  for (const fn of listeners) fn();
}

/** @param {() => void} fn */
export function onLanguage(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/**
 * Translate in the current language.
 * @param {string} key
 * @param {Record<string, unknown>} [params]
 */
export function t(key, params) {
  return translate(loaded, current, key, params);
}

/** True when the key exists in the current language or the fallback. @param {string} key */
export function has(key) {
  return loaded[current]?.[key] !== undefined || loaded[FALLBACK]?.[key] !== undefined;
}

/**
 * Translation with a code-based key and a readable fallback for unknown codes.
 * @param {string} prefix e.g. "error."
 * @param {string} code
 * @param {Record<string, unknown>} [params]
 */
export function tCode(prefix, code, params) {
  const key = prefix + code;
  return has(key) ? t(key, params) : t(prefix + "unknown", { code, ...params });
}
