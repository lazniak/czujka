// Language for CLI output and OS notifications. CZUJKA_LANG forces it; else LC_ALL, LC_MESSAGES, LANG, then the
// runtime locale. Only "pl" and "en"; anything not Polish falls back to English.

export type Lang = "pl" | "en";

export function detectLang(env: Record<string, string | undefined> = process.env): Lang {
  const forced = env.CZUJKA_LANG?.trim().toLowerCase();
  if (forced === "pl" || forced === "en") return forced;
  for (const k of ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"]) {
    const v = env[k]?.trim();
    if (!v || v === "C" || v === "POSIX") continue;
    return v.toLowerCase().startsWith("pl") ? "pl" : "en";
  }
  try {
    const loc = Intl.DateTimeFormat().resolvedOptions().locale.toLowerCase();
    return loc.startsWith("pl") ? "pl" : "en";
  } catch {
    return "en";
  }
}

export type Dict = Record<string, string>;

/** Builds t(key, params). Missing key in the chosen language falls back to English, then to the key itself. */
export function makeT<D extends Dict>(dicts: { pl: D; en: D }, lang: Lang) {
  return (key: keyof D & string, params: Record<string, string | number | null | undefined> = {}): string => {
    const tpl = dicts[lang][key] ?? dicts.en[key] ?? key;
    return tpl.replace(/\{(\w+)\}/g, (_, name: string) => {
      const v = params[name];
      return v === undefined || v === null ? "" : String(v);
    });
  };
}

/** Placeholders used by a template, for dictionary lint tests. */
export function placeholders(tpl: string): string[] {
  return [...tpl.matchAll(/\{(\w+)\}/g)].map((m) => m[1]!).sort();
}

/** Strips control characters (incl. newlines and bidi overrides) and cuts to max characters. */
export function cleanText(s: unknown, max: number): string {
  const str = typeof s === "string" ? s : s === null || s === undefined ? "" : String(s);
  // eslint-disable-next-line no-control-regex
  const flat = str.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/g, " ").replace(/\s+/g, " ").trim();
  if (flat.length <= max) return flat;
  return flat.slice(0, Math.max(0, max - 1)).trimEnd() + "…";
}
