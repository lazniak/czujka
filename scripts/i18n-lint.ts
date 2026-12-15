// i18n linter for the panel. Checks:
//  1. every language has the same keys as the fallback (and no extra ones),
//  2. placeholders match between languages, plural values have every category Intl.PluralRules needs,
//  3. every literal key used in code exists, every key is used (literally or through a known dynamic prefix),
//  4. no hardcoded user-facing text in view modules and app.js,
//  5. no dashes as punctuation in values ("—", " – ", " - "), no straight quotes in Polish text.
// Run: bun scripts/i18n-lint.ts   (exit code 1 on errors)

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { stringLiterals, stripComments } from "./js-scan.ts";

export interface I18nIssue {
  level: "error" | "warn";
  code: string;
  message: string;
}

export interface I18nReport {
  issues: I18nIssue[];
  languages: string[];
  keys: number;
  usedLiteral: number;
  prefixes: string[];
}

type Dict = Record<string, string | Record<string, string>>;

const ROOT = resolve(import.meta.dir, "..");
const PUBLIC = join(ROOT, "src", "ui", "public");

/** Strings that are names, not sentences: allowed as hardcoded text. */
const ALLOWED_LITERALS = new Set(["Czujka", "HEXART", "MIT", "endoflife.date", "CVE", "GHSA", "MB", "Ctrl K"]);

function walk(dir: string, ext: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p, ext));
    else if (p.endsWith(ext)) out.push(p);
  }
  return out;
}

const load = (p: string): Promise<any> => import(pathToFileURL(p).href);

// The tokenizer lives in scripts/js-scan.ts (shared with the network-surface test); re-exported for the tests.
export { scanSource, stringLiterals, stripComments } from "./js-scan.ts";

/** Prefixes of keys built at runtime: "prefix." + x, `prefix.${x}`, tCode("prefix.", …). */
export function dynamicPrefixes(source: string): string[] {
  const src = stripComments(source);
  const out = new Set<string>();
  for (const m of src.matchAll(/["'`]([a-zA-Z][\w]*(?:\.[\w]+)*\.)["']\s*\+/g)) out.add(m[1]!);
  for (const m of src.matchAll(/`([a-zA-Z][\w]*(?:\.[\w]+)*\.)\$\{/g)) out.add(m[1]!);
  for (const m of src.matchAll(/\btCode\(\s*["']([\w.]+\.)["']/g)) out.add(m[1]!);
  return [...out];
}

/** Literal keys passed directly to t() or has(). */
export function literalKeys(source: string): string[] {
  const src = stripComments(source);
  const out: string[] = [];
  for (const m of src.matchAll(/\b(?:t|has)\(\s*"([a-zA-Z][\w]*(?:\.[\w-]+)+)"\s*[,)]/g)) out.push(m[1]!);
  return out;
}

const LETTERS = /[a-ząćęłńóśźż]{2,}/;

/** Hardcoded user-facing text: literal values of text-like props, textContent and toast(). */
export function hardcoded(source: string): string[] {
  const src = stripComments(source);
  const out: string[] = [];
  const props = /(?:\btext|\bplaceholder|\btitle|"aria-label"|\balt|\blabel)\s*:\s*"((?:[^"\\\n]|\\.)*)"/g;
  for (const m of src.matchAll(props)) {
    const v = m[1]!;
    if (LETTERS.test(v) && !ALLOWED_LITERALS.has(v) && !/^[a-z][\w]*(\.[\w-]+)+$/.test(v)) out.push(v);
  }
  for (const m of src.matchAll(/\.textContent\s*=\s*"((?:[^"\\\n]|\\.)*)"/g)) if (LETTERS.test(m[1]!)) out.push(m[1]!);
  for (const m of src.matchAll(/\btoast\(\s*"((?:[^"\\\n]|\\.)*)"/g)) out.push(m[1]!);
  return out;
}

function values(v: string | Record<string, string>): string[] {
  return typeof v === "string" ? [v] : Object.values(v);
}

function placeholderSet(v: string | Record<string, string>): Set<string> {
  const s = new Set<string>();
  for (const text of values(v)) for (const m of text.matchAll(/\{(\w+)\}/g)) s.add(m[1]!);
  return s;
}

export async function lintI18n(publicDir: string = PUBLIC): Promise<I18nReport> {
  const issues: I18nIssue[] = [];
  const err = (code: string, message: string) => issues.push({ level: "error", code, message });
  const warn = (code: string, message: string) => issues.push({ level: "warn", code, message });

  const i18n = await load(join(publicDir, "js", "lib", "i18n.js"));
  const codes: string[] = i18n.LANGUAGES.map((l: { code: string }) => l.code);
  const fallback: string = i18n.FALLBACK;
  const dicts: Record<string, Dict> = {};
  for (const c of codes) dicts[c] = (await load(join(publicDir, "i18n", `${c}.js`))).default as Dict;
  const base = dicts[fallback];
  if (!base) {
    err("fallback.missing", `fallback language ${fallback} has no dictionary`);
    return { issues, languages: codes, keys: 0, usedLiteral: 0, prefixes: [] };
  }
  const keys = Object.keys(base);

  // 1-2. parity, placeholders, plural categories, punctuation
  for (const c of codes) {
    const d = dicts[c]!;
    const cats = new Intl.PluralRules(c).resolvedOptions().pluralCategories;
    for (const k of keys) if (!(k in d)) err("key.missing", `${c}: missing key ${k}`);
    for (const k of Object.keys(d)) if (!(k in base)) err("key.extra", `${c}: key ${k} is not in ${fallback}`);
    for (const [k, v] of Object.entries(d)) {
      if (typeof v !== "string" && (typeof v !== "object" || v === null)) {
        err("value.type", `${c}: ${k} is not a string or plural object`);
        continue;
      }
      if (typeof v === "object") {
        for (const cat of cats) if (!(cat in v)) err("plural.category", `${c}: ${k} lacks plural category "${cat}"`);
        for (const cat of Object.keys(v)) if (!(cats as string[]).includes(cat)) warn("plural.unused", `${c}: ${k} has category "${cat}" that ${c} never selects`);
      }
      const ref = base[k];
      if (ref !== undefined && c !== fallback) {
        const a = [...placeholderSet(ref)].sort().join(",");
        const b = [...placeholderSet(v)].sort().join(",");
        if (a !== b) err("placeholder.mismatch", `${c}: ${k} uses {${b}} but ${fallback} uses {${a}}`);
      }
      for (const text of values(v)) {
        if (/—| – | - /.test(text)) err("text.dash", `${c}: ${k} uses a dash as punctuation: ${JSON.stringify(text)}`);
        if (c === "pl" && /"/.test(text)) warn("text.quotes", `pl: ${k} uses straight quotes, use „…”`);
        if (/\.\.\./.test(text)) warn("text.ellipsis", `${c}: ${k} uses "..." instead of "…"`);
        if (/\p{Extended_Pictographic}/u.test(text)) err("text.emoji", `${c}: ${k} contains an emoji`);
      }
    }
  }

  // 3. usage
  const jsFiles = walk(join(publicDir, "js"), ".js");
  const literals = new Set<string>();
  const prefixes = new Set<string>();
  const used = new Set<string>();
  for (const f of jsFiles) {
    const src = readFileSync(f, "utf8");
    for (const s of stringLiterals(src)) literals.add(s);
    for (const p of dynamicPrefixes(src)) prefixes.add(p);
    for (const k of literalKeys(src)) {
      used.add(k);
      if (!(k in base)) err("key.undefined", `${relative(ROOT, f)}: t("${k}") has no entry in ${fallback}`);
    }
    // 4. hardcoded text in views and the entry module
    const rel = relative(publicDir, f).replace(/\\/g, "/");
    if (rel.startsWith("js/views/") || rel === "js/app.js") for (const v of hardcoded(src)) err("text.hardcoded", `${relative(ROOT, f)}: hardcoded text ${JSON.stringify(v)}`);
  }
  // Prefixes must look like key prefixes that exist, otherwise they would hide every key.
  const realPrefixes = [...prefixes].filter((p) => keys.some((k) => k.startsWith(p)));
  for (const k of keys) {
    if (used.has(k) || literals.has(k)) continue;
    if (realPrefixes.some((p) => k.startsWith(p))) continue;
    err("key.unused", `${fallback}: key ${k} is never used`);
  }

  return { issues, languages: codes, keys: keys.length, usedLiteral: used.size, prefixes: realPrefixes.sort() };
}

if (import.meta.main) {
  const r = await lintI18n();
  const errors = r.issues.filter((i) => i.level === "error");
  const warns = r.issues.filter((i) => i.level === "warn");
  for (const i of r.issues) console.log(`${i.level === "error" ? "ERROR" : "warn "} ${i.code}  ${i.message}`);
  console.log(`i18n: ${r.languages.join(", ")}; ${r.keys} keys; ${r.usedLiteral} used literally; ${r.prefixes.length} dynamic prefixes; ${errors.length} errors, ${warns.length} warnings`);
  process.exit(errors.length ? 1 : 0);
}
