// Look-alike package names (typosquatting). A checked name that is not itself well known but sits very close to a
// well-known one gets an informational note (name.lookalike): never a finding, never the gate, always needs_review.
//
// The well-known names come only from data already on this machine, so there is no new list, no licence question
// and no extra download (docs/ARCHITEKTURA.md §5.3, "Nazwy podobne do znanych"):
//   - advisories: a language-ecosystem package with at least two non-malicious, non-withdrawn advisories in the local
//     OSV data (popular packages collect advisories; one-off names rarely do),
//   - eol: an endoflife.date product whose slug, label or alias is also a package name with an advisory or a use here,
//   - projects: package names in the components of the user's registered repositories (private table; see the
//     privacy note at LookalikeMatch.privateName).
// Names with only malicious advisories are never well known (they are the squats).
//
// Detection, for a name not itself known (any non-malicious advisory or any use in a registered project counts as
// known, so a name the user already depends on is never questioned):
//   - separator and case confusions (- _ . removed, PEP 503 / crates.io normalisation first, so Foo_Bar and foo-bar
//     on PyPI are one package and never a typo; separators only for strong names), homoglyphs (rn/m, vv/w, 0/o,
//     1/l/i, Cyrillic and Greek letters),
//   - optimal string alignment distance 1 (insert, delete, substitute, swap neighbours) for names of 5+ characters
//     (strong names only up to 6), distance 2 when both names have 10+ characters; only edits with the shape of a typo
//     count (typoShaped: not the first letter, not a version digit, not a short word, not a plural),
//   - npm scope confusion (@types/node vs types-node, @babel/core vs babelcore, a new scope that wears the name:
//     @lodash-official/lodash),
//   - affix squats on strong names (npm node-x, js-x, x-js, x.js; PyPI python-x, python3-x, py-x, x-py, x-python),
//     and a short list of impersonating words (official, secure, safe; PyPI also load, lib).
// Two names in the same namespace (npm scope, Maven group, Packagist vendor, Go and GitHub owner) never match: the
// owner of the namespace published both.
//
// Speed: distance 1 generates the query's edits (Norvig) and looks them up in a hash map; distance 2 uses a pigeonhole
// partition index (a long target split in three parts, one part survives two edits). About 0.1 to 1 ms per name on
// 50 000 names (test/engine/lookalike.test.ts measures it).

import type { Db } from "../core/db.ts";
import { ECOSYSTEMS, normalizeName } from "../core/ecosystems.ts";
import type { LookalikeNote, LookalikeRule, NameSource } from "../core/types.ts";

export type { LookalikeNote as LookalikeMatch, LookalikeRule, NameSource } from "../core/types.ts";

/** Ecosystems an agent adds packages from (check_packages); OS distributions and Bitnami are left out. */
export const LOOKALIKE_ECOSYSTEMS: readonly string[] = ECOSYSTEMS.filter((e) => e.group === "language").map((e) => e.id);

/** Upper bound of well-known names per ecosystem; the weakest are dropped first. */
export const MAX_TARGETS = 50_000;
/** Names longer than this are not compared (no registry has real names this long). */
const MAX_NAME = 120;

/**
 * Pairs that look alike and are both legitimate, with the reason. Symmetric. Checked after the "known" test, so
 * only pairs where one side may be missing from the local data need an entry.
 */
export const ALLOW_PAIRS: ReadonlyArray<{ ecosystem: string; a: string; b: string; reason: string }> = [
  { ecosystem: "npm", a: "preact", b: "react", reason: "Preact is an independent React alternative, not a typo." },
  { ecosystem: "npm", a: "request", b: "requests", reason: "Different packages; requests is the Python name." },
  { ecosystem: "PyPI", a: "request", b: "requests", reason: "Both exist on PyPI; request is an old, unrelated package." },
  { ecosystem: "npm", a: "yaml", b: "yamljs", reason: "yamljs is an older, independent YAML parser, not a js- affix squat." },
  // seen on real lockfiles (test/engine/bench-lookalike.ts): popular packages without advisories next to a name with some
  { ecosystem: "npm", a: "postcss-js", b: "postcss", reason: "Official PostCSS companion (CSS-in-JS objects), same maintainers." },
  { ecosystem: "npm", a: "vite-node", b: "vite", reason: "Official Vite runner from the Vitest team." },
  { ecosystem: "npm", a: "parseurl", b: "parse-url", reason: "parseurl is the Express (pillarjs) URL parser; parse-url is unrelated." },
  { ecosystem: "npm", a: "flatten", b: "flatted", reason: "Array flattening vs circular JSON (flatted): two popular, unrelated packages." },
  { ecosystem: "npm", a: "pause", b: "parse", reason: "pause is a stream helper used by Passport and Connect." },
  { ecosystem: "PyPI", a: "pycparser", b: "pacparser", reason: "pycparser is the C parser behind cffi; pacparser parses proxy auto-config files." },
  { ecosystem: "PyPI", a: "triton", b: "tryton", reason: "OpenAI Triton (PyTorch dependency) vs the Tryton ERP." },
  { ecosystem: "PyPI", a: "meson", b: "mesop", reason: "Meson build system vs Google's Mesop UI framework." },
  { ecosystem: "npm", a: "inherit", b: "inherits", reason: "Two old, popular helpers (component/inherit and isaacs/inherits)." },
  { ecosystem: "PyPI", a: "tensorboardx", b: "tensorboard", reason: "tensorboardX is the independent TensorBoard writer for PyTorch." },
];

/** npm scopes that legitimately mirror unscoped names. */
const SAFE_SCOPES = new Set(["@types"]);
/** Words a new npm scope adds to a package name to pass for its owner (@lodash-official/lodash, @js-lodash/lodash). */
const SCOPE_WORDS = ["official", "team", "org", "dev", "js", "npm", "pkg", "core", "lib"];

const AFFIX: Record<string, { pre: readonly string[]; suf: readonly string[]; words: readonly string[] }> = {
  npm: { pre: ["nodejs-", "node-", "js-"], suf: ["-nodejs", "-node", "-js", ".js", "js"], words: ["official", "secure", "safe"] },
  PyPI: { pre: ["python3-", "python-", "py3-", "py-", "py"], suf: ["-python3", "-python", "-py3", "-py", "py"], words: ["official", "secure", "safe", "load", "lib"] },
};

/** Letters of other scripts that look like Latin ones (the usual Cyrillic and Greek homoglyphs). */
const CONFUSABLE: Record<string, string> = {
  а: "a", в: "b", е: "e", ё: "e", к: "k", м: "m", н: "h", о: "o", р: "p", с: "c", т: "t", у: "y", х: "x", і: "i", ї: "i", ј: "j", ѕ: "s", ԁ: "d", ԛ: "q", ԝ: "w", ɡ: "g", ı: "i", ł: "l",
  α: "a", β: "b", ε: "e", η: "n", ι: "i", κ: "k", ν: "v", ο: "o", ρ: "p", τ: "t", υ: "u", χ: "x", ω: "w",
};

// ---------------------------------------------------------------- name forms

/** Comparison form: the stored (normalised) name in lower case; crates.io treats - and _ as one character. */
export function compareForm(ecosystem: string, name: string): string {
  let n = normalizeName(ecosystem, name).toLowerCase();
  if (ecosystem === "crates.io") n = n.replace(/_/g, "-");
  return n;
}

/** Without separators: the form two names share when they differ only by - _ . */
function flatSep(form: string): string {
  return form.replace(/[-_.]+/g, "");
}

/**
 * Visual skeleton: homoglyphs folded, separators removed, rn/m, vv/w, 0/o and 1/i/l unified. For npm also the scope
 * marks (@ and /), so @types/node and types-node share one.
 */
export function skeleton(ecosystem: string, form: string): string {
  let s = form.normalize("NFKD").replace(/\p{M}+/gu, "");
  let out = "";
  for (const ch of s) out += CONFUSABLE[ch] ?? ch;
  s = out.toLowerCase().replace(/[-_.]+/g, "");
  if (ecosystem === "npm") s = s.replace(/[@/]/g, "");
  return s.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/[1il|]/g, "l");
}

const HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org", "gitee.com", "codeberg.org"]);

/** Namespace (owner) and the rest. Empty namespace: the registry has none (PyPI, crates.io, ...). */
export function splitName(ecosystem: string, form: string): { ns: string; base: string } {
  switch (ecosystem) {
    case "npm": {
      if (!form.startsWith("@")) return { ns: "", base: form };
      const i = form.indexOf("/");
      return i < 0 ? { ns: "", base: form } : { ns: form.slice(0, i), base: form.slice(i + 1) };
    }
    case "Packagist":
    case "GitHub Actions": {
      const i = form.indexOf("/");
      return i < 0 ? { ns: "", base: form } : { ns: form.slice(0, i), base: form.slice(i + 1) };
    }
    case "Maven": {
      const i = form.indexOf(":");
      return i < 0 ? { ns: "", base: form } : { ns: form.slice(0, i), base: form.slice(i + 1) };
    }
    case "Go":
    case "SwiftURL": {
      const segs = form.replace(/^https?:\/\//, "").split("/");
      if (segs.length > 1 && /^v\d+$/.test(segs[segs.length - 1]!)) segs.pop();
      if (segs.length >= 3 && HOSTS.has(segs[0]!)) return { ns: segs.slice(0, 2).join("/"), base: segs.slice(2).join("/") };
      if (segs.length >= 2) return { ns: segs[0]!, base: segs.slice(1).join("/") };
      return { ns: "", base: form };
    }
    default:
      return { ns: "", base: form };
  }
}

/** Core of a name with one known prefix and one known suffix removed (affix squats); null when nothing was removed. */
function affixCore(ecosystem: string, base: string): string | null {
  const a = AFFIX[ecosystem];
  if (!a) return null;
  let core = base;
  for (const p of a.pre) {
    if (core.startsWith(p) && core.length - p.length >= 4) {
      core = core.slice(p.length);
      break;
    }
  }
  for (const s of a.suf) {
    if (core.endsWith(s) && core.length - s.length >= 4) {
      core = core.slice(0, -s.length);
      break;
    }
  }
  return core === base ? null : core;
}

/**
 * Optimal string alignment distance (Damerau-Levenshtein where each substring is edited once), or max + 1 when it
 * is larger than max.
 */
export function osa(a: string, b: string, max: number): number {
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > max) return max + 1;
  if (a === b) return 0;
  let p2 = new Uint16Array(lb + 1);
  let p1 = new Uint16Array(lb + 1);
  let cur = new Uint16Array(lb + 1);
  for (let j = 0; j <= lb; j++) p1[j] = j;
  for (let i = 1; i <= la; i++) {
    cur[0] = i;
    let rowMin = i;
    const ca = a.charCodeAt(i - 1);
    for (let j = 1; j <= lb; j++) {
      const cb = b.charCodeAt(j - 1);
      const cost = ca === cb ? 0 : 1;
      let v = Math.min(p1[j]! + 1, cur[j - 1]! + 1, p1[j - 1]! + cost);
      if (i > 1 && j > 1 && ca === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === cb) v = Math.min(v, p2[j - 2]! + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    const t = p2;
    p2 = p1;
    p1 = cur;
    cur = t;
  }
  return Math.min(p1[lb]!, max + 1);
}

/** True when the two forms differ only by digits added at the end (vue2, webpack4): versioned forks, not squats. */
function trailingDigitsOnly(a: string, b: string): boolean {
  const [s, l] = a.length <= b.length ? [a, b] : [b, a];
  return l.startsWith(s) && /^[-_.]?\d+$/.test(l.slice(s.length));
}

const SEPARATOR = /[-_.:/@]/;

/** Lengths of the separator-delimited words of form that the range [start, end) touches (empty range: its neighbours). */
function touchedWords(form: string, start: number, end: number): number[] {
  const a = end > start ? start : Math.max(0, start - 1);
  const b = end > start ? end : Math.min(form.length, start + 1);
  const out: number[] = [];
  let s = 0;
  for (let i = 0; i <= form.length; i++) {
    if (i < form.length && !SEPARATOR.test(form[i]!)) continue;
    // word [s, i) plus the separator at i, which joins it to the next word
    if (i > s && s < b && Math.min(i + 1, form.length) > a) out.push(i - s);
    s = i + 1;
  }
  return out;
}

/**
 * Whether an edit between a checked form and a well-known one has the shape of a typo rather than of another word.
 * Measured on real lockfiles (test/engine/bench-lookalike.ts), these differences are almost always two legitimate
 * packages and almost never a squat in the local malicious data:
 *   - the first character of the name, scope or owner differs (typer/vyper, upath/mpath, gaxios/axios): people
 *     rarely mistype the first letter, and look-alike first letters are caught as homoglyphs (1odash),
 *   - a digit is involved (rgb-hex/rgb2hex, parse5/parsel): versions and forks; 0/o and 1/l are homoglyphs,
 *   - the edit falls in a word of four characters or fewer, other than a swap of two neighbours (uglify-es/uglify-js,
 *     get-value/set-value, serde_core/serde_cbor): a different short word is a different package,
 *   - a plural s at the end of a word (color/colors, util-extend/utils-extend).
 */
function typoShaped(form: string, target: string, distance: number): boolean {
  const la = form.length;
  const lb = target.length;
  let p = 0;
  while (p < la && p < lb && form[p] === target[p]) p++;
  let s = 0;
  while (s < la - p && s < lb - p && form[la - 1 - s] === target[lb - 1 - s]) s++;
  const ra = form.slice(p, la - s);
  const rb = target.slice(p, lb - s);
  // separators alone are the separator rule's matter (strong names only)
  if (/^[-_.]*$/.test(ra) && /^[-_.]*$/.test(rb)) return false;
  const swap = distance === 1 && ra.length === 2 && rb.length === 2 && ra[0] === rb[1] && ra[1] === rb[0];
  // the first letter of the name, scope or owner (of any word for two edits) may only be part of a swap of the first
  // two (ecpress for express)
  if (!swap && (p === 0 || /[@/:]/.test(form[p - 1]!) || (distance === 2 && SEPARATOR.test(form[p - 1]!)))) return false;
  // a digit at the end of a word or in place of a separator is a version or a fork (pill9w stays a typo)
  const wordEnd = (w: string, end: number) => end >= w.length || SEPARATOR.test(w[end]!);
  if ((/\d/.test(ra) || /\d/.test(rb)) && (wordEnd(form, la - s) || wordEnd(target, lb - s) || /[-_.]/.test(ra + rb))) return false;
  // a short word of the well-known name changed (three letters for one edit, four for two)
  if (!swap) for (const n of touchedWords(target, p, lb - s)) if (n <= distance + 2) return false;
  // a plural s added at the end of a short word (color, colors); a doubled s (expres for express) and a long word
  // (jsonwebtokens) stay typos
  const plural = (x: string, y: string, end: number, whole: string) =>
    x === "" && y === "s" && whole[end - 2] !== "s" && (end >= whole.length || SEPARATOR.test(whole[end]!)) && Math.max(...touchedWords(whole, end - 1, end)) <= 6;
  if (plural(ra, rb, lb - s, target) || plural(rb, ra, la - s, form)) return false;
  return true;
}

// ---------------------------------------------------------------- the set

export interface NameEntry {
  /** As stored (normalizeName). */
  name: string;
  /** Distinct non-malicious, non-withdrawn advisories naming the package. */
  good: number;
  /** An endoflife.date product with this name. */
  eol: boolean;
  /** Registered repositories whose components include the name, and those where it is a direct dependency. */
  projects: number;
  projectsDirect: number;
}

interface Target {
  name: string;
  form: string;
  ns: string;
  /** Namespace of the stored name (case kept: Go owners). */
  nsExact: string;
  base: string;
  weight: number;
  strong: boolean;
  sources: NameSource[];
  privateName: boolean;
}

const RULE_RANK: Record<LookalikeRule, number> = { case: 0, homoglyph: 1, separator: 1, scope: 2, edit: 3, affix: 4 };

function isTarget(e: NameEntry): boolean {
  return e.good >= 2 || (e.good >= 1 && e.eol) || e.projectsDirect >= 1 || e.projects >= 2;
}

function weightOf(e: NameEntry): number {
  return Math.min(e.good, 200) + (e.eol ? 20 : 0) + 5 * Math.min(e.projectsDirect, 20) + Math.min(e.projects, 20);
}

function pushTo(m: Map<string, number[]>, k: string, v: number): void {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

/** Well-known names of one ecosystem with the indexes the rules need. Pure: built from entries, no database. */
export class NameSet {
  readonly ecosystem: string;
  private targets: Target[] = [];
  /** Every name that is never questioned: targets, any advisory, any use in a project (exact stored name). */
  private known = new Set<string>();
  private byForm = new Map<string, number>();
  private bySkel = new Map<string, number[]>();
  private byFlat = new Map<string, number[]>();
  private byCore = new Map<string, number[]>();
  private byBase = new Map<string, number[]>();
  /** Pigeonhole index for distance 2: `${length}:${part}:${text}`. */
  private parts = new Map<string, number[]>();
  /** Namespaces that have a known name (npm scopes, vendors, groups, owners). */
  private namespaces = new Set<string>();
  private alphabet = "";
  private allow = new Set<string>();

  constructor(ecosystem: string, entries: Iterable<NameEntry>, opts: { maxTargets?: number } = {}) {
    this.ecosystem = ecosystem;
    const max = opts.maxTargets ?? MAX_TARGETS;
    const all: NameEntry[] = [];
    const publicNs = new Set<string>();
    for (const e of entries) {
      if (!e.name || e.name.length > MAX_NAME) continue;
      const known = e.good >= 1 || e.projects >= 1;
      if (!known) continue;
      this.known.add(normalizeName(ecosystem, e.name));
      const { ns } = splitName(ecosystem, compareForm(ecosystem, e.name));
      if (ns) {
        this.namespaces.add(ns);
        if (e.good >= 1 || e.eol) publicNs.add(ns);
      }
      if (isTarget(e)) all.push(e);
    }
    all.sort((a, b) => weightOf(b) - weightOf(a) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const chars = new Set<string>();
    for (const e of all.slice(0, max)) {
      const form = compareForm(ecosystem, e.name);
      if (this.byForm.has(form)) continue;
      const { ns, base } = splitName(ecosystem, form);
      const sources: NameSource[] = [];
      if (e.good >= 1) sources.push("advisories");
      if (e.eol) sources.push("eol");
      if (e.projects >= 1) sources.push("projects");
      const projectsOnly = e.good === 0 && !e.eol;
      const t: Target = {
        name: normalizeName(ecosystem, e.name),
        form,
        ns,
        nsExact: splitName(ecosystem, normalizeName(ecosystem, e.name)).ns,
        base,
        weight: weightOf(e),
        strong: e.good >= 3 || e.eol || e.projectsDirect >= 2,
        sources,
        privateName: projectsOnly && ns !== "" && !publicNs.has(ns),
      };
      const i = this.targets.push(t) - 1;
      this.byForm.set(form, i);
      pushTo(this.bySkel, skeleton(ecosystem, form), i);
      pushTo(this.byFlat, flatSep(form), i);
      if (ecosystem === "npm" && ns) pushTo(this.byBase, base, i);
      if (t.strong && !ns) {
        pushTo(this.byCore, affixCore(ecosystem, base) ?? base, i);
      }
      for (const ch of form) chars.add(ch);
      if (form.length >= 10) {
        const L = form.length;
        const cuts = [0, Math.floor(L / 3), Math.floor((2 * L) / 3), L];
        for (let k = 0; k < 3; k++) pushTo(this.parts, `${L}:${k}:${form.slice(cuts[k]!, cuts[k + 1]!)}`, i);
      }
    }
    this.alphabet = [...chars].join("");
    for (const p of ALLOW_PAIRS) {
      if (p.ecosystem !== ecosystem) continue;
      const a = compareForm(ecosystem, p.a);
      const b = compareForm(ecosystem, p.b);
      this.allow.add(`${a}\u0000${b}`);
      this.allow.add(`${b}\u0000${a}`);
    }
  }

  /** Number of well-known names (targets). */
  get size(): number {
    return this.targets.length;
  }

  /** Number of names never questioned. */
  get knownSize(): number {
    return this.known.size;
  }

  isKnown(name: string): boolean {
    return this.known.has(normalizeName(this.ecosystem, name));
  }

  /** The closest well-known name this one imitates, or null (also for a known name). */
  check(name: string): LookalikeNote | null {
    if (typeof name !== "string") return null;
    const stored = normalizeName(this.ecosystem, name);
    if (!stored || stored.length > MAX_NAME || this.known.has(stored)) return null;
    const eco = this.ecosystem;
    const form = compareForm(eco, name);
    const { ns, base } = splitName(eco, form);
    const nsExact = splitName(eco, stored).ns;
    let best: { t: Target; rule: LookalikeRule; distance: number } | null = null;
    const consider = (i: number, rule: LookalikeRule, distance: number) => {
      const t = this.targets[i]!;
      if (t.name === stored) return;
      // the same owner published both names
      if (nsExact && nsExact === t.nsExact) return;
      if (this.allow.has(`${form}\u0000${t.form}`)) return;
      if (best) {
        const a = RULE_RANK[rule] * 10 + distance;
        const b = RULE_RANK[best.rule] * 10 + best.distance;
        if (a > b || (a === b && (t.weight < best.t.weight || (t.weight === best.t.weight && t.name >= best.t.name)))) return;
      }
      best = { t, rule, distance };
    };

    // 1. the same name in another case (Go, RubyGems keep case): github.com/Sirupsen/logrus
    const same = this.byForm.get(form);
    if (same !== undefined) {
      const t = this.targets[same]!;
      // crates.io serde-json and serde_json are one crate: only a difference in case is a confusion
      if (t.name !== stored && t.name.toLowerCase() === stored.toLowerCase()) consider(same, "case", 0);
    }

    // 2. only separators differ, or the names look the same (homoglyphs, rn/m), or the scope marks moved
    if (form.length >= 4) {
      // separators alone: both spellings exist for many weaker names (crates bit-vec and bitvec, npm parseurl and
      // parse-url), so only strong names of 5+ characters count
      const sepOk = (t: Target) => t.strong && Math.min(form.length, t.form.length) >= 5;
      for (const i of this.byFlat.get(flatSep(form)) ?? []) {
        const t = this.targets[i]!;
        if (t.form === form || t.form.length < 4) continue;
        if (eco === "npm" && t.ns !== ns) consider(i, "scope", 0);
        else if (sepOk(t)) consider(i, "separator", 0);
      }
      for (const i of this.bySkel.get(skeleton(eco, form)) ?? []) {
        const t = this.targets[i]!;
        if (t.form === form || t.form.length < 4) continue;
        const rule: LookalikeRule = eco === "npm" && t.ns !== ns ? "scope" : flatSep(t.form) === flatSep(form) ? "separator" : "homoglyph";
        if (rule !== "separator" || sepOk(t)) consider(i, rule, 0);
      }
    }

    // 3. distance 1 (Norvig edits of the query; one hash lookup each)
    if (form.length >= 5 && form.length <= MAX_NAME) {
      const hit = (cand: string) => {
        const i = this.byForm.get(cand);
        if (i === undefined) return;
        const t = this.targets[i]!;
        if (t.form.length < 5 || trailingDigitsOnly(form, t.form)) return;
        // short names sit one edit from many others: only the strongest names count there
        if (Math.min(form.length, t.form.length) <= 6 && !t.strong) return;
        if (!typoShaped(form, t.form, 1)) return;
        consider(i, "edit", 1);
      };
      const n = form.length;
      const al = this.alphabet;
      for (let i = 0; i < n; i++) {
        const head = form.slice(0, i);
        const tail = form.slice(i + 1);
        hit(head + tail); // delete
        if (i < n - 1) hit(head + form[i + 1] + form[i] + form.slice(i + 2)); // swap neighbours
        for (let k = 0; k < al.length; k++) {
          const c = al[k]!;
          if (c !== form[i]) hit(head + c + tail); // substitute
        }
      }
      for (let i = 0; i <= n; i++) {
        const head = form.slice(0, i);
        const tail = form.slice(i);
        for (let k = 0; k < al.length; k++) hit(head + al[k] + tail); // insert
      }
    }

    // 4. distance 2 for long names (pigeonhole: one of three parts survives two edits)
    if (form.length >= 10 && (best === null || RULE_RANK[(best as { rule: LookalikeRule }).rule] > RULE_RANK.edit)) {
      const n = form.length;
      const seen = new Set<number>();
      let budget = 4000;
      for (let L = Math.max(10, n - 2); L <= n + 2 && budget > 0; L++) {
        const cuts = [0, Math.floor(L / 3), Math.floor((2 * L) / 3), L];
        for (let k = 0; k < 3 && budget > 0; k++) {
          const len = cuts[k + 1]! - cuts[k]!;
          for (let shift = -2; shift <= 2; shift++) {
            const pos = cuts[k]! + shift;
            if (pos < 0 || pos + len > n) continue;
            for (const i of this.parts.get(`${L}:${k}:${form.slice(pos, pos + len)}`) ?? []) {
              if (seen.has(i) || --budget < 0) continue;
              seen.add(i);
              const t = this.targets[i]!;
              if (trailingDigitsOnly(form, t.form)) continue;
              const d = osa(form, t.form, 2);
              if (d === 2 && typoShaped(form, t.form, 2)) consider(i, "edit", 2);
            }
          }
        }
      }
    }

    // 5. npm: an unscoped name equal to the package part of a longer scoped one (plugin-react, @vitejs/plugin-react)
    if (eco === "npm" && !ns && base.length >= 8 && base.includes("-")) {
      for (const i of this.byBase.get(base) ?? []) {
        if (this.targets[i]!.strong) consider(i, "scope", 0);
      }
    }
    // npm: a new scope that wears the name of a strong unscoped package (@lodash/lodash, @lodash-official/lodash).
    // A new scope alone is not enough: @chakra-ui/react, @emotion/react and @tailwindcss/postcss are the normal way
    // to publish bindings and plugins (24 of the 46 npm hints on real lockfiles came from that broader rule).
    if (eco === "npm" && ns && !SAFE_SCOPES.has(ns) && !this.namespaces.has(ns) && base.length >= 5) {
      const i = this.byForm.get(base);
      const owner = flatSep(ns.slice(1));
      const b = flatSep(base);
      const wears = owner === b || SCOPE_WORDS.some((w) => owner === b + w || owner === w + b);
      if (i !== undefined && this.targets[i]!.strong && wears) consider(i, "scope", 0);
    }

    // 6. affixes and impersonating words on strong names (node-x, x-js, python3-x, x-python, loadyaml)
    const affix = AFFIX[eco];
    if (affix && !ns) {
      const core = affixCore(eco, base);
      if (core !== null && core.length >= 4) for (const i of this.byCore.get(core) ?? []) if (this.targets[i]!.form !== form) consider(i, "affix", 0);
      for (const w of affix.words) {
        let rest: string | null = null;
        if (base.startsWith(w)) rest = base.slice(w.length).replace(/^[-_.]/, "");
        else if (base.endsWith(w)) rest = base.slice(0, -w.length).replace(/[-_.]$/, "");
        if (rest && rest.length >= 4) for (const i of this.byCore.get(rest) ?? []) consider(i, "affix", 0);
      }
    }

    if (!best) return null;
    const b = best as { t: Target; rule: LookalikeRule; distance: number };
    return { name: b.t.name, rule: b.rule, distance: b.distance, sources: b.t.sources, privateName: b.t.privateName };
  }
}

// ---------------------------------------------------------------- built from the database

const keyOf = (s: string) => s.trim().toLowerCase().replace(/\s+/g, "-");

interface Reading {
  eco: string;
  afterName: string;
  afterId: number;
  acc: Map<string, number>;
  curName: string | null;
  curSet: Set<string>;
}

/**
 * The name sets of every language ecosystem, kept in memory. The public part (advisory counts) is read in small
 * steps (a few hundred rows of `affected` each) in the background: about 340 000 rows and 6 s of work on a full
 * database, never more than a few tens of milliseconds at a time. It is read again for one ecosystem after its feed
 * changed (feed.finished), for all after a rollback. The private part (project components) and the endoflife.date
 * products are small and re-read on the next check after a scan or a feed run.
 */
export class LookalikeIndex {
  private sets = new Map<string, NameSet>();
  private pub = new Map<string, Map<string, number>>();
  private queue: string[] = [...LOOKALIKE_ECOSYSTEMS];
  private cur: Reading | null = null;
  private advGood = new Map<string, boolean>();
  private eol: Set<string> | null = null;
  private projects: Map<string, Map<string, { n: number; direct: number }>> | null = null;
  private dirty = new Set<string>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private readonly rows;
  private readonly adv;
  private readonly chunk: number;
  private readonly maxTargets: number;
  /** False only in measurements (test/engine/bench-lookalike.ts): the public part alone. */
  private readonly withProjects: boolean;

  constructor(
    private db: Db,
    opts: { chunkRows?: number; maxTargets?: number; withProjects?: boolean } = {},
  ) {
    this.chunk = opts.chunkRows ?? 400;
    this.maxTargets = opts.maxTargets ?? MAX_TARGETS;
    this.withProjects = opts.withProjects ?? true;
    this.rows = db.query<{ id: number; name: string; advisory_id: string }, [string, string, number, number]>(
      "SELECT id, name, advisory_id FROM affected WHERE ecosystem = ? AND (name, id) > (?, ?) ORDER BY name, id LIMIT ?",
    );
    this.adv = db.query<{ malicious: number; withdrawn: number | null }, [string]>("SELECT malicious, withdrawn FROM advisory WHERE id = ?");
  }

  /** Every ecosystem's advisory counts were read at least once. */
  get ready(): boolean {
    return LOOKALIKE_ECOSYSTEMS.every((e) => this.pub.has(e));
  }

  /** Work left (an ecosystem to read). */
  get busy(): boolean {
    return this.cur !== null || this.queue.length > 0;
  }

  /** A feed finished with changes: its ecosystem is read again (osv:<ecosystem>); endoflife.date products too. */
  markFeed(feedId: string): void {
    if (/^eol/i.test(feedId)) {
      this.eol = null;
      return;
    }
    const m = /^osv:(.+)$/.exec(feedId);
    if (!m || !LOOKALIKE_ECOSYSTEMS.includes(m[1]!)) return;
    this.enqueue(m[1]!);
  }

  /** Public data went back as a whole (rollback): everything is read again. */
  markAll(): void {
    for (const e of LOOKALIKE_ECOSYSTEMS) this.enqueue(e);
    this.eol = null;
  }

  /** A scan or a project change: project names are read again at the next check. */
  markProjects(): void {
    this.projects = null;
  }

  private enqueue(eco: string): void {
    if (this.cur?.eco === eco) this.cur = null; // restart: the rows it read may be stale
    if (!this.queue.includes(eco)) this.queue.push(eco);
    this.kick();
  }

  /** One small step of reading. True while work is left. */
  step(): boolean {
    if (!this.cur) {
      const eco = this.queue.shift();
      if (!eco) {
        this.advGood.clear();
        return false;
      }
      this.cur = { eco, afterName: "", afterId: -1, acc: new Map(), curName: null, curSet: new Set() };
    }
    const r = this.cur;
    const batch = this.rows.all(r.eco, r.afterName, r.afterId, this.chunk);
    for (const row of batch) {
      if (row.name !== r.curName) {
        if (r.curName !== null && r.curSet.size) r.acc.set(r.curName, r.curSet.size);
        r.curName = row.name;
        r.curSet = new Set();
      }
      r.afterName = row.name;
      r.afterId = row.id;
      const id = row.advisory_id;
      if (id.startsWith("MAL-")) continue;
      let good = this.advGood.get(id);
      if (good === undefined) {
        const a = this.adv.get(id);
        good = !!a && !a.malicious && !a.withdrawn;
        this.advGood.set(id, good);
      }
      if (good) r.curSet.add(id);
    }
    if (batch.length < this.chunk) {
      if (r.curName !== null && r.curSet.size) r.acc.set(r.curName, r.curSet.size);
      this.pub.set(r.eco, r.acc);
      this.dirty.add(r.eco);
      this.cur = null;
    }
    return this.busy;
  }

  /** Steps until done or the time budget is used. True when nothing is left. */
  runFor(budgetMs: number): boolean {
    const end = performance.now() + budgetMs;
    while (this.busy && performance.now() < end) this.step();
    if (!this.busy) this.advGood.clear();
    return !this.busy;
  }

  /** Reads everything now (tests, small databases). */
  buildNow(): void {
    while (this.busy) this.step();
    this.advGood.clear();
  }

  startBackground(): void {
    this.running = true;
    this.kick();
  }

  stopBackground(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private kick(): void {
    if (!this.running || this.timer || !this.busy) return;
    const tick = () => {
      this.timer = null;
      try {
        this.runFor(25);
      } catch {
        // a locked or closing database: try again later
      }
      if (this.running && this.busy) {
        this.timer = setTimeout(tick, 15);
        (this.timer as { unref?: () => void }).unref?.();
      }
    };
    this.timer = setTimeout(tick, 0);
    (this.timer as { unref?: () => void }).unref?.();
  }

  private loadEol(): Set<string> {
    if (this.eol) return this.eol;
    const s = new Set<string>();
    try {
      for (const r of this.db.query<{ product: string; label: string; aliases: string }, []>("SELECT product, label, aliases FROM eol_product").all()) {
        s.add(keyOf(r.product));
        s.add(keyOf(r.label));
        try {
          const a = JSON.parse(r.aliases) as unknown;
          if (Array.isArray(a)) for (const x of a) if (typeof x === "string") s.add(keyOf(x));
        } catch {
          // a broken alias list adds nothing
        }
      }
    } catch {
      // no table yet
    }
    this.eol = s;
    for (const e of LOOKALIKE_ECOSYSTEMS) this.dirty.add(e);
    return s;
  }

  private loadProjects(): Map<string, Map<string, { n: number; direct: number }>> {
    if (this.projects) return this.projects;
    const m = new Map<string, Map<string, { n: number; direct: number }>>();
    if (!this.withProjects) {
      this.projects = m;
      return m;
    }
    try {
      const rows = this.db
        .query<{ ecosystem: string; name: string; n: number; d: number }, []>(
          `SELECT c.ecosystem, c.name, COUNT(DISTINCT c.project_id) AS n, COUNT(DISTINCT CASE WHEN c.direct = 1 THEN c.project_id END) AS d
           FROM component c JOIN project p ON p.id = c.project_id WHERE p.kind = 'repo' GROUP BY c.ecosystem, c.name`,
        )
        .all();
      for (const r of rows) {
        if (!LOOKALIKE_ECOSYSTEMS.includes(r.ecosystem)) continue;
        let e = m.get(r.ecosystem);
        if (!e) m.set(r.ecosystem, (e = new Map()));
        const name = normalizeName(r.ecosystem, r.name);
        const prev = e.get(name);
        e.set(name, { n: Math.max(prev?.n ?? 0, r.n), direct: Math.max(prev?.direct ?? 0, r.d) });
      }
    } catch {
      // no table yet
    }
    this.projects = m;
    for (const e of LOOKALIKE_ECOSYSTEMS) this.dirty.add(e);
    return m;
  }

  /** The current set of one ecosystem (rebuilt when its inputs changed), or null before its first reading. */
  setOf(ecosystem: string): NameSet | null {
    const pub = this.pub.get(ecosystem);
    if (!pub) return null;
    const eol = this.loadEol();
    const proj = this.loadProjects().get(ecosystem) ?? new Map<string, { n: number; direct: number }>();
    let set = this.sets.get(ecosystem);
    if (!set || this.dirty.has(ecosystem)) {
      const entries: NameEntry[] = [];
      const names = new Set<string>([...pub.keys(), ...proj.keys()]);
      for (const name of names) {
        const good = pub.get(name) ?? 0;
        const p = proj.get(name);
        const form = compareForm(ecosystem, name);
        entries.push({ name, good, eol: eol.has(form), projects: p?.n ?? 0, projectsDirect: p?.direct ?? 0 });
      }
      set = new NameSet(ecosystem, entries, { maxTargets: this.maxTargets });
      this.sets.set(ecosystem, set);
      this.dirty.delete(ecosystem);
    }
    return set;
  }

  check(ecosystem: string, name: string): LookalikeNote | null {
    if (!LOOKALIKE_ECOSYSTEMS.includes(ecosystem)) return null;
    return this.setOf(ecosystem)?.check(name) ?? null;
  }

  /** Sizes for status and tests. */
  stats(): { ready: boolean; targets: number; known: number } {
    let targets = 0;
    let known = 0;
    for (const e of LOOKALIKE_ECOSYSTEMS) {
      const s = this.pub.has(e) ? this.setOf(e) : null;
      targets += s?.size ?? 0;
      known += s?.knownSize ?? 0;
    }
    return { ready: this.ready, targets, known };
  }
}
