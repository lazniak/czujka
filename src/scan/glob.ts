// Glob and .gitignore matching on relative paths with forward slashes.
//
// No regular expressions are built from patterns (S-07, S-01): a pattern from a repository or from the project
// guidelines is compiled into tokens by hand and matched with the classic wildcard algorithm that keeps one
// backtrack point per star. Within one segment and across segments ("**") each (pattern position, text position)
// pair is visited at most once, so a match costs O(n·m) steps in the worst case, never exponential. Every call
// can also take a step budget, so a scan as a whole has a ceiling.
//
// Semantics follow git's wildmatch with WM_PATHNAME (https://git-scm.com/docs/gitignore, "PATTERN FORMAT"):
// "*" and "?" never match "/", "**" is special only as a whole segment ("**/", "/**/", "/**"), other runs of
// stars are one star, "[...]" classes with ranges, "!" or "^" negation and [:alpha:]-style names, "\" escapes.
// Parsing never throws: a pattern that cannot be built is reported as a problem and skipped.

/** Limits for patterns from files and settings. */
export const GLOB_LIMITS = Object.freeze({
  /** Longest pattern (characters); longer lines are skipped with a problem. */
  patternChars: 1024,
  /** Longest path tested; longer paths never match. */
  pathChars: 4096,
  /** Patterns read from one .gitignore; the rest is skipped with a problem. */
  patternsPerFile: 5000,
});

/** Thrown by matchers when the step budget is used up. */
export class GlobBudgetError extends Error {
  constructor() {
    super("glob.budget");
  }
}

/** Shared step counter. Each character or segment comparison costs one step. */
export interface MatchBudget {
  left: number;
}

type ClassItem = { lo: number; hi: number } | { named: (c: number) => boolean };
type CharTok = { t: "lit"; c: number } | { t: "any" } | { t: "star" } | { t: "class"; neg: boolean; items: ClassItem[] };
type SegPat = { globstar: true } | { globstar: false; lit: string | null; toks: CharTok[] };

/** A compiled pattern: one entry per path segment. */
export interface CompiledGlob {
  segs: SegPat[];
}

const GLOBSTAR: SegPat = { globstar: true };
/** Matches any single segment, also an empty one (the "/" after a folder in exclude globs). */
const ANY_SEGMENT: SegPat = { globstar: false, lit: null, toks: [{ t: "star" }] };

const isIn = (c: number, from: number, to: number) => c >= from && c <= to;
const NAMED: Record<string, (c: number) => boolean> = {
  alnum: (c) => isIn(c, 48, 57) || isIn(c, 65, 90) || isIn(c, 97, 122),
  alpha: (c) => isIn(c, 65, 90) || isIn(c, 97, 122),
  blank: (c) => c === 32 || c === 9,
  cntrl: (c) => c < 32 || c === 127,
  digit: (c) => isIn(c, 48, 57),
  graph: (c) => isIn(c, 33, 126),
  lower: (c) => isIn(c, 97, 122),
  print: (c) => isIn(c, 32, 126),
  punct: (c) => isIn(c, 33, 47) || isIn(c, 58, 64) || isIn(c, 91, 96) || isIn(c, 123, 126),
  space: (c) => c === 32 || isIn(c, 9, 13),
  upper: (c) => isIn(c, 65, 90),
  xdigit: (c) => isIn(c, 48, 57) || isIn(c, 65, 70) || isIn(c, 97, 102),
};

/** Why a pattern was not compiled (codes for the panel dictionary). */
export type GlobProblem = "empty" | "too_long" | "nul" | "trailing_backslash" | "unterminated_class" | "range_order" | "class_name";

/**
 * Compiles a wildmatch pattern (already without gitignore's "!", trailing "/" and leading "/").
 * Returns a problem code instead of throwing.
 */
export function compilePattern(pattern: string): CompiledGlob | GlobProblem {
  if (typeof pattern !== "string" || pattern.length === 0) return "empty";
  if (pattern.length > GLOB_LIMITS.patternChars) return "too_long";
  if (pattern.includes("\0")) return "nul";
  const cps = Array.from(pattern, (ch) => ch.codePointAt(0)!);
  const segs: SegPat[] = [];
  let toks: CharTok[] = [];
  let raw = ""; // unescaped segment text, to spot a bare "**"
  let plain = true; // no wildcard in this segment
  let lit = "";
  const endSeg = () => {
    if (raw === "**") segs.push(GLOBSTAR);
    else segs.push({ globstar: false, lit: plain ? lit : null, toks });
    toks = [];
    raw = "";
    lit = "";
    plain = true;
  };
  for (let i = 0; i < cps.length; i++) {
    const c = cps[i]!;
    if (c === 0x2f /* / */) {
      endSeg();
      continue;
    }
    if (c === 0x5c /* \ */) {
      if (i + 1 >= cps.length) return "trailing_backslash";
      const e = cps[++i]!;
      toks.push({ t: "lit", c: e });
      lit += String.fromCodePoint(e);
      raw += "\\";
      continue;
    }
    if (c === 0x2a /* * */) {
      raw += "*";
      plain = false;
      if (toks.at(-1)?.t !== "star") toks.push({ t: "star" });
      continue;
    }
    raw += String.fromCodePoint(c);
    if (c === 0x3f /* ? */) {
      plain = false;
      toks.push({ t: "any" });
      continue;
    }
    if (c === 0x5b /* [ */) {
      plain = false;
      let j = i + 1;
      let neg = false;
      if (cps[j] === 0x21 /* ! */ || cps[j] === 0x5e /* ^ */) {
        neg = true;
        j++;
      }
      const items: ClassItem[] = [];
      let first = true;
      let closed = false;
      while (j < cps.length) {
        let ch = cps[j]!;
        if (ch === 0x5d /* ] */ && !first) {
          closed = true;
          break;
        }
        first = false;
        if (ch === 0x5b && cps[j + 1] === 0x3a /* [: */) {
          // [:name:] as in git's wildmatch: up to the next "]"; without ":" right before it the "[" is literal
          let k = j + 2;
          while (k < cps.length && cps[k] !== 0x5d) k++;
          if (k >= cps.length) return "unterminated_class";
          if (k - 1 < j + 2 || cps[k - 1] !== 0x3a) {
            items.push({ lo: ch, hi: ch });
            j++;
            continue;
          }
          const name = String.fromCodePoint(...cps.slice(j + 2, k - 1));
          const fn = Object.prototype.hasOwnProperty.call(NAMED, name) ? NAMED[name] : undefined;
          if (!fn) return "class_name";
          items.push({ named: fn });
          j = k + 1;
          continue;
        }
        if (ch === 0x5c) {
          if (j + 1 >= cps.length) return "unterminated_class";
          ch = cps[++j]!;
        }
        // range a-b, unless "-" is the last character before "]"
        if (cps[j + 1] === 0x2d && j + 2 < cps.length && cps[j + 2] !== 0x5d) {
          let hi = cps[j + 2]!;
          let skip = 3;
          if (hi === 0x5c) {
            if (j + 3 >= cps.length) return "unterminated_class";
            hi = cps[j + 3]!;
            skip = 4;
          }
          if (hi < ch) return "range_order";
          items.push({ lo: ch, hi });
          j += skip;
          continue;
        }
        items.push({ lo: ch, hi: ch });
        j++;
      }
      if (!closed) return "unterminated_class";
      toks.push({ t: "class", neg, items });
      raw += "]";
      i = j;
      continue;
    }
    toks.push({ t: "lit", c });
    lit += String.fromCodePoint(c);
  }
  endSeg();
  // a trailing "/**" matches everything inside, not the folder itself: at least one more segment
  if (segs.length > 1 && segs[segs.length - 1]!.globstar && !segs[segs.length - 2]!.globstar) segs.splice(segs.length - 1, 0, ANY_SEGMENT);
  return { segs };
}

function oneChar(k: CharTok, c: number): boolean {
  switch (k.t) {
    case "lit":
      return k.c === c;
    case "any":
      return c !== 0x2f;
    case "class": {
      if (c === 0x2f) return false;
      let hit = false;
      for (const it of k.items) {
        if ("named" in it ? it.named(c) : c >= it.lo && c <= it.hi) {
          hit = true;
          break;
        }
      }
      return hit !== k.neg;
    }
    default:
      return false;
  }
}

function spend(budget: MatchBudget | undefined, n = 1): void {
  if (budget && (budget.left -= n) < 0) throw new GlobBudgetError();
}

/** One segment: greedy wildcard match with one backtrack point per star (O(|pattern|·|text|)). */
function matchSegment(seg: SegPat & { globstar: false }, text: string, cps: number[], budget?: MatchBudget): boolean {
  if (seg.lit !== null) {
    spend(budget);
    return seg.lit === text;
  }
  const toks = seg.toks;
  let p = 0;
  let t = 0;
  let starP = -1;
  let starT = 0;
  while (t < cps.length) {
    spend(budget);
    if (p < toks.length) {
      const k = toks[p]!;
      if (k.t === "star") {
        starP = p++;
        starT = t;
        continue;
      }
      if (oneChar(k, cps[t]!)) {
        p++;
        t++;
        continue;
      }
    }
    if (starP >= 0) {
      p = starP + 1;
      t = ++starT;
      continue;
    }
    return false;
  }
  while (p < toks.length && toks[p]!.t === "star") p++;
  return p === toks.length;
}

/** Whole path (already split into segments): the same algorithm one level up, "**" being the star. */
function matchSegments(pat: readonly SegPat[], segs: readonly string[], budget?: MatchBudget): boolean {
  const cpsCache: (number[] | undefined)[] = new Array(segs.length);
  const cps = (i: number) => (cpsCache[i] ??= Array.from(segs[i]!, (ch) => ch.codePointAt(0)!));
  let p = 0;
  let t = 0;
  let starP = -1;
  let starT = 0;
  while (t < segs.length) {
    spend(budget);
    if (p < pat.length) {
      const s = pat[p]!;
      if (s.globstar) {
        starP = p++;
        starT = t;
        continue;
      }
      if (matchSegment(s, segs[t]!, s.lit === null ? cps(t) : [], budget)) {
        p++;
        t++;
        continue;
      }
    }
    if (starP >= 0) {
      p = starP + 1;
      t = ++starT;
      continue;
    }
    return false;
  }
  while (p < pat.length && pat[p]!.globstar) p++;
  return p === pat.length;
}

/** git's wildmatch(pattern, path, WM_PATHNAME): true when the whole path matches. Invalid patterns match nothing. */
export function wildmatch(pattern: string, path: string, budget?: MatchBudget): boolean {
  if (typeof path !== "string" || path.length > GLOB_LIMITS.pathChars) return false;
  const c = compilePattern(pattern);
  if (typeof c === "string") return false;
  return matchSegments(c.segs, path.split("/"), budget);
}

/** wildmatch with a pattern compiled once (workspace globs matched against many folder names). */
export function matchCompiled(c: CompiledGlob, path: string, budget?: MatchBudget): boolean {
  if (typeof path !== "string" || path.length > GLOB_LIMITS.pathChars) return false;
  return matchSegments(c.segs, path.split("/"), budget);
}

// ---------------------------------------------------------------- exclude globs (project guidelines)

export interface GlobMatcher {
  /** Pattern as given. */
  readonly source: string;
  /** rel: relative path, folders with a trailing "/". */
  test(rel: string, budget?: MatchBudget): boolean;
}

/**
 * Compiles a user glob (Guidelines.exclude). A pattern without "/" matches a name at any depth;
 * with "/" it is anchored at the root. A match on a folder covers everything below it. A trailing "/"
 * limits the pattern to folders. Returns null for an empty or invalid pattern; never throws.
 */
export function compileGlob(pattern: string): GlobMatcher | null {
  if (typeof pattern !== "string") return null;
  // Windows-style separators are accepted in settings, so "\" is a separator here, not an escape
  let p = pattern.trim().replaceAll("\\", "/");
  if (!p || p.length > GLOB_LIMITS.patternChars) return null;
  const source = p;
  if (p.startsWith("./")) p = p.slice(2);
  const dirOnly = p.endsWith("/");
  while (p.endsWith("/")) p = p.slice(0, -1);
  const anchored = p.includes("/");
  if (p.startsWith("/")) p = p.slice(1);
  if (!p) return null;
  const c = compilePattern(p);
  if (typeof c === "string") return null;
  const body = anchored ? c.segs : [GLOBSTAR, ...c.segs];
  // The pattern may match a leading part of the path (a folder covers what is below it): "**" follows.
  // With a trailing "/" at least one more segment must follow, unless the tested path is itself a folder.
  const below = dirOnly ? [...body, ANY_SEGMENT, GLOBSTAR] : [...body, GLOBSTAR];
  return {
    source,
    test(rel: string, budget?: MatchBudget): boolean {
      if (typeof rel !== "string" || rel.length > GLOB_LIMITS.pathChars) return false;
      const isDir = rel.endsWith("/");
      const segs = (isDir ? rel.slice(0, -1) : rel).split("/");
      if (matchSegments(below, segs, budget)) return true;
      return dirOnly && isDir && matchSegments(body, segs, budget);
    },
  };
}

/** True when rel (file or folder, no leading slash) matches any glob. Folders are tested with a trailing "/". */
export function matchesAny(rel: string, globs: readonly GlobMatcher[], budget?: MatchBudget): boolean {
  for (const g of globs) if (g.test(rel, budget)) return true;
  return false;
}

// ---------------------------------------------------------------- .gitignore

export interface IgnoreRule {
  glob: CompiledGlob;
  negate: boolean;
  dirOnly: boolean;
  /** 1-based line in the .gitignore. */
  line: number;
}

/** A line that was skipped: 1-based line number and a code (GlobProblem or "too_many"). */
export interface IgnoreProblem {
  line: number;
  reason: GlobProblem | "too_many";
}

export interface IgnoreFile {
  /** Folder of the .gitignore, relative to the root ("" for the root). */
  base: string;
  rules: IgnoreRule[];
  /** Lines that could not be used. The caller reports them as "gitignore.invalid". */
  problems: IgnoreProblem[];
}

/** Trailing spaces are dropped unless escaped with a backslash (gitignore "PATTERN FORMAT"). */
function trimTrailingSpaces(line: string): string {
  let end = line.length;
  while (end > 0 && (line[end - 1] === " " || line[end - 1] === "\t")) {
    // count the backslashes right before this space
    let bs = 0;
    for (let k = end - 2; k >= 0 && line[k] === "\\"; k--) bs++;
    if (bs % 2 === 1) break;
    end--;
  }
  return line.slice(0, end);
}

/** Parses a .gitignore (https://git-scm.com/docs/gitignore). Never throws; bad lines land in problems. */
export function parseGitignore(base: string, content: string): IgnoreFile {
  const rules: IgnoreRule[] = [];
  const problems: IgnoreProblem[] = [];
  if (typeof content !== "string") return { base, rules, problems };
  let lineNo = 0;
  let used = 0;
  let pos = 0;
  while (pos <= content.length) {
    let nl = content.indexOf("\n", pos);
    if (nl < 0) nl = content.length;
    let raw = content.slice(pos, nl);
    pos = nl + 1;
    lineNo++;
    if (raw.endsWith("\r")) raw = raw.slice(0, -1);
    if (raw.length > GLOB_LIMITS.patternChars + 16) {
      problems.push({ line: lineNo, reason: "too_long" });
      continue;
    }
    let line = trimTrailingSpaces(raw);
    if (!line || line.startsWith("#")) continue;
    if (used >= GLOB_LIMITS.patternsPerFile) {
      problems.push({ line: lineNo, reason: "too_many" });
      break;
    }
    used++;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    }
    const dirOnly = line.endsWith("/") && !line.endsWith("\\/");
    while (line.endsWith("/")) line = line.slice(0, -1);
    if (!line) continue;
    const anchored = line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    const c = compilePattern(line);
    if (typeof c === "string") {
      problems.push({ line: lineNo, reason: c });
      continue;
    }
    rules.push({ glob: anchored ? c : { segs: [GLOBSTAR, ...c.segs] }, negate, dirOnly, line: lineNo });
  }
  return { base, rules, problems };
}

/**
 * Git semantics: a path is checked against every ancestor .gitignore (outer first, last match wins), and a path
 * is ignored when it or one of its parent folders is ignored (a file inside an ignored folder cannot be
 * re-included). Paths longer than GLOB_LIMITS.pathChars are reported as not ignored. Throws GlobBudgetError
 * only when a budget is given and used up.
 */
export function isIgnored(rel: string, files: readonly IgnoreFile[], budget?: MatchBudget): boolean {
  if (typeof rel !== "string" || rel.length > GLOB_LIMITS.pathChars) return false;
  const parts = rel.split("/");
  for (let depth = 1; depth <= parts.length; depth++) {
    const isDir = depth < parts.length;
    let ignored = false;
    for (const f of files) {
      const baseParts = f.base ? f.base.split("/") : [];
      if (baseParts.length >= depth) continue;
      let inside = true;
      for (let k = 0; k < baseParts.length; k++) if (baseParts[k] !== parts[k]) inside = false;
      if (!inside) continue;
      const local = parts.slice(baseParts.length, depth);
      for (const r of f.rules) {
        if (r.dirOnly && !isDir) continue;
        if (r.negate === ignored) {
          // only a rule that could flip the current state needs to be evaluated
          if (matchSegments(r.glob.segs, local, budget)) ignored = !r.negate;
        }
      }
    }
    if (ignored) return true;
  }
  return false;
}
