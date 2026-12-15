// scanPath: walk, parse, merge lockfiles with manifests, run config rules. Read-only (Z6).

import { lstatSync } from "node:fs";
import { lstat } from "node:fs/promises";
import { dirname as pathDirname, join, posix, relative, resolve } from "node:path";
import { LIMITS } from "../core/config.ts";
import { normalizeName, resolveEcosystem } from "../core/ecosystems.ts";
import { assertLocalPath, openVerifiedDir, pathRaceError, readVerifiedFile, resolveLocalPath, type VerifiedDir } from "../core/localpath.ts";
import { CzujkaError, type Component, type ConfigHit, type ScanResult, type ScanWarning } from "../core/types.ts";
import { FormatError } from "./formats/jsonc.ts";
import { compileGlob, compilePattern, GlobBudgetError, isIgnored, matchCompiled, matchesAny, parseGitignore, type IgnoreFile, type MatchBudget } from "./glob.ts";
import { INCOMPLETE_WARNING_CODES } from "./incomplete.ts";
import { isKnownDependencyFile, PYPROJECT_DYNAMIC_ROW, unreadDependencyFile, unreadWarnings, type UnreadFile } from "./known.ts";
import { findParser, PYPROJECT_DYNAMIC, type ParserDef } from "./parsers/index.ts";
import { dirname, outsideRefsOf, type OutsideRef, type ProjectRef } from "./parsers/common.ts";
import { isRegistryConfigFile, registryConfigNotes } from "./registries.ts";
import { MAX_FILE_BYTES, MAX_LOCKFILE_BYTES, oversizedRuleFile, runRules, wantsConfigFile, wantsFile, type RuleContext } from "./rules/index.ts";
import { looksLikeK8sWorkload } from "./rules/k8s.ts";
import { ALWAYS_SKIP_DIRS, fingerprint, makeDirLister, makeReader, Pacer, resolveRoot, walk } from "./walk.ts";

export interface ScanOptions {
  exclude?: string[];
  disabledRules?: string[];
  signal?: AbortSignal;
  /** Hard limit for the whole scan (ms). Default DEFAULT_SCAN_TIMEOUT_MS. Past it the scan stops with "scan.timeout". */
  timeoutMs?: number;
  /** Progress: "walk" once before the walk, "files" before each file read (done = files read so far). Called often: keep it cheap. */
  onProgress?: (phase: "walk" | "files", done: number, total: number | null) => void;
}

export const DEFAULT_SCAN_TIMEOUT_MS = 120_000;
/** Step budget for .gitignore matching in one scan (one step = one character comparison, see glob.ts). */
const GITIGNORE_BUDGET = 20_000_000;
const MAX_WARNINGS = 1000;
/** Budget for files read only for config rules (secrets in source files). */
const MAX_RULE_FILES = 50_000;
const MAX_RULE_BYTES = 512 * 1024 * 1024;
/** Manifests that normally come with a lockfile; without one their ranges give "needs review" results. */
const EXPECTS_LOCKFILE = new Set(["npm.package-json", "pypi.pyproject", "pypi.pipfile", "cargo.toml", "packagist.json"]);
/** Parsers whose "outside:" folders no lockfile next to or above them covers (see the loop over `outside`). */
const NEVER_COVERED_OUTSIDE: ReadonlySet<string> = new Set(["pypi.requirements", "go.work", "maven.gradle-settings"]);

/** Text of a file: UTF-8, or UTF-16 when it starts with a BOM (some *.csproj and packages.config). */
export function decodeText(buf: Uint8Array): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return Buffer.from(buf.subarray(2)).toString("utf16le");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2, 2 + ((buf.length - 2) & ~1))).swap16().toString("utf16le");
  const s = new TextDecoder("utf-8").decode(buf);
  return s.charCodeAt(0) === 0xfeff ? s.slice(1) : s;
}

function reasonOf(e: unknown): string {
  if (e instanceof FormatError) return `${e.format}:${e.reason}${e.line ? `@${e.line}` : ""}`;
  if (e instanceof Error) return e.message.slice(0, 120);
  return "error";
}

interface Parsed {
  rel: string;
  dir: string;
  def: ParserDef;
  comps: Component[];
}

function parentDir(d: string): string | null {
  if (d === "") return null;
  return dirname(d);
}

/**
 * Lockfile precedence. Lock components are authoritative for their folder and below; a manifest component
 * only adds what the nearest lock group lacks and sets direct/dev flags on what it has.
 */
export function mergeParsed(parsed: Parsed[], warnings: ScanWarning[]): Component[] {
  const result: Component[] = [];
  // ecosystem -> folder -> name -> components
  const groups = new Map<string, Map<string, Map<string, Component[]>>>();
  const devInfo = new Map<string, boolean>();
  for (const p of parsed) {
    if (p.def.role !== "lock") continue;
    for (const c of p.comps) {
      if (c.kind !== "package") {
        result.push(c);
        continue;
      }
      let byDir = groups.get(c.ecosystem);
      if (!byDir) groups.set(c.ecosystem, (byDir = new Map()));
      let byName = byDir.get(p.dir);
      if (!byName) byDir.set(p.dir, (byName = new Map()));
      const k = normalizeName(c.ecosystem, c.name);
      const list = byName.get(k);
      if (list) list.push(c);
      else byName.set(k, [c]);
      const dk = `${c.ecosystem}\u0000${p.dir}`;
      devInfo.set(dk, (devInfo.get(dk) ?? false) || !!p.def.devInfo);
    }
  }
  const votes = new Map<Component, { prod: boolean; dev: boolean }>();
  for (const p of parsed) {
    if (p.def.role !== "manifest") continue;
    let unlocked = 0;
    for (const c of p.comps) {
      if (c.kind !== "package") {
        result.push(c);
        continue;
      }
      const byDir = groups.get(c.ecosystem);
      let d: string | null = p.dir;
      let group: Map<string, Component[]> | undefined;
      let groupDir = "";
      while (byDir && d !== null) {
        group = byDir.get(d);
        if (group) {
          groupDir = d;
          break;
        }
        d = parentDir(d);
      }
      if (!group) {
        if (c.version === null) unlocked++;
        result.push(c);
        continue;
      }
      const matches = group.get(normalizeName(c.ecosystem, c.name));
      if (!matches) {
        result.push(c);
        continue;
      }
      const knowsDev = devInfo.get(`${c.ecosystem}\u0000${groupDir}`) ?? false;
      for (const m of matches) {
        if (c.direct) m.direct = true;
        if (knowsDev) {
          // a direct production dependency is never dev-only, whatever the lockfile says
          if (c.direct && !c.dev) m.dev = false;
        } else if (c.direct) {
          const v = votes.get(m) ?? { prod: false, dev: false };
          if (c.dev) v.dev = true;
          else v.prod = true;
          votes.set(m, v);
        }
      }
    }
    if (unlocked > 0 && EXPECTS_LOCKFILE.has(p.def.id)) warnings.push({ code: "lockfile.missing", file: p.rel, detail: String(unlocked) });
  }
  for (const [m, v] of votes) m.dev = v.dev && !v.prod;
  for (const byDir of groups.values()) for (const byName of byDir.values()) for (const list of byName.values()) result.push(...list);
  return result;
}

/** One entry per (ecosystem, name, version or spec, kind); flags merged: direct if any, dev only if all. */
export function dedupe(comps: Component[]): Component[] {
  const map = new Map<string, Component>();
  for (const c of comps) {
    const k = `${c.ecosystem}\u0000${normalizeName(c.ecosystem, c.name)}\u0000${c.version ?? "~" + (c.spec ?? "")}\u0000${c.kind}`;
    const prev = map.get(k);
    if (prev) {
      prev.direct ||= c.direct;
      prev.dev &&= c.dev;
      continue;
    }
    map.set(k, { ...c });
  }
  return [...map.values()].sort(
    (a, b) =>
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.name.localeCompare(b.name) ||
      (a.version ?? "").localeCompare(b.version ?? "") ||
      a.sourceFile.localeCompare(b.sourceFile),
  );
}

/** Folders one manifest reference may expand to ("**" lists every folder below), and how deep references are followed. */
const MAX_REF_DIRS = 5000;
const MAX_REF_DEPTH = 3;
/** Folders listed for all references of one scan, and glob steps (one character comparison each). */
const MAX_REF_LISTINGS = 20_000;
const REF_GLOB_BUDGET = 5_000_000;
/** A workspace glob segment longer than this, or with more stars, is not expanded (U-10). */
const MAX_REF_SEGMENT = 255;
const MAX_REF_STARS = 16;

const FOLD_CASE = process.platform === "win32" || process.platform === "darwin";

/**
 * Manifests that point to other folders of the project (T-05 b, U-09, U-10): workspaces ("packages/*", "**"), Cargo,
 * uv and Maven members, local path dependencies ("file:./deps/x", "-e ./venv/pkg"). Every reference is expanded
 * against the real folders, skipped ones included (vendor/, dist/ …, but never node_modules, .git and the other
 * ALWAYS_SKIP_DIRS for a wildcard), and the manifests it names that the walk did not return are read and parsed like
 * any other file. Wildcards are matched with glob.ts (no regular expression, a step budget), names compared without
 * case on Windows and macOS, and the event loop is given back between listings. A reference that is not expanded in
 * full (braces, a segment too long or with too many stars, more than MAX_REF_DIRS folders, the budget used up) gives
 * scan.skipped_dir_not_probed (incomplete) for its fixed prefix: no pattern is silently ignored.
 */
async function resolveRefs(
  root: string,
  refs: Array<{ from: string; ref: ProjectRef; depth: number }>,
  walkedFiles: readonly { rel: string }[],
  read: (rel: string) => string | null,
  parseOne: (def: ParserDef, content: string, rel: string, depth: number) => void,
  unread: UnreadFile[],
  warnings: ScanWarning[],
  pacer: Pacer,
  excluded: (rel: string) => boolean,
  listed: Set<string>,
): Promise<void> {
  const lister = makeDirLister(root);
  let listings = 0;
  const listCache = new Map<string, { dirs: string[]; files: string[] } | null>();
  const list = (d: string) => {
    const k = d.toLowerCase();
    if (!listCache.has(k)) {
      listings++;
      const entries = lister(d);
      if (entries) listed.add(d);
      listCache.set(k, entries);
    }
    return listCache.get(k) ?? null;
  };
  const budget: MatchBudget = { left: REF_GLOB_BUDGET };
  const fold = (s: string) => (FOLD_CASE ? s.toLowerCase() : s);
  const join2 = (d: string, n: string) => (d ? `${d}/${n}` : n);
  const seenFiles = new Set(walkedFiles.map((f) => f.rel.toLowerCase()));
  const seenDirs = new Set<string>();
  for (let i = 0; i < refs.length; i++) {
    const { from, ref, depth } = refs[i]!;
    const segs = ref.dir ? ref.dir.split("/").filter((s) => s && s !== ".") : [];
    let dirs = [""];
    let unresolved = !segs.every((s) => s.length <= MAX_REF_SEGMENT && !/[{}]/.test(s) && (s.match(/\*/g)?.length ?? 0) <= MAX_REF_STARS);
    for (const seg of unresolved ? [] : segs) {
      if (!(await pacer.tick()) || listings > MAX_REF_LISTINGS) {
        unresolved = true;
        break;
      }
      if (seg === "**") {
        // every folder below, the start included; the installers skip node_modules and VCS data
        const all: string[] = [];
        const queue = [...dirs];
        while (queue.length && all.length <= MAX_REF_DIRS) {
          const d = queue.shift()!;
          all.push(d);
          for (const n of list(d)?.dirs ?? []) if (!ALWAYS_SKIP_DIRS.has(n)) queue.push(join2(d, n));
          if (!(await pacer.tick())) break;
        }
        if (queue.length) unresolved = true;
        dirs = all;
      } else if (/[*?[]/.test(seg)) {
        const pat = compilePattern(fold(seg));
        if (typeof pat === "string") {
          unresolved = true;
          break;
        }
        const next: string[] = [];
        try {
          for (const d of dirs) for (const n of list(d)?.dirs ?? []) if (!ALWAYS_SKIP_DIRS.has(n) && matchCompiled(pat, fold(n), budget)) next.push(join2(d, n));
        } catch (e) {
          if (!(e instanceof GlobBudgetError)) throw e;
          unresolved = true;
          break;
        }
        dirs = next;
      } else {
        // a literal name: the real spelling of the folder (DIST/a on Windows is dist/a)
        dirs = dirs.flatMap((d) => {
          const names = list(d)?.dirs ?? [];
          const n = names.find((x) => x === seg) ?? names.find((x) => fold(x) === fold(seg));
          return n === undefined ? [] : [join2(d, n)];
        });
      }
      if (dirs.length > MAX_REF_DIRS) unresolved = true;
      if (unresolved) break;
    }
    if (unresolved) {
      const glob = segs.findIndex((s) => /[*?[{]/.test(s));
      const prefix = (glob >= 0 ? segs.slice(0, glob).join("/") : ref.dir) || ".";
      warnings.push({ code: "scan.skipped_dir_not_probed", file: prefix, detail: `ref:${from}` });
      continue;
    }
    for (const d of dirs) {
      const key = `${d.toLowerCase()}\u0000${ref.files.join(",")}`;
      if (seenDirs.has(key)) continue;
      seenDirs.add(key);
      if (d && excluded(`${d}/`)) continue;
      const entries = list(d);
      if (!entries) continue; // not there: the package manager fails on it, nothing is installed from it
      for (const name of entries.files) {
        const rel = d ? `${d}/${name}` : name;
        if (!ref.files.includes(name.toLowerCase()) || seenFiles.has(rel.toLowerCase()) || excluded(rel)) continue;
        seenFiles.add(rel.toLowerCase());
        const def = findParser(rel);
        const row = def ? null : unreadDependencyFile(rel);
        if (!def && !row) continue;
        const text = read(rel);
        if (text === null) {
          warnings.push({ code: "manifest.unreadable", file: rel });
          continue;
        }
        if (def) {
          const before = refs.length;
          parseOne(def, text, rel, depth + 1);
          // members of members are followed a few levels down, no further
          if (depth + 1 >= MAX_REF_DEPTH) refs.splice(before);
        } else unread.push({ rel, text });
      }
    }
  }
}

/** True when `needle` stands in `text` as a whole path: no path character before it, none (or no "/x") after it. */
function mentionsPath(text: string, needle: string): boolean {
  if (!needle) return false;
  const pathChar = /[A-Za-z0-9_.\-]/;
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) {
    const before = i > 0 ? text[i - 1]! : "";
    if (before && (pathChar.test(before) || before === "/")) continue;
    const after = text[i + needle.length] ?? "";
    const next = text[i + needle.length + 1] ?? "";
    if (pathChar.test(after) || (after === "/" && pathChar.test(next))) continue;
    return true;
  }
  return false;
}

/**
 * U-13: does the lockfile (its text, its folder relative to the root) name the local folder `ref` outside the root?
 * npm, yarn, pnpm, bun, Poetry, uv, Pipenv and PDM write the folder's path relative to the lockfile (or as the
 * manifest wrote it); Cargo.lock names a path crate only by its name, so for crates.io the name is looked for. Text
 * only: separators unified, JSON-escaped slashes undone, case folded on Windows and macOS. Null text: not named.
 */
export function lockNamesFolder(text: string | null, lockDir: string, ref: OutsideRef, ecosystem: string | null): boolean {
  if (text === null) return false;
  if (ecosystem === "crates.io") {
    if (!ref.name) return false;
    const name = ref.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`^name\\s*=\\s*"${name}"\\s*$`, "m").test(text);
  }
  const fold = (s: string) => (FOLD_CASE ? s.toLowerCase() : s);
  const hay = fold(text.replace(/\\\\/g, "/").replace(/\\\//g, "/").replace(/\\/g, "/"));
  const written = ref.target.trim().replace(/^(file|link|portal):/i, "").replace(/\\/g, "/").replace(/\/+$/, "");
  const needles = new Set<string>();
  if (written) needles.add(written.replace(/^\.\/+/, ""));
  // relative to the lockfile's folder, as npm, pnpm, Poetry and uv write it (only for a relative path)
  if (written && !/^([A-Za-z]:|\/|~)/.test(written)) {
    const abs = posix.normalize(posix.join("/root", ref.from, written));
    const rel = posix.relative(posix.join("/root", lockDir), abs);
    if (rel) needles.add(rel);
  }
  return [...needles].some((n) => mentionsPath(hay, fold(n)));
}

/** A ".git" entry in the folder, seen without following it (a link to a share is never opened, U-16). */
function hasGitEntry(dir: string): boolean {
  try {
    return lstatSync(join(dir, ".git"), { throwIfNoEntry: false }) !== undefined;
  } catch {
    return false;
  }
}

function hasGitDir(dir: string): boolean {
  let cur = dir;
  for (let i = 0; i < 64; i++) {
    if (hasGitEntry(cur)) return true;
    const up = pathDirname(cur);
    if (up === cur) return false;
    cur = up;
  }
  return false;
}

/** A component as parsers must return it; anything else is dropped (a parser bug must not crash the merge). */
function isValidComponent(c: unknown): c is Component {
  if (!c || typeof c !== "object") return false;
  const x = c as Record<string, unknown>;
  return (
    typeof x.ecosystem === "string" &&
    typeof x.name === "string" &&
    x.name.length > 0 &&
    x.name.length <= 2000 &&
    (x.version === null || typeof x.version === "string") &&
    (x.spec === undefined || x.spec === null || typeof x.spec === "string") &&
    typeof x.kind === "string" &&
    typeof x.sourceFile === "string" &&
    typeof x.direct === "boolean" &&
    typeof x.dev === "boolean"
  );
}

function isValidWarning(w: unknown): w is ScanWarning {
  return !!w && typeof w === "object" && typeof (w as ScanWarning).code === "string" && (w as ScanWarning).code.length <= 80;
}

/** Keeps the warnings under MAX_WARNINGS without ever dropping one that marks the scan incomplete. */
function capWarnings(warnings: ScanWarning[]): ScanWarning[] {
  if (warnings.length <= MAX_WARNINGS) return warnings;
  const keep = new Set<ScanWarning>();
  for (const w of warnings) if (keep.size < MAX_WARNINGS - 1 && INCOMPLETE_WARNING_CODES.has(w.code)) keep.add(w);
  for (const w of warnings) if (keep.size < MAX_WARNINGS - 1) keep.add(w);
  return [...warnings.filter((w) => keep.has(w)), { code: "scan.warnings_capped", detail: String(warnings.length) }];
}

/**
 * Walks, parses and runs rules. Never throws because of file contents: every parser, .gitignore and rule runs
 * inside try, and what could not be read becomes a warning (INCOMPLETE_WARNING_CODES lists the ones after which
 * the result is not complete). Throws only for the root itself (path.not_local, scan.path_missing,
 * scan.path_refused) and for scan.aborted. Gives the event loop back every YIELD_EVERY_MS and stops at
 * opts.timeoutMs (default 120 s) with "scan.timeout".
 *
 * Silence never means clean (security reviews 2 to 4, N-02, T-03 to T-05, U-03 to U-26): file names are matched in
 * lower case, skipped folders other than VCS data and installer folders are probed for lockfiles and configuration
 * files (walk.ts SKIP_DIRS), every workspace or member pattern is expanded or reported (resolveRefs), a known
 * dependency list no parser reads gives lockfile.unsupported or manifest.unsupported unless a file next to it
 * carries its dependencies (known.ts), a dependency from outside the registry gives a component without version or
 * manifest.partial (parsers/common.ts Unresolved), an include the scanner does not open gives
 * manifest.include_missing, and a config rule that throws gives rule.crashed. Every one of those warnings marks the
 * scan incomplete.
 *
 * .gitignore never hides a lockfile or manifest: the walk does not consult it at all. It only feeds the rule
 * context (is this .env committed?). A repository can list package-lock.json in .gitignore and commit it anyway
 * (git add -f), and the package manager will still install from it.
 */
export async function scanPath(root: string, opts: ScanOptions = {}): Promise<ScanResult> {
  try {
    return await scanPathChecked(root, opts);
  } catch (e) {
    // S-13: the folder vanished or was swapped after it was checked: scan.path_refused (path_changed), not a raw ENOENT
    throw pathRaceError(e, root) ?? e;
  }
}

async function scanPathChecked(root: string, opts: ScanOptions): Promise<ScanResult> {
  const t0 = performance.now();
  const real = await resolveRoot(root);
  verifyRoot(real).close();
  const timeoutMs = typeof opts.timeoutMs === "number" && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_SCAN_TIMEOUT_MS;
  const pacer = new Pacer(opts.signal, t0 + timeoutMs);
  const warnings: ScanWarning[] = [];
  opts.onProgress?.("walk", 0, null);
  const walked = await walk(real, {
    exclude: opts.exclude,
    signal: opts.signal,
    pacer,
    want: (rel) => isKnownDependencyFile(rel) || wantsFile(rel, 0) || isRegistryConfigFile(rel),
    important: (rel) => isKnownDependencyFile(rel),
    probeWant: (rel) => wantsConfigFile(rel, 0),
  });
  warnings.push(...walked.warnings);

  const readFiles = new Set<string>();
  /** U-06: content fingerprint per file read (the first read of a path wins, a later one of the same bytes is equal). */
  const prints: Record<string, string> = {};
  const read = makeReader(real, LIMITS.maxScanFileBytes, (rel, bytes) => {
    readFiles.add(rel);
    prints[rel] ??= fingerprint(bytes);
  });

  // .gitignore context for rules that care whether a file would be committed
  const ignoreFiles: IgnoreFile[] = [];
  const inGit = hasGitDir(real);
  if (inGit) {
    for (const dir of walked.gitignores.sort((a, b) => a.length - b.length)) {
      const file = dir ? `${dir}/.gitignore` : ".gitignore";
      try {
        const text = read(file);
        if (text === null) {
          warnings.push({ code: "gitignore.invalid", file, detail: "0:unreadable" });
          continue;
        }
        const parsedIgnore = parseGitignore(dir, text);
        for (const p of parsedIgnore.problems.slice(0, 20)) warnings.push({ code: "gitignore.invalid", file, detail: `${p.line}:${p.reason}` });
        if (parsedIgnore.problems.length > 20) warnings.push({ code: "gitignore.invalid", file, detail: `+${parsedIgnore.problems.length - 20}` });
        ignoreFiles.push(parsedIgnore);
      } catch {
        warnings.push({ code: "gitignore.invalid", file, detail: "0:error" });
      }
    }
  }
  const ignoreBudget: MatchBudget = { left: GITIGNORE_BUDGET };
  let ignoreExhausted = false;
  const context: RuleContext = {
    isGitIgnored: (rel) => {
      if (!inGit || ignoreExhausted) return null;
      try {
        return isIgnored(rel.replace(/\\/g, "/").replace(/^\/+/, ""), ignoreFiles, ignoreBudget);
      } catch {
        // budget used up (hostile patterns): unknown from now on, the scan says so
        ignoreExhausted = true;
        warnings.push({ code: "gitignore.too_complex" });
        return null;
      }
    },
  };

  const parsed: Parsed[] = [];
  const configHits: ConfigHit[] = [];
  /** Known dependency lists no parser reads (bun.lockb, setup.py, vcpkg.json …): reported after the loop. */
  const unread: UnreadFile[] = [];
  /** manifest.partial "outside:" warnings: dropped when a lockfile of the same ecosystem next to or above covers them. */
  const outside: Array<{ w: ScanWarning; dir: string; ecosystem: string | null }> = [];
  /** Folders manifests point to (workspaces, members, local paths), resolved after the loop (T-05 b). */
  const refs: Array<{ from: string; ref: ProjectRef; depth: number }> = [];
  /** Parses one dependency list and routes what the parser returns. */
  const parseOne = (def: ParserDef, content: string, rel: string, depth: number) => {
    try {
      const o = def.parse(content, rel, { read });
      const comps = Array.isArray(o?.components) ? o.components : [];
      const good = comps.filter(isValidComponent);
      if (good.length !== comps.length || !Array.isArray(o?.components)) warnings.push({ code: "manifest.partial", file: rel, detail: String(comps.length - good.length) });
      parsed.push({ rel, dir: dirname(rel), def, comps: good });
      for (const w of Array.isArray(o?.warnings) ? o.warnings.filter(isValidWarning) : []) {
        if (w.code === "manifest.unsupported" && w.detail === PYPROJECT_DYNAMIC && w.file === rel) unread.push({ rel, row: PYPROJECT_DYNAMIC_ROW, detail: PYPROJECT_DYNAMIC });
        else if (w.code === "manifest.partial" && typeof w.detail === "string" && w.detail.startsWith("outside:")) outside.push({ w, dir: dirname(rel), ecosystem: def.ecosystem });
        else warnings.push(w);
      }
      for (const ref of Array.isArray(o?.refs) ? o.refs : []) if (ref && typeof ref.dir === "string" && Array.isArray(ref.files)) refs.push({ from: rel, ref, depth });
    } catch (e) {
      warnings.push({ code: "manifest.parse_failed", file: rel, detail: reasonOf(e) });
    }
  };
  let ruleFiles = 0;
  let ruleBytes = 0;
  let rulesCapped = false;
  /**
   * V-04: a file a rule would read but too big for the rules was dropped without a word (a Dockerfile padded to
   * 1.1 MB with privileged: true gave PASS). A deployment configuration, or a big YAML with a Kubernetes workload,
   * makes the scan incomplete (config.too_large) until a person skips the file. Big source files only the secrets and
   * general rules would read stay skipped without a warning (a bundle or a data file in an ordinary project is not an
   * alarm; BEZPIECZENSTWO.md 6).
   */
  const oversized = (f: { rel: string; abs: string; size: number; probed?: boolean }): void => {
    const kind = oversizedRuleFile(f.rel, f.probed === true);
    if (!kind || kind === "other") return;
    let config = kind === "config";
    if (kind === "k8s") {
      try {
        config = f.size > LIMITS.maxScanFileBytes || looksLikeK8sWorkload(decodeText(readVerifiedFile(f.abs, LIMITS.maxScanFileBytes)));
      } catch {
        config = true; // not readable now: it may hold a workload
      }
    }
    if (config) warnings.push({ code: "config.too_large", file: f.rel, detail: String(f.size) });
  };
  for (let fi = 0; fi < walked.files.length; fi++) {
    const f = walked.files[fi]!;
    opts.onProgress?.("files", fi, walked.files.length);
    if (!(await pacer.tick())) {
      const left = walked.files.slice(fi).filter((x) => isKnownDependencyFile(x.rel));
      warnings.push({ code: "scan.timeout", file: left[0]?.rel, detail: `unread:${left.length}` });
      break;
    }
    const def = findParser(f.rel);
    if (!def && unreadDependencyFile(f.rel)) unread.push(f);
    // files found by the probe of a skipped folder: dependency lists and configuration files (U-19), no source files
    const forRules = f.probed ? wantsConfigFile(f.rel, f.size) : wantsFile(f.rel, f.size);
    if (!forRules && f.size > MAX_FILE_BYTES) oversized(f);
    if (!def && !forRules) continue;
    if (f.size > LIMITS.maxScanFileBytes || (!def && f.size > MAX_LOCKFILE_BYTES)) {
      warnings.push({ code: def ? "file.too_large" : "file.skipped_large", file: f.rel, detail: String(f.size) });
      continue;
    }
    let ruleThis = forRules;
    if (ruleThis && !def) {
      if (ruleFiles >= MAX_RULE_FILES || ruleBytes + f.size > MAX_RULE_BYTES) {
        if (!rulesCapped) warnings.push({ code: "scan.rules_capped", detail: String(ruleFiles) });
        rulesCapped = true;
        ruleThis = false;
        continue;
      }
    }
    let content: string;
    try {
      const st = await lstat(f.abs);
      if (!st.isFile()) {
        if (def) warnings.push({ code: st.isSymbolicLink() ? "manifest.link_skipped" : "manifest.unreadable", file: f.rel });
        continue;
      }
      // S-13: read from a handle whose real path is checked; a folder swapped for a link after the walk is caught.
      // U-06: the fingerprint is taken of exactly these bytes.
      const bytes = readVerifiedFile(f.abs, LIMITS.maxScanFileBytes);
      prints[f.rel] = fingerprint(bytes);
      content = decodeText(bytes);
    } catch (e) {
      const code = e instanceof CzujkaError ? e.code : "";
      if (code === "file.too_large") warnings.push({ code: def ? "file.too_large" : "file.skipped_large", file: f.rel, detail: String((e as CzujkaError).data.size ?? f.size) });
      else warnings.push({ code: def ? "manifest.unreadable" : "file.unreadable", file: f.rel, ...(code === "path.changed" || code === "path.not_local" ? { detail: "path_changed" } : {}) });
      continue;
    }
    readFiles.add(f.rel);
    if (def) {
      parseOne(def, content, f.rel, 0);
      // a slow parse is followed by a yield before the rules run (a passed deadline is reported by the next round)
      await pacer.tick();
    }
    if (ruleThis) {
      ruleFiles++;
      ruleBytes += f.size;
      const rel = f.rel;
      configHits.push(...runRules(rel, content, { disabledRules: opts.disabledRules, context, onError: (ruleId) => warnings.push({ code: "rule.crashed", file: rel, detail: ruleId }) }));
    }
  }

  // registry settings and manifests no parser reads, read for where packages come from (U-20, informational)
  for (const f of walked.files) {
    if (!isRegistryConfigFile(f.rel)) continue;
    if (!(await pacer.tick())) break;
    const text = read(f.rel);
    if (text !== null) warnings.push(...registryConfigNotes(f.rel, text));
  }

  try {
    // the human's excludes hold here too: "skip this file" must silence a file a workspace glob points to
    const excludeGlobs = (opts.exclude ?? []).slice(0, 500).map((p) => compileGlob(p)).filter((g): g is NonNullable<typeof g> => g !== null);
    const excludeBudget: MatchBudget = { left: 5_000_000 };
    const excluded = (rel: string) => {
      try {
        return excludeGlobs.length > 0 && matchesAny(rel, excludeGlobs, excludeBudget);
      } catch {
        return false;
      }
    };
    await resolveRefs(real, refs, walked.files, read, parseOne, unread, warnings, pacer, excluded, walked.dirs);
    if (pacer.timedOut && !warnings.some((w) => w.code === "scan.timeout")) warnings.push({ code: "scan.timeout", detail: "refs" });
  } catch (e) {
    if (e instanceof CzujkaError && e.code === "scan.aborted") throw e;
    warnings.push({ code: "scan.merge_failed", detail: reasonOf(e) });
  }

  try {
    // a conditional manifest is judged by its text (T-03); bun.lockb is binary and judged by its age only
    for (const u of unread) {
      const row = u.row ?? unreadDependencyFile(u.rel);
      if (u.text === undefined && row?.support === "conditional" && row.name !== "bun.lockb" && !u.row) u.text = read(u.rel);
    }
    warnings.push(...unreadWarnings(unread, walked.files, parsed, read, makeDirLister(real)));
  } catch (e) {
    warnings.push({ code: "scan.merge_failed", detail: reasonOf(e) });
  }

  // a local folder outside the root is resolved by a lockfile of the same ecosystem next to or above the manifest
  // (npm, Cargo, Poetry, uv, Pipenv, PDM lock what local packages need) that lists packages (an empty one does not,
  // U-12) and names that folder (U-13: its path, or for Cargo the crate's name); without one its dependencies are unseen
  const lockRels = new Map<string, string[]>();
  for (const p of parsed) {
    if (p.def.role !== "lock" || !p.comps.some((c) => c.kind === "package")) continue;
    const k = `${p.def.ecosystem}\u0000${p.dir}`;
    lockRels.set(k, [...(lockRels.get(k) ?? []), p.rel]);
  }
  const lockText = new Map<string, string | null>();
  const textOf = (rel: string) => {
    if (!lockText.has(rel)) lockText.set(rel, read(rel));
    return lockText.get(rel) ?? null;
  };
  for (const o of outside) {
    let d: string | null = o.dir;
    // pip never reads a lockfile: a folder outside the root named in a requirements file is always unseen (U-12);
    // a module of a go.work or a build of settings.gradle has its own go.mod or lockfile, never the one next to it
    if (o.w.file && NEVER_COVERED_OUTSIDE.has(findParser(o.w.file)?.id ?? "")) {
      warnings.push(o.w);
      continue;
    }
    const targets = outsideRefsOf(o.w);
    const locks: string[] = [];
    while (d !== null) {
      locks.push(...(lockRels.get(`${o.ecosystem}\u0000${d}`) ?? []));
      d = parentDir(d);
    }
    const covered = !!targets?.length && targets.every((t) => locks.some((l) => lockNamesFolder(textOf(l), dirname(l), t, o.ecosystem)));
    if (!covered) warnings.push(o.w);
  }

  let components: Component[];
  try {
    components = dedupe(mergeParsed(parsed, warnings));
  } catch (e) {
    warnings.push({ code: "scan.merge_failed", detail: reasonOf(e) });
    components = [];
  }
  const ecosystems = new Set<string>();
  for (const c of components) {
    if (c.kind !== "package" && c.kind !== "action") continue;
    const info = resolveEcosystem(c.ecosystem);
    if (info) ecosystems.add(info.id);
  }
  configHits.sort((a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId));
  const dirs = listedDirs(walked.dirs);
  return {
    root: real,
    components,
    configHits,
    warnings: capWarnings(warnings),
    files: [...readFiles].sort(),
    fingerprints: Object.fromEntries([...readFiles].filter((f) => prints[f] !== undefined).map((f) => [f, prints[f]!])),
    ecosystems: [...ecosystems].sort(),
    durationMs: Math.round(performance.now() - t0),
    dirs: dirs.list,
    dirsTruncated: dirs.truncated,
  };
}

/**
 * The root right after it was resolved, through an open handle (S-13): the folder the handle points to must be the
 * one resolveRoot checked. Throws scan.path_refused (reason path_changed), path.not_local or scan.path_missing.
 * pin: keep the handle open until close() (Windows: the root and the folders above it cannot be renamed meanwhile).
 */
export function verifyRoot(real: string, opts: { pin?: boolean } = {}): VerifiedDir {
  try {
    return openVerifiedDir(real, opts);
  } catch (e) {
    const code = e instanceof CzujkaError ? e.code : "";
    if (code === "path.not_local") throw e;
    if (code === "path.changed") throw new CzujkaError("scan.path_refused", 400, { path: real, reason: "path_changed" });
    throw new CzujkaError("scan.path_missing", 404, { path: real });
  }
}

/** Most folders reported in ScanResult.dirs (the engine's freshness check, U-06). */
export const MAX_RESULT_DIRS = 5000;

/**
 * Folders whose listing the scan read (walked, probed by name, listed for a workspace pattern), shallow first so a
 * cut keeps the root and the top levels. Folders never listed (inside node_modules, .git …) are not there.
 */
function listedDirs(listed: ReadonlySet<string>): { list: string[]; truncated: boolean } {
  const depth = (d: string) => (d === "" ? 0 : d.split("/").length);
  const all = [...listed].sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : a > b ? 1 : 0));
  return { list: all.slice(0, MAX_RESULT_DIRS), truncated: all.length > MAX_RESULT_DIRS };
}

/** Git root and .gitignore context for a single file outside a scan (checkConfig). */
function contextForFile(abs: string): RuleContext {
  let cur = pathDirname(abs);
  let gitRoot: string | null = null;
  for (let i = 0; i < 64; i++) {
    if (hasGitEntry(cur)) {
      gitRoot = cur;
      break;
    }
    const up = pathDirname(cur);
    if (up === cur) break;
    cur = up;
  }
  if (!gitRoot) return { isGitIgnored: () => null };
  const files: IgnoreFile[] = [];
  const relDir = relative(gitRoot, pathDirname(abs)).replace(/\\/g, "/");
  const read = makeReader(gitRoot, 1024 * 1024);
  const dirs = [""];
  if (relDir) {
    const parts = relDir.split("/");
    for (let i = 1; i <= parts.length; i++) dirs.push(parts.slice(0, i).join("/"));
  }
  for (const d of dirs) {
    const text = read(d ? `${d}/.gitignore` : ".gitignore");
    if (text !== null) files.push(parseGitignore(d, text));
  }
  const fileRel = relative(gitRoot, abs).replace(/\\/g, "/");
  return {
    isGitIgnored: () => {
      try {
        return isIgnored(fileRel, files, { left: GITIGNORE_BUDGET });
      } catch {
        return null;
      }
    },
  };
}

/**
 * Config rules on one file. Without content the file is read (no links, size-capped). The path goes through
 * the local-path gate first (S-13): UNC, \\?\ and \\.\ paths, device names and streams are refused with
 * path.not_local before the file system is touched, and the real path is checked again.
 */
export async function checkConfigFile(file: string, content?: string, disabledRules?: string[], onError?: (ruleId: string) => void): Promise<ConfigHit[]> {
  if (typeof file !== "string" || !file.trim() || file.includes("\0")) throw new CzujkaError("scan.path_missing", 404, { path: String(file ?? "") });
  const name = file.replace(/\\/g, "/");
  if (typeof content === "string") return runRules(name, content, { disabledRules, onError });
  if (/^[\\/]{2}/.test(file)) assertLocalPath(file);
  const abs = resolve(file);
  assertLocalPath(abs);
  let st;
  try {
    st = await lstat(abs);
  } catch {
    throw new CzujkaError("scan.path_missing", 404, { path: file });
  }
  if (st.isSymbolicLink() || !st.isFile()) throw new CzujkaError("scan.path_refused", 400, { path: file, reason: "not_a_regular_file" });
  let real: string;
  try {
    real = resolveLocalPath(abs);
  } catch (e) {
    if (e instanceof CzujkaError && e.code === "path.not_found") throw new CzujkaError("scan.path_missing", 404, { path: file });
    throw e;
  }
  if (st.size > MAX_LOCKFILE_BYTES) throw new CzujkaError("file.too_large", 413, { path: file, size: st.size });
  let bytes: Uint8Array;
  try {
    // S-13: read from a handle whose real path is the checked one
    bytes = readVerifiedFile(real, MAX_LOCKFILE_BYTES);
  } catch (e) {
    const code = e instanceof CzujkaError ? e.code : "";
    if (code === "path.not_local") throw e;
    if (code === "file.too_large") throw new CzujkaError("file.too_large", 413, { path: file, size: (e as CzujkaError).data.size });
    if (code === "path.changed") throw new CzujkaError("scan.path_refused", 400, { path: file, reason: "path_changed" });
    if (code === "path.not_file") throw new CzujkaError("scan.path_refused", 400, { path: file, reason: "not_a_regular_file" });
    throw new CzujkaError("scan.path_missing", 404, { path: file });
  }
  const text = decodeText(bytes);
  return runRules(name, text, { disabledRules, context: contextForFile(real), onError });
}
