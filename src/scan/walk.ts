// Safe, read-only folder walk: realpath of the root, never leaves it, never follows symbolic links, junctions or
// other reparse points, never opens device names, skips build and dependency folders, honours limits, the
// AbortSignal and a deadline, and gives the event loop back every few milliseconds.

import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve } from "node:path";
import { LIMITS } from "../core/config.ts";
import { assertLocalPath, resolveLocalPath } from "../core/localpath.ts";
import { CzujkaError, type ScanWarning } from "../core/types.ts";
import { compileGlob, GlobBudgetError, matchesAny, type GlobMatcher, type MatchBudget } from "./glob.ts";

/**
 * Folder names the walk does not read (dependencies, VCS data, build output, caches, extra checkouts). Each one gets
 * a cheap name-only probe (probeSkipped), because a lockfile can live in vendor/, build/, deps/ … (monorepos,
 * subprojects installed in CI; N-02 b, T-05, U-08).
 *
 * The rule (security reviews 3 and 4), as docs/BEZPIECZENSTWO.md states it: a skipped folder is listed by file name
 * down to three levels (at most PROBE_MAX_ENTRIES entries, more is an incomplete scan); build output next to its
 * project file (target, build, obj, _build, .gradle, .terraform) down to two. No file inside the folder switches the
 * probe off (an empty pyvenv.cfg, go.mod or composer.json did, U-08): .venv, venv, deps and vendor are probed like
 * any other; only a package folder that the lockfile next to it names (vendor/<vendor>/<package> listed in
 * composer.lock, deps/<name> listed in mix.lock) is not listed, because the lockfile describes it. Not listed at all:
 * version-control data (.git, .hg, .svn), folders only an installer writes (node_modules, bower_components,
 * site-packages), and a separate git checkout (a folder holding a .git entry inside a skipped folder), which is
 * reported as scan.nested_repo (informational). A manifest that points into a skipped folder (workspaces, members,
 * -r, local path) is read there by the scan (scan.ts resolveRefs).
 */
export const SKIP_DIRS: ReadonlySet<string> = new Set([
  "node_modules", ".git", "vendor", "target", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".cache",
  ".hg", ".svn", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".terraform", "bower_components",
  ".yarn", ".pnpm-store", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache", "obj", ".idea", ".vs", "coverage", ".dart_tool", "_build", "deps",
  ".worktrees", "graphify-out", "site-packages",
]);

/**
 * Skipped without a probe, wherever they are: VCS data, and folders that only a package manager writes (node_modules,
 * bower_components, site-packages), described by the lockfile above them.
 */
export const ALWAYS_SKIP_DIRS: ReadonlySet<string> = new Set([".git", ".hg", ".svn", "node_modules", "bower_components", "site-packages"]);

/** Probe of a skipped folder: levels of entries listed (1 = the folder itself) and entries examined at most. */
export const PROBE_LEVELS = 3;
export const PROBE_MAX_ENTRIES = 2000;
/** Largest composer.lock or mix.lock read to name the package folders of vendor/ or deps/. */
const MAX_MANAGED_LOCK_BYTES = 32 * 1024 * 1024;

/**
 * Package folders a lockfile next to a skipped folder describes (U-08): vendor/<vendor>/<package> from composer.lock,
 * deps/<name> from mix.lock. `segs` is the depth of a package folder below the skipped folder.
 */
interface Managed {
  segs: number;
  names: Set<string>;
}

/** Names of the packages in a composer.lock or mix.lock (lower case); empty when it does not read. */
function managedNames(lock: "composer.lock" | "mix.lock", text: string): Set<string> {
  const names = new Set<string>();
  if (lock === "mix.lock") {
    for (const m of text.matchAll(/^\s{0,16}"([A-Za-z0-9_.-]{1,200})"\s{0,16}:\s{0,16}\{/gm)) names.add(m[1]!.toLowerCase());
    return names;
  }
  try {
    const j = JSON.parse(text) as Record<string, unknown>;
    for (const key of ["packages", "packages-dev"]) {
      for (const p of Array.isArray(j?.[key]) ? (j[key] as unknown[]) : []) {
        const n = (p as Record<string, unknown> | null)?.name;
        if (typeof n === "string" && /^[^/]+\/[^/]+$/.test(n)) names.add(n.toLowerCase());
      }
    }
  } catch {
    // not readable: no folder is described, everything is probed
  }
  return names;
}

/**
 * Levels to probe for a skipped folder, from the files next to it (lower case); 0 = not listed:
 * - .git, .hg, .svn, node_modules, bower_components, site-packages: never;
 * - target/ (Cargo, Maven), build/ (Gradle, CMake), obj/ (.NET), _build/ (Mix, rebar), .gradle/ and .terraform/
 *   next to their project file: build output with thousands of files at level 3 (target/debug/deps); two levels.
 * Everything else (vendor/, deps/, .venv/, venv/, the names above without their project file): PROBE_LEVELS.
 */
function probeLevels(name: string, siblings: ReadonlySet<string>): number {
  const has = (...names: string[]) => names.some((n) => siblings.has(n));
  const hasExt = (re: RegExp) => [...siblings].some((n) => re.test(n));
  switch (name) {
    case ".git":
    case ".hg":
    case ".svn":
    case "node_modules":
    case "bower_components":
    case "site-packages":
      return 0;
    case "target":
      return has("cargo.toml", "pom.xml") ? 2 : PROBE_LEVELS;
    case "build":
    case ".gradle":
      return has("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "cmakelists.txt") ? 2 : PROBE_LEVELS;
    case "obj":
      return hasExt(/\.(cs|fs|vb)proj$/) ? 2 : PROBE_LEVELS;
    case "_build":
      return has("mix.exs", "rebar.config") ? 2 : PROBE_LEVELS;
    case ".terraform":
      return hasExt(/\.tf$/) ? 2 : PROBE_LEVELS;
    default:
      return PROBE_LEVELS;
  }
}

/** The scan gives the event loop back at least this often (ms). */
export const YIELD_EVERY_MS = 25;
/** Step budget for exclude globs over one walk (see glob.ts; each step is one character comparison). */
const EXCLUDE_BUDGET = 50_000_000;
/** Exclude globs used from the guidelines; the rest is ignored with a warning. */
const MAX_EXCLUDE = 500;

const WIN = process.platform === "win32";
/** Windows device names (CON, NUL, COM1, LPT1.txt, …): opening them talks to a device, not a file. */
const DEVICE_NAME = /^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;

/** True for a name that must never be opened on this platform (device names; on Windows also names Win32 rewrites). */
export function isUnsafeName(name: string): boolean {
  if (!WIN) return false;
  if (DEVICE_NAME.test(name)) return true;
  // Win32 strips trailing dots and spaces, so "x." would open "x"; ":" is a stream
  return name.endsWith(".") || name.endsWith(" ") || name.includes(":");
}

/**
 * Cooperative pacing for long scans: checks the AbortSignal, the deadline, and yields to the event loop
 * (setImmediate) every YIELD_EVERY_MS, so the daemon keeps serving the panel, MCP and the scheduler.
 */
export class Pacer {
  private last = performance.now();
  timedOut = false;

  constructor(
    private readonly signal?: AbortSignal,
    readonly deadline: number = Number.POSITIVE_INFINITY,
  ) {}

  /** Throws scan.aborted. Returns false (and stays false) once the deadline has passed. */
  async tick(): Promise<boolean> {
    checkAborted(this.signal);
    if (this.timedOut) return false;
    const now = performance.now();
    if (now >= this.deadline) {
      this.timedOut = true;
      return false;
    }
    if (now - this.last >= YIELD_EVERY_MS) {
      await new Promise<void>((r) => setImmediate(r));
      this.last = performance.now();
      checkAborted(this.signal);
    }
    return true;
  }
}

export interface WalkOptions {
  exclude?: string[];
  signal?: AbortSignal;
  maxFiles?: number;
  maxDepth?: number;
  /** Shared pacing (deadline, yielding). Without it the walk makes its own with no deadline. */
  pacer?: Pacer;
  /** Decides whether a file is interesting by name (relative path) before any stat. */
  want(rel: string): boolean;
  /**
   * Names of files that must be read when present (lockfiles, manifests): a skipped link to one is reported, and the
   * probe of a skipped folder returns them.
   */
  important?(rel: string): boolean;
  /** Other files the probe of a skipped folder returns (configuration files rules read, U-19); checked by name. */
  probeWant?(rel: string): boolean;
}

export interface WalkedFile {
  rel: string;
  abs: string;
  size: number;
  mtimeMs: number;
  /** Found by the probe of a skipped folder (name-only search, see probeSkipped). */
  probed?: boolean;
}

export interface WalkResult {
  root: string;
  files: WalkedFile[];
  /** Relative folder paths that hold a .gitignore. */
  gitignores: string[];
  warnings: ScanWarning[];
  visited: number;
  /** True when the deadline stopped the walk. */
  timedOut: boolean;
  /** Relative paths of every folder whose listing was read (walked or probed; the root is ""). */
  dirs: Set<string>;
}

const WALK_CONCURRENCY = 16;

const samePath = (a: string, b: string) => (process.platform === "win32" || process.platform === "darwin" ? a.toLowerCase() === b.toLowerCase() : a === b);

function isInside(child: string, root: string): boolean {
  if (samePath(child, root)) return true;
  const rel = relative(root, child);
  return !!rel && !rel.startsWith("..") && !isAbsolute(rel);
}

export function checkAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new CzujkaError("scan.aborted", 499);
}

/**
 * Resolves and validates a scan root. Network and device paths (UNC, \\?\, \\.\, device names, streams) are
 * refused with path.not_local before the file system is touched (S-13), and again after realpath (a drive
 * letter mapped to a share resolves to a UNC path). Throws path.not_local, scan.path_missing or scan.path_refused.
 */
export async function resolveRoot(root: string): Promise<string> {
  if (typeof root !== "string" || !root.trim() || root.includes("\0")) throw new CzujkaError("scan.path_missing", 404, { path: String(root ?? "") });
  // the raw string first: resolve() must not even see a \\host\share path
  if (/^[\\/]{2}/.test(root)) assertLocalPath(root);
  const abs = resolve(root);
  let real: string;
  try {
    real = resolveLocalPath(abs);
  } catch (e) {
    if (e instanceof CzujkaError && e.code === "path.not_found") throw new CzujkaError("scan.path_missing", 404, { path: root });
    throw e;
  }
  let st;
  try {
    st = await stat(real);
  } catch {
    throw new CzujkaError("scan.path_missing", 404, { path: root });
  }
  if (!st.isDirectory()) throw new CzujkaError("scan.path_missing", 404, { path: root, reason: "not_a_folder" });
  if (parse(real).root === real || samePath(real.replace(/[\\/]+$/, ""), parse(real).root.replace(/[\\/]+$/, ""))) {
    throw new CzujkaError("scan.path_refused", 400, { path: real, reason: "drive_root" });
  }
  let home = homedir();
  try {
    home = realpathSync(home);
  } catch {
    // keep the plain value
  }
  // the home folder as a whole, and anything above it (e.g. C:\Users), is refused
  if (home && isInside(home, real)) throw new CzujkaError("scan.path_refused", 400, { path: real, reason: "home_folder" });
  return real;
}

/** Walks the tree. Files for which want(rel) is true are returned with their size. */
export async function walk(root: string, opts: WalkOptions): Promise<WalkResult> {
  const maxFiles = opts.maxFiles ?? LIMITS.maxScanFiles;
  const maxDepth = opts.maxDepth ?? LIMITS.maxScanDepth;
  const pacer = opts.pacer ?? new Pacer(opts.signal);
  const warnings: ScanWarning[] = [];
  let globs: GlobMatcher[] = [];
  (opts.exclude ?? []).forEach((p, i) => {
    if (i >= MAX_EXCLUDE) {
      if (i === MAX_EXCLUDE) warnings.push({ code: "exclude.invalid", detail: `${i}:too_many` });
      return;
    }
    const g = compileGlob(p);
    if (g) globs.push(g);
    else if (typeof p === "string" && p.trim()) warnings.push({ code: "exclude.invalid", detail: String(i) });
  });
  const budget: MatchBudget = { left: EXCLUDE_BUDGET };
  /** Exclude test; past its budget the excludes are dropped (the scan reads more, never less). */
  const excluded = (rel: string): boolean => {
    if (!globs.length) return false;
    try {
      return matchesAny(rel, globs, budget);
    } catch (e) {
      if (!(e instanceof GlobBudgetError)) throw e;
      warnings.push({ code: "exclude.too_complex" });
      globs = [];
      return false;
    }
  };
  const files: WalkedFile[] = [];
  const gitignores: string[] = [];
  const dirs = new Set<string>();
  let visited = 0;
  let depthWarned = false;
  let capped = false;
  type Dir = { abs: string; rel: string; depth: number };
  const processDir = async (dir: Dir, next: Dir[]) => {
    if (capped) return;
    if (!(await pacer.tick())) {
      capped = true;
      return;
    }
    let entries;
    try {
      entries = await readdir(dir.abs, { withFileTypes: true });
      dirs.add(dir.rel);
    } catch (e) {
      warnings.push({ code: "scan.dir_unreadable", file: dir.rel || ".", detail: (e as NodeJS.ErrnoException)?.code ?? "error" });
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const subdirs: Dir[] = [];
    const probes: Array<Dir & { levels: number; lock?: { name: "composer.lock" | "mix.lock"; abs: string; segs: number } }> = [];
    let siblings: Set<string> | null = null;
    for (const ent of entries) {
      if (capped) return;
      if (!(await pacer.tick())) {
        capped = true;
        return;
      }
      if (++visited > maxFiles) {
        warnings.push({ code: "scan.limit_files", detail: String(maxFiles) });
        capped = true;
        return;
      }
      const rel = dir.rel ? `${dir.rel}/${ent.name}` : ent.name;
      // symbolic links and junctions (reported as links on Windows) are never followed; a link standing where a
      // lockfile or manifest should be is reported, because the package manager would read through it
      if (ent.isSymbolicLink()) {
        // never followed; said out loud, because CI on Linux follows a committed link to a folder (U-19)
        warnings.push({ code: opts.important?.(rel) ? "manifest.link_skipped" : "scan.reparse_point", file: rel });
        continue;
      }
      if (isUnsafeName(ent.name)) {
        warnings.push({ code: "file.device_name", file: rel });
        continue;
      }
      if (ent.isDirectory()) {
        // extra checkouts made by agent tools: probed like .worktrees/, where real checkouts (holding .git) are passed
        const agentWorktrees = ent.name === "worktrees" && /(^|\/)\.(claude|codex|cursor)$/.test(dir.rel);
        if (SKIP_DIRS.has(ent.name) || agentWorktrees) {
          if (excluded(rel + "/")) continue;
          siblings ??= new Set(entries.filter((e) => e.isFile()).map((e) => e.name.toLowerCase()));
          const levels = agentWorktrees ? PROBE_LEVELS : probeLevels(ent.name, siblings);
          if (levels === 0) continue;
          // the lockfile that describes the package folders of vendor/ (Composer) or deps/ (Mix)
          const lockName: "composer.lock" | "mix.lock" | null = ent.name === "vendor" ? "composer.lock" : ent.name === "deps" ? "mix.lock" : null;
          const lockEnt = lockName ? entries.find((e) => e.isFile() && e.name.toLowerCase() === lockName) : undefined;
          const lock = lockName && lockEnt ? { name: lockName, abs: join(dir.abs, lockEnt.name), segs: lockName === "composer.lock" ? 2 : 1 } : undefined;
          probes.push({ abs: join(dir.abs, ent.name), rel, depth: dir.depth + 1, levels, lock });
          continue;
        }
        if (excluded(rel + "/")) continue;
        if (dir.depth + 1 > maxDepth) {
          if (!depthWarned) warnings.push({ code: "scan.limit_depth", file: rel, detail: String(maxDepth) });
          depthWarned = true;
          continue;
        }
        subdirs.push({ abs: join(dir.abs, ent.name), rel, depth: dir.depth + 1 });
        continue;
      }
      if (!ent.isFile()) continue;
      if (excluded(rel)) continue;
      if (ent.name === ".gitignore") gitignores.push(dir.rel);
      if (!opts.want(rel)) continue;
      const abs = join(dir.abs, ent.name);
      try {
        const st = await lstat(abs);
        if (!st.isFile()) {
          if (st.isSymbolicLink() && opts.important?.(rel)) warnings.push({ code: "manifest.link_skipped", file: rel });
          continue;
        }
        files.push({ rel, abs, size: st.size, mtimeMs: st.mtimeMs });
      } catch {
        warnings.push({ code: opts.important?.(rel) ? "manifest.unreadable" : "file.unreadable", file: rel });
      }
    }
    for (const s of subdirs) if (await safeSubdir(s)) next.push(s);
    for (const p of probes) {
      if (capped) return;
      if (!(await safeSubdir(p))) continue;
      await probeSkipped(p, p.levels, p.lock ? await readManaged(p.lock) : undefined);
    }
  };

  /** Package folders named by the lockfile next to vendor/ or deps/; undefined when it cannot be read. */
  const readManaged = async (lock: { name: "composer.lock" | "mix.lock"; abs: string; segs: number }): Promise<Managed | undefined> => {
    try {
      const st = await lstat(lock.abs);
      if (!st.isFile() || st.size > MAX_MANAGED_LOCK_BYTES) return undefined;
      const names = managedNames(lock.name, await readFile(lock.abs, "utf8"));
      return names.size ? { segs: lock.segs, names } : undefined;
    } catch {
      return undefined;
    }
  };

  /**
   * Second guard against reparse points the dirent did not flag (junctions, mount points, cloud placeholders): the
   * folder must not be a link and its real path must be exactly where the walk expects it. realpath runs only on a
   * folder lstat says is not a link, so a link to a share is never followed (S-13).
   */
  const safeSubdir = async (s: Dir): Promise<boolean> => {
    try {
      const lst = await lstat(s.abs);
      if (lst.isSymbolicLink() || !lst.isDirectory()) {
        warnings.push({ code: "scan.reparse_point", file: s.rel });
        return false;
      }
      const real = await realpath(s.abs);
      if (!isInside(real, root)) {
        warnings.push({ code: "scan.outside_root", file: s.rel });
        return false;
      }
      if (!samePath(real, s.abs)) {
        warnings.push({ code: "scan.reparse_point", file: s.rel });
        return false;
      }
      return true;
    } catch {
      warnings.push({ code: "scan.dir_unreadable", file: s.rel, detail: "realpath" });
      return false;
    }
  };

  /**
   * Name-only probe of a skipped folder (N-02 b, T-05): lists up to `levels` levels and PROBE_MAX_ENTRIES entries,
   * reads no content, and returns every lockfile or manifest it sees (opts.important) and the configuration files
   * rules read (opts.probeWant, U-19) as files of the scan: those are dependencies someone installs. Folders in
   * ALWAYS_SKIP_DIRS inside it are not entered; other skipped names are (no folder name hides a lockfile). A folder
   * holding a .git entry is a separate checkout (a git worktree, a submodule, a clone): not listed, reported as
   * scan.nested_repo (U-08). A package folder the lockfile next to the skipped folder names (managed) is not
   * listed. Past the entry limit the folder is reported as not probed (scan.skipped_dir_not_probed, the scan is
   * incomplete). Deeper levels are not listed: see probeLevels.
   */
  const probeSkipped = async (start: Dir, levels: number, managed?: Managed) => {
    let seen = 0;
    let level: Dir[] = [start];
    for (let depth = 1; depth <= levels && level.length; depth++) {
      const deeper: Dir[] = [];
      for (const d of level) {
        if (capped || !(await pacer.tick())) {
          capped = true;
          return;
        }
        if (managed && d !== start) {
          const sub = d.rel.slice(start.rel.length + 1);
          if (sub.split("/").length === managed.segs && managed.names.has(sub.toLowerCase())) continue;
        }
        let entries;
        try {
          entries = await readdir(d.abs, { withFileTypes: true });
          dirs.add(d.rel);
        } catch (e) {
          warnings.push({ code: "scan.dir_unreadable", file: d.rel, detail: (e as NodeJS.ErrnoException)?.code ?? "error" });
          continue;
        }
        // a separate checkout (submodule, worktree, clone): a repository of its own, not read, but never silently
        if (entries.some((e) => e.name === ".git")) {
          warnings.push({ code: "scan.nested_repo", file: d.rel });
          continue;
        }
        if (seen + entries.length > PROBE_MAX_ENTRIES) {
          warnings.push({ code: "scan.skipped_dir_not_probed", file: start.rel, detail: `entries:${PROBE_MAX_ENTRIES}` });
          return;
        }
        seen += entries.length;
        visited += entries.length;
        if (visited > maxFiles) {
          warnings.push({ code: "scan.limit_files", detail: String(maxFiles) });
          capped = true;
          return;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        // a crate copied by `cargo vendor` (marked by .cargo-checksum.json): cargo builds it from the root Cargo.lock,
        // its own Cargo.toml and Cargo.lock are not a separate project
        const vendoredCrate = entries.some((e) => e.name === ".cargo-checksum.json" && e.isFile());
        for (const ent of entries) {
          const rel = `${d.rel}/${ent.name}`;
          if (vendoredCrate && /^cargo\.(toml|lock)$/i.test(ent.name)) continue;
          // links inside skipped folders are installer artifacts (venv/bin/python, lib64): only a linked lockfile counts
          if (ent.isSymbolicLink()) {
            if (opts.important?.(rel)) warnings.push({ code: "manifest.link_skipped", file: rel });
            continue;
          }
          if (isUnsafeName(ent.name)) {
            warnings.push({ code: "file.device_name", file: rel });
            continue;
          }
          if (ent.isDirectory()) {
            if (depth < levels && !ALWAYS_SKIP_DIRS.has(ent.name)) deeper.push({ abs: join(d.abs, ent.name), rel, depth: d.depth + 1 });
            continue;
          }
          if (!ent.isFile() || !(opts.important?.(rel) || opts.probeWant?.(rel)) || excluded(rel)) continue;
          const abs = join(d.abs, ent.name);
          try {
            const st = await lstat(abs);
            if (!st.isFile()) {
              if (st.isSymbolicLink()) warnings.push({ code: "manifest.link_skipped", file: rel });
              continue;
            }
            files.push({ rel, abs, size: st.size, mtimeMs: st.mtimeMs, probed: true });
          } catch {
            warnings.push({ code: "manifest.unreadable", file: rel });
          }
        }
      }
      level = [];
      for (const s of deeper) if (await safeSubdir(s)) level.push(s);
    }
  };
  // breadth-first, one level at a time, a few folders in parallel
  let level: Dir[] = [{ abs: root, rel: "", depth: 0 }];
  while (level.length && !capped) {
    const next: Dir[] = [];
    let i = 0;
    const worker = async () => {
      while (i < level.length && !capped) await processDir(level[i++]!, next);
    };
    await Promise.all(Array.from({ length: Math.min(WALK_CONCURRENCY, level.length) }, worker));
    level = next;
  }
  if (pacer.timedOut) warnings.push({ code: "scan.timeout", detail: "walk" });
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { root, files, gitignores, warnings, visited, timedOut: pacer.timedOut, dirs };
}

/**
 * Absolute path of a project path that stays inside the root and has no link, junction or device name in any
 * component; null otherwise. lstat runs from the leaf up, realpath only after every component is known not to be a
 * link (S-13).
 */
function safeLocal(root: string, relPath: string): string | null {
  if (typeof relPath !== "string" || relPath.includes("\0") || isAbsolute(relPath) || /^[\\/]{2}/.test(relPath)) return null;
  // "." is the root itself (a workspace glob may start there), not a name Win32 rewrites
  if (relPath.split(/[\\/]/).some((seg) => seg !== "." && isUnsafeName(seg))) return null;
  const abs = resolve(root, relPath);
  if (!isInside(abs, root)) return null;
  let cur = abs;
  while (!samePath(cur, root)) {
    if (lstatSync(cur).isSymbolicLink()) return null;
    const up = dirname(cur);
    if (up === cur) return null;
    cur = up;
  }
  const real = realpathSync(abs);
  return isInside(real, root) && samePath(real, abs) ? real : null;
}

/**
 * Synchronous lister for a project folder (manifests pointing into a skipped folder, scan.ts resolveRefs): names of
 * its subfolders and files, links and device names left out. Same guards as makeReader. Null when it cannot be listed.
 */
export function makeDirLister(root: string): (relDir: string) => { dirs: string[]; files: string[] } | null {
  return (relDir: string) => {
    try {
      const real = safeLocal(root, relDir || ".");
      if (real === null) return null;
      const dirs: string[] = [];
      const files: string[] = [];
      for (const e of readdirSync(real, { withFileTypes: true })) {
        if (e.isSymbolicLink() || isUnsafeName(e.name)) continue;
        if (e.isDirectory()) dirs.push(e.name);
        else if (e.isFile()) files.push(e.name);
      }
      return { dirs: dirs.sort(), files: files.sort() };
    } catch {
      return null;
    }
  };
}

/**
 * Synchronous reader for one more project file (parsers following -r includes, local parent poms,
 * Directory.Packages.props). Stays inside the root, refuses links, device names and big files.
 */
export function makeReader(root: string, maxBytes: number, onRead?: (rel: string) => void): (relPath: string) => string | null {
  return (relPath: string) => {
    if (typeof relPath !== "string" || !relPath) return null;
    try {
      // every component below the root must be a real folder or file, not a link
      const real = safeLocal(root, relPath);
      if (real === null) return null;
      const st = statSync(real);
      if (!st.isFile() || st.size > maxBytes) return null;
      onRead?.(relPath.replace(/\\/g, "/"));
      return readFileSync(real, "utf8");
    } catch {
      return null;
    }
  };
}
