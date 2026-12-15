// Safe, read-only folder walk: realpath of the root, never leaves it, follows a symbolic link or junction only to a
// place inside the root (once, cycle-safe, U-19), never opens device names, skips build and dependency folders,
// honours limits, the AbortSignal and a deadline, and gives the event loop back every few milliseconds.

import { lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { LIMITS } from "../core/config.ts";
import { assertLocalPath, readVerifiedFile, resolveLocalPath } from "../core/localpath.ts";
import { CzujkaError, type ScanWarning } from "../core/types.ts";
import { compileGlob, GlobBudgetError, matchesAny, type GlobMatcher, type MatchBudget } from "./glob.ts";
import { NestedRepos, type NestedRepoKind } from "./nested-repo.ts";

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
 * composer.lock, deps/<name> listed in mix.lock) is not listed, because the lockfile describes it. Round 5: folders
 * where people keep code (DEEP_PROBE_DIRS) are listed deeper for lockfiles and manifests (PROBE_DEEP_LEVELS, a cut is
 * scan.probe_shallow, informational); node_modules and bower_components get a look at their own level only
 * (PEEK_DIRS). Not listed at all: version-control data (.git, .hg, .svn; another system than git is reported as
 * scan.nested_vcs, informational), site-packages, the package folders inside node_modules and bower_components, and a
 * linked worktree of the scanned repository (a folder inside a skipped folder whose .git file and git's back link tie
 * it to this repository's .git/worktrees/, or any linked worktree in an agent checkout folder), reported as
 * scan.nested_repo "worktree" (informational). Other nested repositories are read (U-08, nested-repo.ts): a submodule
 * (.gitmodules, .git/modules/) by the name-only probe, a foreign repository copied in by the deeper probe, both for
 * lockfiles and manifests only, with scan.nested_repo "submodule" or "vendored". A manifest that points into a
 * skipped folder (workspaces, members, -r, local path, go.work use, Gradle include, Composer path repositories) is
 * read there by the scan (scan.ts resolveRefs).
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
/**
 * Deeper probe (round 5): folders where people put code of their own (vendor/, deps/, and build/, target/ … without
 * their project file next to them) are listed past PROBE_LEVELS down to this level, with another PROBE_MAX_ENTRIES
 * entries. When that runs out, or folders remain below the last level, the scan says so with the informational
 * scan.probe_shallow (detail "depth:<last level listed in full>"): the first PROBE_LEVELS levels stay the guarantee
 * (scan.skipped_dir_not_probed, incomplete), what is below them is a best effort that is never silent.
 */
export const PROBE_DEEP_LEVELS = 8;
/** Skipped folders that get the deeper probe (only with PROBE_LEVELS levels, i.e. not build output next to its project file). */
const DEEP_PROBE_DIRS: ReadonlySet<string> = new Set(["vendor", "deps", "build", "target", "obj", "_build", ".gradle", ".terraform", ".worktrees"]);
/**
 * Folders only an installer writes, whose own level is still listed by name (round 5): a lockfile or manifest put
 * straight into node_modules/ or bower_components/ is read, nothing below is entered. site-packages is not listed:
 * wheels drop stray top-level files there (README, requirements.txt) that are not a project.
 */
const PEEK_DIRS: ReadonlySet<string> = new Set(["node_modules", "bower_components"]);
/** Version-control data of another system (Mercurial, Subversion) reported by scan.nested_vcs, and how many notes at most. */
const OTHER_VCS: Readonly<Record<string, string>> = { ".hg": "hg", ".svn": "svn" };
const MAX_VCS_NOTES = 50;
/** Most links to folders followed in one walk (U-19); past it a link is reported as not followed (incomplete). */
export const MAX_FOLLOWED_LINKS = 64;
/**
 * Most nested repositories (submodules, foreign repositories in vendor/ …) probed in one walk (U-08), each with its
 * own PROBE_MAX_ENTRIES budget; past it scan.skipped_dir_not_probed "repos:<n>" (incomplete).
 */
export const MAX_NESTED_REPO_PROBES = 32;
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
    // a folder reached twice (a followed link and its own place, or a link cycle) is walked once
    const key = process.platform === "win32" || process.platform === "darwin" ? dir.abs.toLowerCase() : dir.abs;
    if (walked.has(key)) return;
    walked.add(key);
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
    const probes: Array<Dir & { levels: number; deep: boolean; goVendor: boolean; lock?: { name: "composer.lock" | "mix.lock"; abs: string; segs: number } }> = [];
    const peeks: Dir[] = [];
    // another version-control system in a git project, or nested deeper (round 5): its data is not read, said out loud
    noteOtherVcs(dir.rel, entries);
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
      // symbolic links and junctions (reported as links on Windows): CI on Linux and the package manager read through
      // them, so one that stays inside the root is followed once, one that leaves it is said out loud (U-19)
      if (ent.isSymbolicLink()) {
        await followLink({ abs: join(dir.abs, ent.name), rel, depth: dir.depth + 1 }, ent.name, next);
        continue;
      }
      if (isUnsafeName(ent.name)) {
        // a folder, or a file the scan would read, that cannot be opened by its name: the scan is incomplete (U-19)
        if (ent.isDirectory() || opts.want(rel)) warnings.push({ code: "file.device_name", file: rel });
        continue;
      }
      if (ent.isDirectory()) {
        // extra checkouts made by agent tools: probed like .worktrees/, where real checkouts (holding .git) are passed
        const agentWorktrees = ent.name === "worktrees" && /(^|\/)\.(claude|codex|cursor)$/.test(dir.rel);
        if (SKIP_DIRS.has(ent.name) || agentWorktrees) {
          if (excluded(rel + "/")) continue;
          siblings ??= new Set(entries.filter((e) => e.isFile()).map((e) => e.name.toLowerCase()));
          const levels = agentWorktrees ? PROBE_LEVELS : probeLevels(ent.name, siblings);
          if (levels === 0) {
            if (PEEK_DIRS.has(ent.name)) peeks.push({ abs: join(dir.abs, ent.name), rel, depth: dir.depth + 1 });
            continue;
          }
          // the lockfile that describes the package folders of vendor/ (Composer) or deps/ (Mix)
          const lockName: "composer.lock" | "mix.lock" | null = ent.name === "vendor" ? "composer.lock" : ent.name === "deps" ? "mix.lock" : null;
          const lockEnt = lockName ? entries.find((e) => e.isFile() && e.name.toLowerCase() === lockName) : undefined;
          const lock = lockName && lockEnt ? { name: lockName, abs: join(dir.abs, lockEnt.name), segs: lockName === "composer.lock" ? 2 : 1 } : undefined;
          const deep = levels === PROBE_LEVELS && (agentWorktrees || DEEP_PROBE_DIRS.has(ent.name));
          probes.push({ abs: join(dir.abs, ent.name), rel, depth: dir.depth + 1, levels, deep, goVendor: ent.name === "vendor" && siblings.has("go.mod"), lock });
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
      await probeSkipped(p, p.levels, p.lock ? await readManaged(p.lock) : undefined, p.deep, p.goVendor);
    }
    for (const p of peeks) {
      if (capped) return;
      if (await safeSubdir(p)) await peekInstallerDir(p);
    }
  };

  /** Real paths of the folders walked (lower case on Windows and macOS): a link cycle ends there. */
  const walked = new Set<string>();
  let followed = 0;
  /**
   * A symbolic link or junction met by the walk (U-19). Its target is read with resolveLocalPath, which checks each
   * hop before following it, so a link to a share is never touched (S-13). Inside the root: a folder is walked at its
   * real path (once, MAX_FOLLOWED_LINKS at most, depth from that path, scan.link_followed), a file the scan wants is
   * read under the link's name (the package manager reads it there). Leaving the root or the local disks:
   * scan.link_outside (incomplete) for a folder or a wanted file, manifest.link_skipped for a lockfile or manifest.
   * Not followed, informational (scan.reparse_point): a link with the name of a folder the walk skips (node_modules,
   * .venv …), a target that does not exist, the root itself, a target in a skipped or excluded folder.
   */
  const followLink = async (link: Dir, name: string, next: Dir[]) => {
    const important = !!opts.important?.(link.rel);
    if (excluded(link.rel) || excluded(link.rel + "/")) return;
    if (SKIP_DIRS.has(name)) {
      warnings.push({ code: important ? "manifest.link_skipped" : "scan.reparse_point", file: link.rel });
      return;
    }
    let real: string;
    try {
      real = resolveLocalPath(link.abs);
    } catch (e) {
      const missing = e instanceof CzujkaError && e.code === "path.not_found";
      if (important) warnings.push({ code: "manifest.link_skipped", file: link.rel, detail: missing ? "missing" : "not_local" });
      else if (missing) warnings.push({ code: "scan.reparse_point", file: link.rel, detail: "missing" });
      else warnings.push({ code: "scan.link_outside", file: link.rel, detail: "not_local" });
      return;
    }
    let st;
    try {
      st = await stat(real);
    } catch {
      warnings.push({ code: important ? "manifest.link_skipped" : "scan.reparse_point", file: link.rel, detail: "missing" });
      return;
    }
    const inside = isInside(real, root);
    const realRel = inside ? relative(root, real).split(sep).join("/") : "";
    if (st.isFile()) {
      const wanted = important || opts.want(link.rel);
      if (!inside) {
        if (wanted) warnings.push({ code: important ? "manifest.link_skipped" : "scan.link_outside", file: link.rel, detail: "outside" });
        else warnings.push({ code: "scan.reparse_point", file: link.rel });
        return;
      }
      if (!wanted || excluded(realRel)) return;
      files.push({ rel: link.rel, abs: real, size: st.size, mtimeMs: st.mtimeMs });
      warnings.push({ code: "scan.link_followed", file: link.rel, detail: realRel });
      return;
    }
    if (!st.isDirectory()) return;
    if (!inside) {
      warnings.push({ code: "scan.link_outside", file: link.rel, detail: "outside" });
      return;
    }
    const segs = realRel ? realRel.split("/") : [];
    // the root itself (a cycle), or a place the walk leaves out on purpose: nothing more to read through the link
    if (!segs.length || segs.some((s) => SKIP_DIRS.has(s)) || excluded(realRel + "/")) {
      warnings.push({ code: "scan.reparse_point", file: link.rel, detail: segs.length ? "skipped" : "cycle" });
      // V-07: a link from a folder the walk reads into a skipped one (src -> node_modules/x, -> dist/...) is read by
      // the build tools: its dependency files are found like those of a skipped folder (name-only probe, under the
      // link's name), never left out in silence
      if (segs.length && !excluded(realRel + "/") && ++followed <= MAX_FOLLOWED_LINKS) await probeSkipped({ abs: real, rel: link.rel, depth: segs.length }, PROBE_LEVELS);
      return;
    }
    if (segs.length > maxDepth) {
      if (!depthWarned) warnings.push({ code: "scan.limit_depth", file: link.rel, detail: String(maxDepth) });
      depthWarned = true;
      return;
    }
    if (++followed > MAX_FOLLOWED_LINKS) {
      warnings.push({ code: "scan.link_not_followed", file: link.rel, detail: `limit:${MAX_FOLLOWED_LINKS}` });
      return;
    }
    warnings.push({ code: "scan.link_followed", file: link.rel, detail: realRel });
    next.push({ abs: real, rel: realRel, depth: segs.length });
  };

  /** Folders already reported by scan.nested_vcs: one note covers everything below (old Subversion has .svn in every folder). */
  const vcsNoted: string[] = [];
  /** scan.nested_vcs for a .hg or .svn folder in `rel` (not the root unless the root also holds .git). */
  const noteOtherVcs = (rel: string, entries: readonly { name: string; isDirectory(): boolean }[]) => {
    if (vcsNoted.length >= MAX_VCS_NOTES) return;
    if (vcsNoted.some((d) => d === "" || rel === d || rel.startsWith(`${d}/`))) return;
    const found = entries.filter((e) => e.isDirectory() && OTHER_VCS[e.name]).map((e) => OTHER_VCS[e.name]!);
    if (!found.length || (rel === "" && !entries.some((e) => e.name === ".git"))) return;
    vcsNoted.push(rel);
    warnings.push({ code: "scan.nested_vcs", file: rel || ".", detail: found.join(",") });
  };

  /**
   * Name-only look at the own level of an installer folder (PEEK_DIRS, round 5): a lockfile or manifest put straight
   * into node_modules/ is returned like a probed file; the package folders below are never entered.
   */
  const peekInstallerDir = async (d: Dir) => {
    if (!(await pacer.tick())) {
      capped = true;
      return;
    }
    let entries;
    try {
      entries = await readdir(d.abs, { withFileTypes: true });
    } catch (e) {
      warnings.push({ code: "scan.dir_unreadable", file: d.rel, detail: (e as NodeJS.ErrnoException)?.code ?? "error" });
      return;
    }
    for (const ent of entries) {
      if (ent.isDirectory()) continue;
      const rel = `${d.rel}/${ent.name}`;
      if (!opts.important?.(rel)) continue;
      if (ent.isSymbolicLink()) {
        warnings.push({ code: "manifest.link_skipped", file: rel });
        continue;
      }
      if (!ent.isFile() || isUnsafeName(ent.name) || excluded(rel)) continue;
      if (++visited > maxFiles) {
        warnings.push({ code: "scan.limit_files", detail: String(maxFiles) });
        capped = true;
        return;
      }
      const abs = join(d.abs, ent.name);
      try {
        const st = await lstat(abs);
        if (st.isFile()) files.push({ rel, abs, size: st.size, mtimeMs: st.mtimeMs, probed: true });
      } catch {
        warnings.push({ code: "manifest.unreadable", file: rel });
      }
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
        // a mount point or a reparse point the dirent did not flag, leading out of the root (U-19)
        warnings.push({ code: "scan.link_outside", file: s.rel, detail: "outside" });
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
   * holding a .git entry is a repository of its own (U-08), reported as scan.nested_repo with its kind: a worktree of
   * this repository is not listed; a submodule and a foreign repository are probed after this folder (`nestedStart`:
   * lockfiles and manifests only, own budget, at most MAX_NESTED_REPO_PROBES per walk), a submodule to `levels`, a
   * foreign one with the deeper probe. A package folder the lockfile next to the skipped folder names (managed) is not
   * listed. Past the entry limit the folder is reported as not probed (scan.skipped_dir_not_probed, the scan is
   * incomplete). Below `levels`, folders of DEEP_PROBE_DIRS (`deepAllowed`, not a `go mod vendor` folder) are listed
   * for lockfiles and manifests only, down to PROBE_DEEP_LEVELS with their own entry budget; where that stops short,
   * scan.probe_shallow says so (informational). Other folders are listed to `levels` only: see probeLevels.
   * node_modules/ and bower_components/ met on the way get the name-only look of peekInstallerDir.
   */
  const probeSkipped = async (start: Dir, levels: number, managed?: Managed, deepAllowed = false, goVendor = false, nestedStart = false) => {
    /** Nested repositories met by this probe, probed after it with budgets of their own. */
    const nested: Array<{ dir: Dir; kind: NestedRepoKind }> = [];
    let seen = 0;
    /** Entries listed below `levels` (the deeper probe, PROBE_DEEP_LEVELS). */
    let deepSeen = 0;
    let deep = deepAllowed;
    let maxDepth = deep ? PROBE_DEEP_LEVELS : levels;
    /** True when the last level listed held folders that were not entered. */
    let cut = false;
    const peeks: Dir[] = [];
    let level: Dir[] = [start];
    for (let depth = 1; depth <= maxDepth && level.length; depth++) {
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
        // a repository of its own (U-08): a worktree of this repository is not read; a submodule or a foreign
        // repository copied in has its lockfiles and manifests probed after this folder (probeNested); never silently
        if (!(nestedStart && d === start) && entries.some((e) => e.name === ".git")) {
          const kind = await nestedRepos.classify(d.abs, d.rel);
          warnings.push({ code: "scan.nested_repo", file: d.rel, detail: kind });
          if (kind !== "worktree") nested.push({ dir: d, kind });
          continue;
        }
        noteOtherVcs(d.rel, entries);
        // `go mod vendor` (vendor/modules.txt next to go.mod): go.mod describes it, the deeper probe adds nothing
        if (depth === 1 && goVendor && entries.some((e) => e.name === "modules.txt" && e.isFile())) {
          deep = false;
          maxDepth = levels;
        }
        if (depth > levels) {
          if (deepSeen + entries.length > PROBE_MAX_ENTRIES) {
            // best effort below PROBE_LEVELS: stop listing, say how deep the folder was listed in full
            warnings.push({ code: "scan.probe_shallow", file: start.rel, detail: `depth:${depth - 1}` });
            deep = false;
            level = [];
            deeper.length = 0;
            break;
          }
          deepSeen += entries.length;
        } else if (seen + entries.length > PROBE_MAX_ENTRIES) {
          warnings.push({ code: "scan.skipped_dir_not_probed", file: start.rel, detail: `entries:${PROBE_MAX_ENTRIES}` });
          return;
        } else seen += entries.length;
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
            // the probe reads only lockfiles, manifests and rule files, and enters folders: others are not missed
            if (ent.isDirectory() || opts.important?.(rel) || opts.probeWant?.(rel)) warnings.push({ code: "file.device_name", file: rel });
            continue;
          }
          if (ent.isDirectory()) {
            if (PEEK_DIRS.has(ent.name)) peeks.push({ abs: join(d.abs, ent.name), rel, depth: d.depth + 1 });
            else if (ALWAYS_SKIP_DIRS.has(ent.name)) continue;
            else if (depth < maxDepth) deeper.push({ abs: join(d.abs, ent.name), rel, depth: d.depth + 1 });
            else cut = true;
            continue;
          }
          // below PROBE_LEVELS only lockfiles and manifests: the deeper probe looks for projects, not for config files;
          // a nested repository (submodule, vendored) is probed for lockfiles and manifests only, at every level
          if (!ent.isFile() || !(opts.important?.(rel) || (depth <= levels && !nestedStart && opts.probeWant?.(rel))) || excluded(rel)) continue;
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
    if (deep && cut) warnings.push({ code: "scan.probe_shallow", file: start.rel, detail: `depth:${maxDepth}` });
    for (const p of peeks) {
      if (capped) return;
      if (await safeSubdir(p)) await peekInstallerDir(p);
    }
    for (const n of nested) {
      if (capped) return;
      if (++nestedProbes > MAX_NESTED_REPO_PROBES) {
        // past the limit a nested repository is not looked into: the scan is incomplete, never silently short
        warnings.push({ code: "scan.skipped_dir_not_probed", file: n.dir.rel, detail: `repos:${MAX_NESTED_REPO_PROBES}` });
        continue;
      }
      // U-08: a submodule gets the name-only probe of a skipped folder, a foreign repository the deeper one
      await probeSkipped(n.dir, PROBE_LEVELS, undefined, n.kind === "vendored", false, true);
    }
  };
  const nestedRepos = new NestedRepos();
  let nestedProbes = 0;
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
export function makeReader(root: string, maxBytes: number, onRead?: (rel: string, bytes: Uint8Array) => void): (relPath: string) => string | null {
  return (relPath: string) => {
    if (typeof relPath !== "string" || !relPath) return null;
    try {
      // every component below the root must be a real folder or file, not a link
      const real = safeLocal(root, relPath);
      if (real === null) return null;
      const st = statSync(real);
      if (!st.isFile() || st.size > maxBytes) return null;
      // S-13: from a handle whose real path is the checked one (a folder swapped for a link in between is refused);
      // U-06: the fingerprint is taken of exactly these bytes
      const bytes = readVerifiedFile(real, maxBytes);
      onRead?.(relPath.replace(/\\/g, "/"), bytes);
      return Buffer.from(bytes).toString("utf8");
    } catch {
      return null;
    }
  };
}

/**
 * U-06: content fingerprint of a file, "<size>:<SHA-256 in hex>": tells the engine that the bytes changed since the
 * scan, which a time set back does not hide. V-10: a cryptographic digest, so no file can be made to match the one
 * the scan read (a 64-bit wyhash could be). A fingerprint stored by an older version never matches: the project is
 * stale once, until the next scan.
 */
export function fingerprint(bytes: Uint8Array): string {
  return `${bytes.length}:${new Bun.CryptoHasher("sha256").update(bytes).digest("hex")}`;
}
