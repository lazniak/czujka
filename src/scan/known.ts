// Known names of dependency lists (N-02 c, security review 2). Silence never means "clean": a file that looks like a
// list of dependencies is either read by a parser or reported with a warning that marks the scan incomplete.
//
// Names are compared in lower case on every system (N-02 a): npm, cargo and the other package managers open
// "package-lock.json" as "Package-Lock.json" on NTFS and APFS, and a repository cloned on Linux may be used on
// Windows. A false match costs nothing.

import { normalizeName } from "../core/ecosystems.ts";
import type { Component, ScanWarning } from "../core/types.ts";
import { parseToml } from "./formats/toml.ts";
import { parseYaml } from "./formats/yaml.ts";
import { basename, dirname, joinRel, recordOf } from "./parsers/common.ts";
import { findParser, lockSourcedGems, parsePep508, swiftUrlName } from "./parsers/index.ts";

export type DependencyFileSupport = "parsed" | "unsupported" | "conditional";

export interface DependencyFileInfo {
  /** File name in lower case. Patterns ("requirements*.txt", "*.csproj") are listed under one example name. */
  name: string;
  ecosystem: string;
  /**
   * parsed: a parser reads it (findParser). unsupported: never read, always a warning. conditional: a warning unless
   * a file next to it that was read carries its whole dependency list (coveredBy, rule below).
   */
  support: DependencyFileSupport;
  /** Warning code when the file is not read (both codes are in INCOMPLETE_WARNING_CODES). */
  code?: "lockfile.unsupported" | "manifest.unsupported";
  /** conditional: lower-case names of the lockfiles in the same folder that can cover the file (see coveredIn). */
  coveredBy?: readonly string[];
}

/**
 * Python lockfiles that resolve a setup.py, setup.cfg or dynamic pyproject.toml project (uv and PDM build it, Pipenv
 * locks "-e ."), plus pyproject.toml with a static dependency list (setuptools takes [project] over setup.py).
 * requirements*.txt never covers (U-04): a file name in the text proves nothing. Rule in setupCovered.
 */
const PY_COVER = ["poetry.lock", "uv.lock", "pipfile.lock", "pdm.lock", "pyproject.toml"] as const;
const PY_LOCKS = ["poetry.lock", "uv.lock", "pipfile.lock", "pdm.lock"] as const;

/**
 * The table. Add a row here to teach the scanner a new name; test/scan/known.test.ts checks that every row gives
 * components or a warning from INCOMPLETE_WARNING_CODES.
 *
 * Coverage of a conditional manifest (T-03, security review 3). Fail closed, by text only, no code is run:
 * - covered only by a file in the same folder that was read: a lockfile of the same tool (coveredBy);
 * - every dependency name a simple text reader finds in the manifest must be in that file (gem "x", pod 'x',
 *   {:x, "~> 1.0"}, .package(url:), pubspec dependencies, a literal install_requires list);
 * - an empty file (no packages) covers only a manifest that declares no dependencies;
 * - setup.py and setup.cfg: setupCovered (U-04, security review 4);
 * - pyproject.toml with dependencies the backend computes (dynamic, PYPROJECT_DYNAMIC) is covered by PY_LOCKS only.
 * The human way out is an exclude glob in the guidelines.
 */
export const DEPENDENCY_FILE_TABLE: readonly DependencyFileInfo[] = [
  // npm and compatible
  { name: "package-lock.json", ecosystem: "npm", support: "parsed" },
  { name: "npm-shrinkwrap.json", ecosystem: "npm", support: "parsed" },
  { name: "pnpm-lock.yaml", ecosystem: "npm", support: "parsed" },
  { name: "yarn.lock", ecosystem: "npm", support: "parsed" },
  { name: "bun.lock", ecosystem: "npm", support: "parsed" },
  { name: "deno.lock", ecosystem: "npm", support: "parsed" },
  { name: "package.json", ecosystem: "npm", support: "parsed" },
  // binary bun lockfile: covered by a text bun.lock next to it that is at least as new
  { name: "bun.lockb", ecosystem: "npm", support: "conditional", code: "lockfile.unsupported", coveredBy: ["bun.lock"] },
  // Python
  { name: "poetry.lock", ecosystem: "PyPI", support: "parsed" },
  { name: "uv.lock", ecosystem: "PyPI", support: "parsed" },
  { name: "pipfile.lock", ecosystem: "PyPI", support: "parsed" },
  { name: "pdm.lock", ecosystem: "PyPI", support: "parsed" },
  { name: "requirements.txt", ecosystem: "PyPI", support: "parsed" },
  { name: "pyproject.toml", ecosystem: "PyPI", support: "parsed" },
  { name: "pipfile", ecosystem: "PyPI", support: "parsed" },
  // dependencies declared in code: covered by a lockfile or a static pyproject.toml (setupCovered)
  { name: "setup.py", ecosystem: "PyPI", support: "conditional", code: "manifest.unsupported", coveredBy: PY_COVER },
  { name: "setup.cfg", ecosystem: "PyPI", support: "conditional", code: "manifest.unsupported", coveredBy: PY_COVER },
  // Rust, Go
  { name: "cargo.lock", ecosystem: "crates.io", support: "parsed" },
  { name: "cargo.toml", ecosystem: "crates.io", support: "parsed" },
  { name: "go.mod", ecosystem: "Go", support: "parsed" },
  { name: "go.sum", ecosystem: "Go", support: "parsed" },
  // Java
  { name: "pom.xml", ecosystem: "Maven", support: "parsed" },
  { name: "build.gradle", ecosystem: "Maven", support: "parsed" },
  { name: "build.gradle.kts", ecosystem: "Maven", support: "parsed" },
  { name: "gradle.lockfile", ecosystem: "Maven", support: "parsed" },
  { name: "libs.versions.toml", ecosystem: "Maven", support: "parsed" },
  // .NET
  { name: "packages.lock.json", ecosystem: "NuGet", support: "parsed" },
  { name: "app.csproj", ecosystem: "NuGet", support: "parsed" },
  { name: "packages.config", ecosystem: "NuGet", support: "parsed" },
  { name: "directory.packages.props", ecosystem: "NuGet", support: "parsed" },
  // PHP
  { name: "composer.lock", ecosystem: "Packagist", support: "parsed" },
  { name: "composer.json", ecosystem: "Packagist", support: "parsed" },
  // Ruby
  { name: "gemfile.lock", ecosystem: "RubyGems", support: "parsed" },
  { name: "gems.locked", ecosystem: "RubyGems", support: "parsed" },
  { name: "gemfile", ecosystem: "RubyGems", support: "conditional", code: "manifest.unsupported", coveredBy: ["gemfile.lock", "gems.locked"] },
  { name: "gems.rb", ecosystem: "RubyGems", support: "conditional", code: "manifest.unsupported", coveredBy: ["gemfile.lock", "gems.locked"] },
  // Elixir, Dart
  { name: "mix.lock", ecosystem: "Hex", support: "parsed" },
  { name: "mix.exs", ecosystem: "Hex", support: "conditional", code: "manifest.unsupported", coveredBy: ["mix.lock"] },
  { name: "pubspec.lock", ecosystem: "Pub", support: "parsed" },
  { name: "pubspec.yaml", ecosystem: "Pub", support: "conditional", code: "manifest.unsupported", coveredBy: ["pubspec.lock"] },
  // Swift, CocoaPods
  { name: "package.resolved", ecosystem: "SwiftURL", support: "parsed" },
  { name: "package.swift", ecosystem: "SwiftURL", support: "conditional", code: "manifest.unsupported", coveredBy: ["package.resolved"] },
  { name: "podfile.lock", ecosystem: "CocoaPods", support: "parsed" },
  { name: "podfile", ecosystem: "CocoaPods", support: "conditional", code: "manifest.unsupported", coveredBy: ["podfile.lock"] },
  // C and C++: no reader and no advisory data, always said out loud
  { name: "conanfile.txt", ecosystem: "ConanCenter", support: "unsupported", code: "manifest.unsupported" },
  { name: "conanfile.py", ecosystem: "ConanCenter", support: "unsupported", code: "manifest.unsupported" },
  { name: "conan.lock", ecosystem: "ConanCenter", support: "unsupported", code: "lockfile.unsupported" },
  { name: "vcpkg.json", ecosystem: "vcpkg", support: "unsupported", code: "manifest.unsupported" },
];

/** Every known name in lower case (for the engine, the panel and the docs). Patterns are represented by one example. */
export const KNOWN_DEPENDENCY_FILES: readonly string[] = DEPENDENCY_FILE_TABLE.map((r) => r.name);

const UNREAD = new Map(DEPENDENCY_FILE_TABLE.filter((r) => r.support !== "parsed").map((r) => [r.name, r]));

/** Row for a file that no parser reads but that is a known dependency list (lower-case match), or null. */
export function unreadDependencyFile(rel: string): DependencyFileInfo | null {
  return UNREAD.get(basename(rel).toLowerCase()) ?? null;
}

/** True for any file the scanner must account for: read by a parser, or reported when it cannot be read. */
export function isKnownDependencyFile(rel: string): boolean {
  return findParser(rel) !== null || unreadDependencyFile(rel) !== null;
}

export interface FolderFile {
  rel: string;
  mtimeMs?: number;
}

export interface ParsedFile {
  rel: string;
  comps: readonly Component[];
}

/** Row for a pyproject.toml whose dependencies are computed by the build backend (python.ts PYPROJECT_DYNAMIC). */
export const PYPROJECT_DYNAMIC_ROW: DependencyFileInfo = { name: "pyproject.toml", ecosystem: "PyPI", support: "conditional", code: "manifest.unsupported", coveredBy: PY_LOCKS };

export interface UnreadFile extends FolderFile {
  /** Text of the manifest; null or missing: not known, so only a lockfile with packages covers it. */
  text?: string | null;
  /** Row to apply instead of the one found by name (PYPROJECT_DYNAMIC_ROW). */
  row?: DependencyFileInfo;
  /** Warning detail instead of the row name. */
  detail?: string;
}

/**
 * Warnings for known dependency lists that were found but not read. `all` is every file the walk returned (to see
 * what sits next to a conditional file), `parsed` the files a parser read, `read` reads a lockfile again for the
 * names it lists outside its packages (Gemfile.lock DEPENDENCIES of other platforms and git/path sources).
 */
export function unreadWarnings(
  unread: readonly UnreadFile[],
  all: readonly FolderFile[],
  parsed: readonly ParsedFile[],
  read: (rel: string) => string | null = () => null,
  list: (relDir: string) => { files: string[] } | null = () => null,
): ScanWarning[] {
  const parsedSet = new Map(parsed.map((p) => [p.rel, p]));
  const out: ScanWarning[] = [];
  for (const f of unread) {
    const row = f.row ?? unreadDependencyFile(f.rel);
    if (!row?.code) continue;
    let opaque = 0;
    if (row.support === "conditional") {
      const c = coveredIn(row, f, all, parsedSet, read, list);
      if (c.covered) continue;
      opaque = c.opaque;
    }
    // U-13: a manifest whose list a text reader cannot follow says so (detail "opaque:<constructs>")
    out.push({ code: row.code, file: f.rel, detail: opaque > 0 && !f.detail ? `opaque:${opaque}` : (f.detail ?? row.name) });
  }
  return out;
}

function coveredIn(
  row: DependencyFileInfo,
  f: UnreadFile,
  all: readonly FolderFile[],
  parsed: Map<string, ParsedFile>,
  read: (rel: string) => string | null,
  list: (relDir: string) => { files: string[] } | null,
): { covered: boolean; opaque: number } {
  const dir = dirname(f.rel);
  const siblings = all.filter((s) => s.rel !== f.rel && dirname(s.rel) === dir);
  if (row.name === "bun.lockb") {
    // the text lockfile wins when it is at least as new as the binary one (bun writes both during the switch)
    return { covered: siblings.some((s) => basename(s.rel).toLowerCase() === "bun.lock" && parsed.has(s.rel) && (s.mtimeMs ?? 0) >= (f.mtimeMs ?? Number.POSITIVE_INFINITY)), opaque: 0 };
  }
  if (row.name === "setup.py" || row.name === "setup.cfg") return { covered: setupCovered(row, f, siblings, parsed, read), opaque: 0 };
  const facts = manifestFacts(row, f.text ?? null, { rel: f.rel, read, list });
  // U-13: a construct the text reader cannot follow (eval_gemfile it cannot open, a gem name in a variable, a loop,
  // a dependency list built in code, a URL in a variable) hides names no lockfile can be compared against
  if (facts.opaque > 0) return { covered: false, opaque: facts.opaque };
  const want = new Set(row.coveredBy ?? []);
  for (const s of siblings) {
    const name = basename(s.rel).toLowerCase();
    const p = parsed.get(s.rel);
    if (!p || !want.has(name)) continue; // listed but not read: does not cover anything
    if (covers(row, facts, p.comps, lockExtraNames(name, s.rel, read))) return { covered: true, opaque: 0 };
  }
  return { covered: false, opaque: 0 };
}

/**
 * setup.py and setup.cfg (U-04, security review 4). One rule, no guessing what Python code computes:
 * - setup.py is never read. It gives manifest.unsupported unless it is a bare stub ("setup()" without arguments,
 *   only setuptools imports around it) next to a pyproject.toml or setup.cfg, which are judged on their own.
 * - setup.cfg gives the warning only when it declares dependencies (install_requires, setup_requires,
 *   tests_require, [options.extras_require]; keys compared after NFKC, lower case and "-" to "_", as setuptools and
 *   configparser read them). A setup.cfg with only tool settings ([flake8], [tool:pytest]) is not a dependency list.
 * - Covered only by a Python lockfile next to it that was read, lists packages (every literal install_requires name
 *   must be there) and has its own manifest next to it (pyproject.toml, or Pipfile for Pipfile.lock), or by a
 *   pyproject.toml next to it with a static, non-empty [project] dependencies list.
 *   A requirements file named in the text does not cover (the text proves nothing). setup_requires is never covered:
 *   lockfiles do not record build dependencies.
 */
function setupCovered(row: DependencyFileInfo, f: UnreadFile, siblings: readonly FolderFile[], parsed: Map<string, ParsedFile>, read: (rel: string) => string | null): boolean {
  if (f.text == null) return false;
  const text = f.text.normalize("NFKC");
  const names = new Set(siblings.map((s) => basename(s.rel).toLowerCase()));
  let declared: string[];
  if (row.name === "setup.py") {
    if (isSetupStub(text) && (names.has("pyproject.toml") || names.has("setup.cfg"))) return true;
    const code = withoutLines(text, /^\s*#/);
    if (setupDeclaresNothing(code)) return true;
    if (/\bsetup_requires\b/.test(code)) return false;
    declared = setupPyNames(code);
  } else {
    const cfg = readSetupCfg(text);
    if (!cfg.declares) return true;
    if (cfg.setupRequires) return false;
    declared = cfg.names;
  }
  const facts: ManifestFacts = { declares: true, names: declared, opaque: 0 };
  for (const s of siblings) {
    const name = basename(s.rel).toLowerCase();
    const p = parsed.get(s.rel);
    if (!p) continue;
    // a lockfile is used only with its own manifest: uv, Poetry and PDM need pyproject.toml, Pipenv a Pipfile; a
    // lockfile alone next to setup.py is never read by "pip install ." (a planted one covered it)
    const companion = name === "pipfile.lock" ? "pipfile" : "pyproject.toml";
    if ((PY_LOCKS as readonly string[]).includes(name) && names.has(companion) && covers(row, facts, p.comps, [])) return true;
    if (name === "pyproject.toml" && staticProjectDeps(read(s.rel))) return true;
  }
  return false;
}

/**
 * A setup.py whose text cannot add a package to an install (round 6, measured on real repositories: 16 of 22
 * warnings were these). Nothing in it runs code built from strings (exec, eval, compile, __import__, importlib), and
 * either:
 * - it is a helper script that only happens to be called setup.py: no setuptools, distutils, scikit-build or pbr,
 *   and every pip call in it installs from a requirements file ("install", "-r" on the same line; that file is read on
 *   its own); or
 * - it calls setup() with no dependency keyword anywhere in the file (install_requires, setup_requires,
 *   extras_require, tests_require, requires, dependency_links) and no ** unpacking that could carry one (a C or CUDA
 *   extension build, for example).
 */
function setupDeclaresNothing(code: string): boolean {
  // the builtins, not a method of that name (self.compiler.compile(...) in an extension build)
  if (/(^|[^\w.])(exec|eval|compile|__import__)\s*\(|\bimportlib\b/m.test(code)) return false;
  if (/\b(install_requires|setup_requires|extras_require|tests_require|requires|dependency_links)\b/.test(code)) return false;
  // pip run from the script itself installs what it names; only "install -r <file>" leaves the list in that file
  for (const line of code.split("\n")) {
    const runsPip = /["']install["']/.test(line) || /\b(system|run|call|check_call|check_output|Popen)\s*\(.*\bpip3?(\.exe)?\s+install\b/.test(line);
    if (runsPip && !/(^|[\s"'])(-r|--requirement)\b/.test(line)) return false;
  }
  // a helper script without a packaging library: a setup() in it is its own function
  if (!/\b(setuptools|distutils|skbuild|pbr)\b/.test(code)) return true;
  return !/\*\*/.test(code);
}

/** setup.py that only calls setup() without arguments (the shim next to a pyproject.toml or setup.cfg). */
function isSetupStub(text: string): boolean {
  let calls = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line || /^(import setuptools|from setuptools import setup|if __name__\s*==\s*["']__main__["']\s*:)$/.test(line)) continue;
    if (/^(setuptools\.)?setup\(\s*\)$/.test(line)) {
      calls++;
      continue;
    }
    return false;
  }
  return calls === 1;
}

/** Names of every literal install_requires list in setup.py (brackets counted, quoted strings only). */
function setupPyNames(code: string): string[] {
  const names: string[] = [];
  for (const m of code.matchAll(/\binstall_requires["']?\s*[=:]\s*\[/g)) {
    let depth = 1;
    let i = m.index! + m[0].length;
    const start = i;
    for (; i < code.length && depth > 0; i++) {
      if (code[i] === "[") depth++;
      else if (code[i] === "]") depth--;
    }
    for (const s of quoted(code.slice(start, i - 1))) {
      const n = parsePep508(s.trim())?.name;
      if (n) names.push(n);
    }
  }
  return names;
}

const CFG_DEP_KEYS = new Set(["install_requires", "setup_requires", "tests_require"]);
const cfgKey = (s: string) => s.normalize("NFKC").trim().toLowerCase().replace(/-/g, "_");

/** What a setup.cfg declares: keys and sections as configparser and setuptools see them. */
function readSetupCfg(text: string): { declares: boolean; setupRequires: boolean; names: string[] } {
  let declares = false;
  let setupRequires = false;
  const names: string[] = [];
  const lines = withoutLines(text, /^\s*[#;]/).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const sec = /^\s*\[([^\]]*)\]/.exec(line);
    if (sec) {
      if (cfgKey(sec[1]!) === "options.extras_require") declares = true;
      continue;
    }
    const m = /^(\s*)([^=:\s][^=:]*?)\s*[=:]\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = cfgKey(m[2]!);
    if (!CFG_DEP_KEYS.has(key)) continue;
    declares = true;
    if (key === "setup_requires") setupRequires = true;
    if (key !== "install_requires") continue;
    const values = [m[3]!];
    // continuation lines are indented deeper than the key
    for (let k = i + 1; k < lines.length && /^\s/.test(lines[k]!) && lines[k]!.search(/\S/) > m[1]!.length; k++) values.push(lines[k]!);
    for (const v of values) {
      const n = v.trim() && !/^\s*file:/.test(v) ? parsePep508(v.trim())?.name : null;
      if (n) names.push(n);
    }
  }
  return { declares, setupRequires, names };
}

/** pyproject.toml with a static, non-empty [project] dependencies list (setuptools then ignores setup.py's). */
function staticProjectDeps(text: string | null): boolean {
  if (text === null) return false;
  try {
    const project = recordOf(recordOf(parseToml(text))?.project);
    const deps = project?.dependencies;
    const dynamic = Array.isArray(project?.dynamic) ? project.dynamic.map(String) : [];
    return Array.isArray(deps) && deps.some((d) => typeof d === "string" && d.trim() !== "") && !dynamic.includes("dependencies");
  } catch {
    return false;
  }
}

/** True when the covering file lists packages (unless the manifest declares none) and every name the manifest shows. */
function covers(row: DependencyFileInfo, facts: ManifestFacts, comps: readonly Component[], extra: readonly string[]): boolean {
  const packages = comps.filter((c) => c.kind === "package");
  if (facts.declares && !packages.length) return false;
  const norm = (n: string) => normalizeName(row.ecosystem, n).toLowerCase();
  const have = new Set([...packages.map((c) => norm(c.name)), ...extra.map(norm)]);
  return facts.names.every((n) => have.has(norm(n)));
}

/** Names a lockfile records outside its package list: gems from a path source (local code, no component). */
function lockExtraNames(name: string, rel: string, read: (rel: string) => string | null): string[] {
  if (name !== "gemfile.lock" && name !== "gems.locked") return [];
  const text = read(rel);
  return text === null ? [] : lockSourcedGems(text);
}

interface ManifestFacts {
  /** The manifest declares dependencies (or its text is not known). */
  declares: boolean;
  /** Dependency names a simple text reader finds; every one must be in the covering file. */
  names: string[];
  /**
   * Constructs that hide names from a text reader (U-13): no lockfile covers the manifest then, because nothing proves
   * it lists what they add.
   */
  opaque: number;
}

/** What else the reader of a manifest may open: other files of the project (within the root, no links). */
interface FactsContext {
  rel: string;
  read: (rel: string) => string | null;
  list: (relDir: string) => { files: string[] } | null;
}

const quoted = (s: string) => [...s.matchAll(/(["'])([^"'\r\n]+)\1/g)].map((m) => m[2]!);
const withoutLines = (text: string, comment: RegExp) => text.split(/\r?\n/).filter((l) => !comment.test(l)).join("\n");

/** What a manifest declares, read as text (T-03, U-13). Nothing is executed or evaluated. */
function manifestFacts(row: DependencyFileInfo, text: string | null, ctx: FactsContext): ManifestFacts {
  if (text === null) return { declares: true, names: [], opaque: 0 };
  switch (row.name) {
    case "gemfile":
    case "gems.rb":
      return gemfileFacts(text, ctx.rel, ctx, 0);
    case "podfile": {
      const names = [...withoutLines(text, /^\s*#/).matchAll(/^\s*pod\s+["']([^"']+)["']/gm)].map((m) => m[1]!.split("/")[0]!);
      return { declares: names.length > 0, names, opaque: 0 };
    }
    case "mix.exs":
      return mixFacts(text);
    case "pubspec.yaml": {
      let doc: Record<string, unknown> | null = null;
      try {
        doc = recordOf(parseYaml(text));
      } catch {
        return { declares: true, names: [], opaque: 0 };
      }
      const names: string[] = [];
      // dependency_overrides (U-13): pub installs the override, pubspec.lock lists it like any other package
      for (const key of ["dependencies", "dev_dependencies", "dependency_overrides"]) {
        for (const [n, v] of Object.entries(recordOf(doc?.[key]) ?? {})) {
          const r = recordOf(v);
          if (r && ("sdk" in r || "path" in r)) continue; // the SDK and local packages are not in the package list
          names.push(n);
        }
      }
      return { declares: names.length > 0, names, opaque: 0 };
    }
    case "package.swift":
      return swiftFacts(text);
    default:
      return { declares: true, names: [], opaque: 0 };
  }
}

/** Most nested eval_gemfile files followed. */
const MAX_EVAL_GEMFILE_DEPTH = 3;

/**
 * Gemfile and gems.rb (T-03, U-13). Literal `gem "name"` lines give names (gems for other platforms, by option or
 * block, have no spec in the lock and are not compared). Opaque: a gem whose name is not a literal string (a
 * variable, a loop, interpolation, a splat), eval_gemfile of a file the reader cannot open (not a literal path, not in
 * the project, deeper than MAX_EVAL_GEMFILE_DEPTH), instance_eval, eval or send. `gemspec` is followed: the one
 * *.gemspec file it names (path:, name:) is read for add_dependency, add_runtime_dependency and
 * add_development_dependency names; a gemspec the reader cannot find, more than one candidate or a dependency name
 * that is not a literal is opaque.
 */
function gemfileFacts(text: string, rel: string, ctx: FactsContext, depth: number): ManifestFacts {
  const names: string[] = [];
  let opaque = 0;
  let declares = false;
  const blocks: boolean[] = [];
  const dir = dirname(rel);
  for (const line of withoutLines(text, /^\s*#/).split("\n")) {
    // a gem call at the start of a statement, also inside a one-line block ({ |g| gem g }, "do gem x end", "; gem x")
    const g = /(?:^|[;{|]|\bdo\b|\bthen\b)\s*gem\b(?!\s*[=.:,)\]])\s*\(?\s*(.*)$/.exec(line);
    if (g) {
      declares = true;
      const lit = /^(["'])([^"'\r\n]+)\1(.*)$/.exec(g[1]!);
      if (!lit || lit[2]!.includes("#{")) opaque++;
      else if (!blocks.includes(true) && !/\bplatforms?\s*:|:platforms?\s*=>|\binstall_if\b/.test(lit[3]!)) names.push(lit[2]!);
    }
    const ev = /^\s*eval_gemfile\b\s*\(?\s*(.*)$/.exec(line);
    if (ev) {
      declares = true;
      const lit = /^(["'])([^"'#\r\n]+)\1/.exec(ev[1]!);
      const target = lit ? joinRel(dir, lit[2]!) : null;
      const sub = target !== null && depth < MAX_EVAL_GEMFILE_DEPTH ? ctx.read(target) : null;
      if (sub === null) opaque++;
      else {
        const f = gemfileFacts(sub, target!, ctx, depth + 1);
        names.push(...f.names);
        opaque += f.opaque;
      }
    }
    const spec = /^\s*gemspec\b(.*)$/.exec(line);
    if (spec) {
      declares = true;
      const f = gemspecFacts(spec[1]!, dir, ctx);
      names.push(...f.names);
      opaque += f.opaque;
    }
    if (/\b(instance_eval|class_eval|module_eval|eval)\b\s*[(\s]|\b(public_)?send\s*\(?\s*:gem\b/.test(line)) opaque++;
    if (/\bdo\s*(\|[^|]*\|)?\s*$/.test(line)) blocks.push(/^\s*(platforms?|install_if)\b/.test(line));
    else if (/^\s*(if|unless|case|begin|def|while|until|class|module)\b/.test(line)) blocks.push(false);
    else if (/^\s*end\b/.test(line)) blocks.pop();
  }
  return { declares, names, opaque };
}

/** Dependency names of the gemspec a Gemfile `gemspec` line (its arguments in `args`) points to. */
function gemspecFacts(args: string, dir: string, ctx: FactsContext): { names: string[]; opaque: number } {
  const path = /\bpath\s*(?::|=>)\s*(["'])([^"'#\r\n]+)\1/.exec(args);
  const named = /\bname\s*(?::|=>)\s*(["'])([^"'#\r\n]+)\1/.exec(args);
  // any argument that is not a literal path:, name:, development_group: or glob: is code the reader does not run
  if (/\b(path|name)\s*(?::|=>)\s*[^"'\s]/.test(args)) return { names: [], opaque: 1 };
  const folder = path ? joinRel(dir, path[2]!) : dir;
  if (folder === null) return { names: [], opaque: 1 };
  const files = (ctx.list(folder)?.files ?? []).filter((f) => f.toLowerCase().endsWith(".gemspec"));
  const pick = named ? files.filter((f) => f.toLowerCase() === `${named[2]!.toLowerCase()}.gemspec`) : files;
  if (pick.length !== 1) return { names: [], opaque: 1 };
  const text = ctx.read(folder ? `${folder}/${pick[0]}` : pick[0]!);
  if (text === null) return { names: [], opaque: 1 };
  const names: string[] = [];
  let opaque = 0;
  for (const m of withoutLines(text, /^\s*#/).matchAll(/\.add_(?:runtime_|development_)?dependency\b\s*\(?\s*([^\s,)]+)/g)) {
    const lit = /^(["'])([^"'\r\n]+)\1$/.exec(m[1]!);
    if (!lit || lit[2]!.includes("#{")) opaque++;
    else names.push(lit[2]!);
  }
  return { names, opaque };
}

/** Index after the bracket that closes the one at `open` (strings skipped), or -1 when it does not close. */
function closeOf(code: string, open: number): number {
  const pairs: Record<string, string> = { "[": "]", "{": "}", "(": ")" };
  const stack: string[] = [];
  for (let i = open; i < code.length; i++) {
    const c = code[i]!;
    if (c === '"') {
      for (i++; i < code.length && code[i] !== '"'; i++) if (code[i] === "\\") i++;
    } else if (pairs[c]) stack.push(pairs[c]!);
    else if (c === "]" || c === "}" || c === ")") {
      if (stack.pop() !== c) return -1;
      if (!stack.length) return i + 1;
    }
  }
  return -1;
}

/** Top-level items of a bracketed list (the text between `[` and `]`), split at commas outside brackets and strings. */
function listItems(inner: string): string[] {
  const items: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i]!;
    if (c === '"') {
      for (i++; i < inner.length && inner[i] !== '"'; i++) if (inner[i] === "\\") i++;
    } else if (c === "[" || c === "{" || c === "(") depth++;
    else if (c === "]" || c === "}" || c === ")") depth--;
    else if (c === "," && depth === 0) {
      items.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  items.push(inner.slice(start));
  return items.map((s) => s.trim()).filter(Boolean);
}

/**
 * mix.exs (T-03, U-13). The list `deps:` points to (deps: [...] or deps: name() with `defp name do [...] end`) is read
 * item by item: {:name, "~> 1.0"}, {:name, @version}, {:name, git: ...} give a name, {:name, path: ...} and
 * {:name, in_umbrella: true} are local. Opaque: an item that is not a {:atom, ...} tuple (a variable, a call, a
 * comprehension), code around the list (++, if), a deps: value or function the reader cannot find.
 */
function mixFacts(text: string): ManifestFacts {
  const code = text.replace(/(^|[^"#{\\])#(?!\{).*$/gm, "$1");
  const key = /\bdeps:\s*/.exec(code);
  let at = key ? key.index + key[0].length : -1;
  if (!key || code[at] !== "[") {
    // deps: name() names the function; without a deps: key the conventional deps function, if there is one
    const fn = key ? /^([a-z_][a-z0-9_?!]*)\s*(?:\(\s*\))?/.exec(code.slice(at)) : ["deps", "deps"];
    const def = fn ? new RegExp(`\\bdefp?\\s+${fn[1]}\\s*(?:\\(\\s*\\))?\\s*(?:,\\s*do:\\s*|do\\b\\s*)`).exec(code) : null;
    if (!key && !def) {
      // no deps at all, or written in a way this reader does not know: the literal tuples it can see
      const names = [...code.matchAll(/\{\s*:([a-z_][a-z0-9_]*)\s*,\s*(?:"|git:|github:|hex:|@[a-z_])/g)].map((m) => m[1]!);
      return { declares: names.length > 0, names, opaque: 0 };
    }
    if (!def) return { declares: true, names: [], opaque: 1 };
    at = def.index + def[0].length;
    if (code[at] !== "[") return { declares: true, names: [], opaque: 1 };
    const end = closeOf(code, at);
    // the function's body is the list alone: "end" (or the next definition for the one-line form) follows it
    if (end < 0 || (/do\b\s*$/.test(def[0]) && !/^\s*end\b/.test(code.slice(end)))) return { declares: true, names: [], opaque: 1 };
  }
  const end = closeOf(code, at);
  if (end < 0) return { declares: true, names: [], opaque: 1 };
  const names: string[] = [];
  let opaque = 0;
  for (const item of listItems(code.slice(at + 1, end - 1))) {
    const t = /^\{\s*:([a-z_][a-z0-9_]*)\s*(?:,([\s\S]*))?\}$/.exec(item);
    if (!t) {
      opaque++;
      continue;
    }
    if (/\b(path|in_umbrella):/.test(t[2] ?? "")) continue;
    names.push(t[1]!);
  }
  return { declares: names.length > 0 || opaque > 0, names, opaque };
}

/**
 * Package.swift (T-03, U-13). Every .package(...) call: url: "<literal>" gives the name (owner/repo), path: is local,
 * id: is a registry package (declares, compared by the lockfile's own list). Opaque: a URL that is not a plain string
 * literal (a variable, interpolation, concatenation), a URL no name can be read from, or a call with none of these.
 */
function swiftFacts(text: string): ManifestFacts {
  const code = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"])\/\/.*$/gm, "$1");
  const names: string[] = [];
  let registry = false;
  let opaque = 0;
  for (const m of code.matchAll(/\.package\s*\(/g)) {
    const open = m.index! + m[0].length - 1;
    const close = closeOf(code, open);
    const args = close < 0 ? code.slice(open + 1, open + 2001) : code.slice(open + 1, close - 1);
    if (/\bpath\s*:/.test(args)) continue;
    if (/\burl\s*:/.test(args)) {
      const url = /\burl\s*:\s*"([^"\\]*)"\s*(?:[,)]|$)/.exec(args);
      const n = url ? swiftUrlName(url[1]!) : null;
      if (n) names.push(n);
      else opaque++;
    } else if (/\bid\s*:/.test(args)) registry = true;
    else opaque++;
  }
  return { declares: names.length > 0 || registry || opaque > 0, names, opaque };
}
