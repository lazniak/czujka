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
import { basename, dirname, recordOf } from "./parsers/common.ts";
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
export function unreadWarnings(unread: readonly UnreadFile[], all: readonly FolderFile[], parsed: readonly ParsedFile[], read: (rel: string) => string | null = () => null): ScanWarning[] {
  const parsedSet = new Map(parsed.map((p) => [p.rel, p]));
  const out: ScanWarning[] = [];
  for (const f of unread) {
    const row = f.row ?? unreadDependencyFile(f.rel);
    if (!row?.code) continue;
    if (row.support === "conditional" && coveredIn(row, f, all, parsedSet, read)) continue;
    out.push({ code: row.code, file: f.rel, detail: f.detail ?? row.name });
  }
  return out;
}

function coveredIn(row: DependencyFileInfo, f: UnreadFile, all: readonly FolderFile[], parsed: Map<string, ParsedFile>, read: (rel: string) => string | null): boolean {
  const dir = dirname(f.rel);
  const siblings = all.filter((s) => s.rel !== f.rel && dirname(s.rel) === dir);
  if (row.name === "bun.lockb") {
    // the text lockfile wins when it is at least as new as the binary one (bun writes both during the switch)
    return siblings.some((s) => basename(s.rel).toLowerCase() === "bun.lock" && parsed.has(s.rel) && (s.mtimeMs ?? 0) >= (f.mtimeMs ?? Number.POSITIVE_INFINITY));
  }
  if (row.name === "setup.py" || row.name === "setup.cfg") return setupCovered(row, f, siblings, parsed, read);
  const facts = manifestFacts(row, f.text ?? null);
  const want = new Set(row.coveredBy ?? []);
  for (const s of siblings) {
    const name = basename(s.rel).toLowerCase();
    const p = parsed.get(s.rel);
    if (!p || !want.has(name)) continue; // listed but not read: does not cover anything
    if (covers(row, facts, p.comps, lockExtraNames(name, s.rel, read))) return true;
  }
  return false;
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
    if (/\bsetup_requires\b/.test(code)) return false;
    declared = setupPyNames(code);
  } else {
    const cfg = readSetupCfg(text);
    if (!cfg.declares) return true;
    if (cfg.setupRequires) return false;
    declared = cfg.names;
  }
  const facts: ManifestFacts = { declares: true, names: declared };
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
}

const quoted = (s: string) => [...s.matchAll(/(["'])([^"'\r\n]+)\1/g)].map((m) => m[2]!);
const withoutLines = (text: string, comment: RegExp) => text.split(/\r?\n/).filter((l) => !comment.test(l)).join("\n");

/** What a manifest declares, read as text (T-03). Nothing is executed or evaluated. */
function manifestFacts(row: DependencyFileInfo, text: string | null): ManifestFacts {
  if (text === null) return { declares: true, names: [] };
  const pep = (list: string[]) => list.map((s) => parsePep508(s.trim())?.name).filter((n): n is string => !!n);
  switch (row.name) {
    case "gemfile":
    case "gems.rb": {
      // gems for other platforms (platforms: option or block) have no spec in the lock: not compared
      const names: string[] = [];
      const blocks: boolean[] = [];
      for (const line of withoutLines(text, /^\s*#/).split("\n")) {
        const g = /^\s*gem\s*\(?\s*["']([^"']+)["'](.*)$/.exec(line);
        if (g && !blocks.includes(true) && !/\bplatforms?\s*:|:platforms?\s*=>|\binstall_if\b/.test(g[2]!)) names.push(g[1]!);
        if (/\bdo\s*(\|[^|]*\|)?\s*$/.test(line)) blocks.push(/^\s*(platforms?|install_if)\b/.test(line));
        else if (/^\s*(if|unless|case|begin|def|while|until|class|module)\b/.test(line)) blocks.push(false);
        else if (/^\s*end\b/.test(line)) blocks.pop();
      }
      return { declares: /^\s*(gem|gemspec)\b/m.test(text), names };
    }
    case "podfile": {
      const names = [...withoutLines(text, /^\s*#/).matchAll(/^\s*pod\s+["']([^"']+)["']/gm)].map((m) => m[1]!.split("/")[0]!);
      return { declares: names.length > 0, names };
    }
    case "mix.exs": {
      const code = text.replace(/#.*$/gm, "");
      // {:name, "~> 1.0"}, {:name, git: ...}, {:name, github: ...}; path: and in_umbrella: deps are local
      const names = [...code.matchAll(/\{\s*:([a-z_][a-z0-9_]*)\s*,\s*(?:"|git:|github:|hex:)/g)].map((m) => m[1]!);
      return { declares: names.length > 0, names };
    }
    case "pubspec.yaml": {
      let doc: Record<string, unknown> | null = null;
      try {
        doc = recordOf(parseYaml(text));
      } catch {
        return { declares: true, names: [] };
      }
      const names: string[] = [];
      for (const key of ["dependencies", "dev_dependencies"]) {
        for (const [n, v] of Object.entries(recordOf(doc?.[key]) ?? {})) {
          const r = recordOf(v);
          if (r && ("sdk" in r || "path" in r)) continue; // the SDK and local packages are not in the package list
          names.push(n);
        }
      }
      return { declares: names.length > 0, names };
    }
    case "package.swift": {
      const names: string[] = [];
      let registry = false;
      for (const m of text.matchAll(/\.package\s*\(([^)]*)\)/g)) {
        const url = /url\s*:\s*"([^"]+)"/.exec(m[1]!);
        const n = url ? swiftUrlName(url[1]!) : null;
        if (n) names.push(n);
        else if (/\bid\s*:/.test(m[1]!)) registry = true;
      }
      return { declares: names.length > 0 || registry, names };
    }
    default:
      return { declares: true, names: [] };
  }
}
