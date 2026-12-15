// crates.io (Cargo.lock, Cargo.toml) and Go modules (go.mod, go.sum).

import type { Component } from "../../core/types.ts";
import { FormatError } from "../formats/jsonc.ts";
import { parseToml } from "../formats/toml.ts";
import { cargoPatchCount, overrideNote, RegistryNotes } from "../registries.ts";
import { arrayOf, comp, directSpec, dirname, joinRel, out, recordOf, runtime, strOf, Unresolved, versionFromSpec, type ParseOutput, type ParserDef, type ProjectRef } from "./common.ts";

// ---------------------------------------------------------------- Cargo.lock

/**
 * Cargo.lock. Cargo always writes the root package, so a lockfile without any [[package]] (empty, or only a version
 * line) is not one Cargo wrote: manifest.parse_failed ("cargo-lock:empty", "cargo-lock:no_packages", U-29), never a
 * silent pass. A registry other than crates.io gives manifest.custom_registry (informational, U-20).
 */
export function parseCargoLock(content: string, rel: string): ParseOutput {
  if (!content.trim()) throw new FormatError("cargo-lock", "empty");
  const t = parseToml(content);
  const pkgs = arrayOf(t.package).map(recordOf).filter((x): x is Record<string, unknown> => x !== null);
  if (!pkgs.length) throw new FormatError("cargo-lock", "no_packages");
  const notes = new RegistryNotes(rel, "crates.io");
  // packages without a source are workspace members (or path dependencies): their dependencies are direct
  const direct = new Set<string>();
  for (const p of pkgs) {
    if (p.source) continue;
    for (const d of arrayOf(p.dependencies)) {
      const s = strOf(d);
      if (s) direct.add(s.split(" ")[0]!);
    }
  }
  const comps: Component[] = [];
  for (const p of pkgs) {
    const name = strOf(p.name);
    const version = strOf(p.version);
    const source = strOf(p.source);
    // no source: a workspace member or path dependency, the project's own code
    if (!name || !version || !source) continue;
    if (!source.startsWith("registry+") && !source.startsWith("sparse+")) {
      // git sources are not crates.io releases: the name is still checked (T-04)
      comps.push(comp("crates.io", name, rel, { spec: directSpec(source.startsWith("git+") ? "git" : "url"), direct: direct.has(name) }));
      continue;
    }
    notes.add("source", source.replace(/^(registry|sparse)\+/, ""));
    comps.push(comp("crates.io", name, rel, { version, direct: direct.has(name) }));
  }
  return out(comps, notes.warnings);
}

// ---------------------------------------------------------------- Cargo.toml

/**
 * Cargo.toml. git dependencies keep their name (T-04); path dependencies are local crates, scanned on their own when
 * they lie inside the root and counted as outside otherwise; workspace members become refs (T-05 b).
 */
export function parseCargoToml(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const comps: Component[] = [];
  const un = new Unresolved();
  const add = (table: unknown, dev: boolean) => {
    for (const [key, raw] of Object.entries(recordOf(table) ?? {})) {
      let spec = strOf(raw);
      let name = key;
      const r = recordOf(raw);
      if (r) {
        name = strOf(r.package) ?? key;
        if (r.workspace === true) continue;
        if (strOf(r.git) !== null) {
          comps.push(comp("crates.io", name, rel, { spec: directSpec("git"), direct: true, dev }));
          continue;
        }
        const path = strOf(r.path);
        if (path !== null) {
          un.local(dirname(rel), path, ["cargo.toml"], name);
          continue;
        }
        spec = strOf(r.version);
      }
      if (!spec) continue;
      const exact = /^\s*=\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\s*$/.exec(spec);
      comps.push(comp("crates.io", name, rel, { version: exact ? exact[1]! : null, spec: exact ? null : spec, direct: true, dev }));
    }
  };
  add(t.dependencies, false);
  add(t["build-dependencies"], false);
  add(t["dev-dependencies"], true);
  for (const target of Object.values(recordOf(t.target) ?? {})) {
    const tt = recordOf(target);
    add(tt?.dependencies, false);
    add(tt?.["build-dependencies"], false);
    add(tt?.["dev-dependencies"], true);
  }
  add(recordOf(t.workspace)?.dependencies, false);
  const rv = strOf(recordOf(t.package)?.["rust-version"]);
  if (rv) comps.push(runtime("rust", rel, versionFromSpec(rv), rv));
  const refs: ProjectRef[] = [];
  for (const m of arrayOf(recordOf(t.workspace)?.members)) {
    const d = typeof m === "string" ? joinRel(dirname(rel), m) : null;
    if (d !== null) refs.push({ dir: d, files: ["cargo.toml"] });
    else if (typeof m === "string") un.outsideAt(dirname(rel), m);
  }
  // [patch] and [replace] swap a crate for another source (U-20): informational, Cargo.lock records the result
  return out(comps, [...un.warnings(rel), ...overrideNote(rel, "patch", cargoPatchCount(t))], [...refs, ...un.refs]);
}

// ---------------------------------------------------------------- go.mod

interface GoReq {
  path: string;
  version: string;
  indirect: boolean;
}

function goTokens(line: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|`([^`]*)`|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

/** One directive of go.mod or go.work (a block "require ( … )" gives one per line). */
interface GoDirective {
  verb: string;
  args: string[];
  comment: string;
  line: number;
}

interface GoProblem {
  reason: string;
  /** 1-based line, 0 for the whole file. */
  line: number;
}

/** Directives go.mod accepts (golang.org/x/mod/modfile); anything else makes the go command refuse the file. */
const GO_MOD_VERBS: ReadonlySet<string> = new Set(["module", "go", "toolchain", "godebug", "require", "exclude", "replace", "retract", "tool", "ignore"]);
/** Directives go.work accepts. */
const GO_WORK_VERBS: ReadonlySet<string> = new Set(["go", "toolchain", "godebug", "use", "replace"]);

/**
 * Directives of a go.mod or go.work, and the first syntax problem the go command would refuse (U-29): an unknown
 * directive, a block never closed, a stray ")". Reading goes on past a problem, so what was read is kept.
 */
function goDirectives(content: string, verbs: ReadonlySet<string>): { directives: GoDirective[]; problem: GoProblem | null } {
  const directives: GoDirective[] = [];
  let problem: GoProblem | null = null;
  const fail = (reason: string, line: number) => {
    problem ??= { reason, line };
  };
  let block: string | null = null;
  let blockLine = 0;
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    const commentAt = rawLine.indexOf("//");
    const comment = commentAt >= 0 ? rawLine.slice(commentAt + 2).trim() : "";
    const line = (commentAt >= 0 ? rawLine.slice(0, commentAt) : rawLine).trim();
    if (!line) continue;
    if (block) {
      if (line === ")") {
        block = null;
        continue;
      }
      directives.push({ verb: block, args: goTokens(line), comment, line: i + 1 });
      continue;
    }
    const toks = goTokens(line);
    // "require(" is "require ("
    if (toks.length === 1 && toks[0]!.length > 1 && toks[0]!.endsWith("(")) toks.splice(0, 1, toks[0]!.slice(0, -1), "(");
    const verb = toks[0] ?? "";
    if (verb === ")") {
      fail("unexpected_paren", i + 1);
      continue;
    }
    if (!verbs.has(verb)) fail("unknown_directive", i + 1);
    if (toks[1] === "(") {
      if (toks.length > 2) fail("bad_block", i + 1);
      block = verb;
      blockLine = i + 1;
      continue;
    }
    directives.push({ verb, args: toks.slice(1), comment, line: i + 1 });
  }
  if (block) fail("unclosed_block", blockLine);
  return { directives, problem };
}

const goProblemDetail = (format: string, p: GoProblem) => `${format}:${p.reason}${p.line ? `@${p.line}` : ""}`;

/**
 * go.mod. A file the go command would refuse (empty, no module line, an unknown directive, a require without a
 * version, a block never closed) still gives what was read, plus manifest.parse_failed ("go-mod:<reason>@<line>",
 * U-29): the list is not what Go uses, so the scan is incomplete instead of a silent pass.
 */
export function parseGoMod(content: string, rel: string): ParseOutput {
  const reqs: GoReq[] = [];
  const replaces: Array<{ from: string; fromVersion: string | null; to: string; toVersion: string | null }> = [];
  let goVersion: string | null = null;
  let toolchain: string | null = null;
  const read = goDirectives(content, GO_MOD_VERBS);
  let problem = read.problem;
  let hasModule = false;
  for (const { verb, args, comment, line } of read.directives) {
    if (verb === "module" && args[0]) hasModule = true;
    else if (verb === "go" && args[0]) goVersion = args[0];
    else if (verb === "toolchain" && args[0]) toolchain = args[0].replace(/^go/, "");
    else if (verb === "require") {
      if (args.length >= 2) reqs.push({ path: args[0]!, version: args[1]!, indirect: /(^|;)\s*indirect\b/.test(comment) });
      else problem ??= { reason: "bad_require", line };
    } else if (verb === "replace") {
      const arrow = args.indexOf("=>");
      if (arrow < 1) continue;
      replaces.push({ from: args[0]!, fromVersion: arrow === 2 ? args[1]! : null, to: args[arrow + 1] ?? "", toVersion: args[arrow + 2] ?? null });
    }
  }
  if (!hasModule) problem ??= { reason: content.trim() ? "no_module" : "empty", line: 0 };
  const comps: Component[] = [];
  for (const r of reqs) {
    let path = r.path;
    let version: string | null = r.version;
    const rep = replaces.find((x) => x.from === path && (x.fromVersion === null || x.fromVersion === r.version));
    if (rep) {
      // a local directory replacement is not a registry module; nothing is lost: since Go 1.17 the main go.mod
      // requires every module of the build, those the local copy needs included
      if (rep.to.startsWith(".") || rep.to.startsWith("/") || /^[A-Za-z]:/.test(rep.to)) continue;
      path = rep.to;
      version = rep.toVersion;
    }
    comps.push(comp("Go", path, rel, { version, spec: version ? null : r.version, direct: !r.indirect }));
  }
  if (goVersion) comps.push(runtime("go", rel, goVersion));
  // the standard library is a module of its own in OSV ("stdlib"); its exact version is the toolchain
  const std = toolchain ?? (goVersion && /^\d+\.\d+\.\d+$/.test(goVersion) ? goVersion : null);
  if (std) comps.push(comp("Go", "stdlib", rel, { version: std, direct: true }));
  return out(comps, problem ? [{ code: "manifest.parse_failed", file: rel, detail: goProblemDetail("go-mod", problem) }] : []);
}

// ---------------------------------------------------------------- go.work

/**
 * go.work (Go workspaces). It lists no dependencies, only the module folders of the workspace ("use"): each one is a
 * ref to its go.mod, read by the scan when it lies in a skipped folder (T-05 b) and counted as outside the root
 * otherwise (manifest.partial "outside:<n>"; the go.mod next to go.work does not list the dependencies of another
 * module, so the scan never drops that warning). A go.work the go command would refuse gives manifest.parse_failed.
 */
export function parseGoWork(content: string, rel: string): ParseOutput {
  const { directives, problem } = goDirectives(content, GO_WORK_VERBS);
  const un = new Unresolved();
  for (const { verb, args } of directives) if (verb === "use" && args[0]) un.local(dirname(rel), args[0], ["go.mod"]);
  const warnings = un.warnings(rel);
  if (problem) warnings.push({ code: "manifest.parse_failed", file: rel, detail: goProblemDetail("go-work", problem) });
  return out([], warnings, un.refs);
}

// ---------------------------------------------------------------- go.sum

export function parseGoSum(content: string, rel: string): ParseOutput {
  // go.sum keeps every version ever considered; the highest per module is the best guess
  const best = new Map<string, string>();
  for (const line of content.split(/\r?\n/)) {
    const [mod, ver] = line.trim().split(/\s+/);
    if (!mod || !ver || ver.endsWith("/go.mod")) continue;
    const prev = best.get(mod);
    if (!prev || compareGoLoose(ver, prev) > 0) best.set(mod, ver);
  }
  return out([...best].map(([m, v]) => comp("Go", m, rel, { version: v })));
}

/** Rough semver order for picking the highest go.sum entry (the real scheme lives in versions/go.ts). */
function compareGoLoose(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.+-]/);
  const pb = b.replace(/^v/, "").split(/[.+-]/);
  for (let i = 0; i < 3; i++) {
    const x = Number(pa[i] ?? 0);
    const y = Number(pb[i] ?? 0);
    if (x !== y) return x - y;
  }
  const preA = a.includes("-");
  const preB = b.includes("-");
  if (preA !== preB) return preA ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

export const rustGoParsers: ParserDef[] = [
  { id: "cargo.lock", pattern: "Cargo.lock", ecosystem: "crates.io", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "cargo.lock", parse: parseCargoLock },
  { id: "cargo.toml", pattern: "Cargo.toml", ecosystem: "crates.io", kind: "manifest", role: "manifest", match: (b) => b === "cargo.toml", parse: parseCargoToml },
  // go.mod lists the selected version of every module (Go >= 1.17), so it is the primary source
  { id: "go.mod", pattern: "go.mod", ecosystem: "Go", kind: "manifest", role: "lock", devInfo: false, match: (b) => b === "go.mod", parse: parseGoMod },
  // workspace module folders only, no dependencies (refs)
  { id: "go.work", pattern: "go.work", ecosystem: "Go", kind: "manifest", role: "manifest", match: (b) => b === "go.work", parse: parseGoWork },
  { id: "go.sum", pattern: "go.sum", ecosystem: "Go", kind: "lockfile", role: "manifest", match: (b) => b === "go.sum", parse: parseGoSum },
];
