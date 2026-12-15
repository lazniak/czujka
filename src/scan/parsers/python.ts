// PyPI: requirements*.txt, poetry.lock, uv.lock, Pipfile.lock, Pipfile, pdm.lock, pyproject.toml.

import type { Component, ScanWarning } from "../../core/types.ts";
import { normalizeName } from "../../core/ecosystems.ts";
import { FormatError, parseJson } from "../formats/jsonc.ts";
import { parseToml } from "../formats/toml.ts";
import { overrideNote, RegistryNotes, uvOverrideCount } from "../registries.ts";
import {
  ARCHIVE,
  arrayOf,
  basename,
  comp,
  devFlag,
  directSpec,
  dirname,
  joinRel,
  out,
  reach,
  recordOf,
  runtime,
  sourceKind,
  strOf,
  Unresolved,
  versionFromSpec,
  type ParseContext,
  type ParseOutput,
  type ParserDef,
  type ProjectRef,
} from "./common.ts";

const ECO = "PyPI";
const MAX_INCLUDE_DEPTH = 5;
const DEV_GROUP = /^(dev|devel|develop|development|test|tests|testing|lint|linting|docs?|typing|mypy|style|qa|ci|bench|benchmarks?)$/i;
/** Manifests of a local Python project a requirement points to (read when the folder is skipped by the walk). */
const PY_PROJECT_FILES = ["pyproject.toml", "setup.py", "setup.cfg"] as const;
const PEP508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
/** A URL scheme (two letters at least, so "C:\x" is a path). */
const SCHEME = /^[a-z][a-z0-9+.-]+:/i;

export interface Pep508 {
  name: string;
  /** Specifier set without markers, e.g. ">=2.0,<3". Empty when none. */
  spec: string;
  /** Exact pin ("==1.2.3" or "===1.2.3"), else null. */
  exact: string | null;
  /** True for direct references ("name @ https://..."), which are not registry packages. */
  url: boolean;
  /** The reference after "@" for direct references, else null. */
  ref: string | null;
}

/** Parses one PEP 508 requirement string. Null when it is not a requirement. */
export function parsePep508(line: string): Pep508 | null {
  const at = /^[^@;]*@/.exec(line);
  // a direct reference keeps its ";" inside the URL only when the marker is separated by whitespace (PEP 508)
  const noMarker = (at ? line.split(/\s;/)[0]! : line.split(";")[0]!).trim();
  const m = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$/.exec(noMarker);
  if (!m) return null;
  const rest = m[3]!.trim();
  if (rest.startsWith("@")) return { name: m[1]!, spec: "", exact: null, url: true, ref: rest.slice(1).trim() };
  const spec = rest.replace(/^\(|\)$/g, "").replace(/\s+/g, "");
  if (spec && !/^(===?|~=|!=|<=?|>=?)/.test(spec)) return null;
  const ex = /^===?([^,*]+)$/.exec(spec);
  return { name: m[1]!, spec, exact: ex ? ex[1]! : null, url: false, ref: null };
}

function reqComp(r: Pep508, rel: string, dev: boolean): Component {
  return comp(ECO, r.name, rel, { version: r.exact, spec: r.exact ? null : r.spec || "*", direct: true, dev });
}

/** A package taken from outside the registry: name known, no version, the kind of source in spec (T-04). */
function directComp(name: string, ref: string, rel: string, dev: boolean, direct = true): Component {
  return comp(ECO, name, rel, { spec: directSpec(sourceKind(ref)), direct, dev });
}

/**
 * Distribution name of a reference without "name @": "#egg=name", or the file name of a wheel or sdist
 * ("evil_pkg-1.0-py3-none-any.whl", "evil-pkg-1.0.tar.gz"). Null when the reference does not tell.
 */
export function referenceName(ref: string): string | null {
  const egg = /[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(ref);
  if (egg) {
    // "#egg=name-1.0" (old style) carries a version
    const n = egg[1]!.replace(/-\d.*$/, "");
    return PEP508_NAME.test(n) ? n : null;
  }
  let file = ref.split(/[?#]/)[0]!;
  file = file.slice(Math.max(file.lastIndexOf("/"), file.lastIndexOf("\\")) + 1);
  try {
    file = decodeURIComponent(file);
  } catch {
    // keep the raw name
  }
  let n: string | null = null;
  // a wheel name has five parts at least: name-version(-build)-python-abi-platform.whl
  if (/\.whl$/i.test(file)) n = file.split("-").length >= 5 ? file.split("-")[0]! : null;
  else {
    const m = /^(.+?)-\d[^-]*\.(tar\.gz|tgz|tar\.bz2|tar\.xz|tar|zip)$/i.exec(file);
    if (m) n = m[1]!;
  }
  return n && PEP508_NAME.test(n) ? n : null;
}

// ---------------------------------------------------------------- requirements*.txt

/** Host of an index URL ("local" for a folder); never the user info, path or query of the URL. */
function hostOfRef(ref: string): string {
  try {
    return new URL(ref).hostname.slice(0, 100) || "local";
  } catch {
    return "local";
  }
}

const isDevRequirements = (rel: string) => /(^|[-_./])(dev|devel|test|tests|testing|lint|docs?|ci)([-_.]|$)/i.test(basename(rel).replace(/\.txt$/i, "")) || /(^|\/)requirements\/(dev|test|tests|lint|docs?|ci)[^/]*\.txt$/i.test(rel);

interface ReqAcc {
  comps: Component[];
  warnings: ScanWarning[];
  refs: ProjectRef[];
}

/**
 * A requirement given as a URL, VCS reference, archive or local folder instead of a name and version (T-04). A
 * readable name gives a component without version; a URL without one is counted as unnamed (manifest.partial); a
 * local folder is scanned on its own when it lies inside the root ("." is the project itself) and counted as
 * outside otherwise.
 */
function addReference(ref: string, rel: string, dev: boolean, acc: ReqAcc, un: Unresolved): void {
  const name = referenceName(ref);
  if (name) {
    acc.comps.push(directComp(name, ref, rel, dev));
    return;
  }
  if ((SCHEME.test(ref) && !/^file:/i.test(ref)) || ARCHIVE.test(ref.split(/[?#]/)[0]!)) {
    un.unnamed++;
    return;
  }
  un.local(dirname(rel), ref.split("#")[0]!, PY_PROJECT_FILES);
}

function parseRequirementsInto(content: string, rel: string, ctx: ParseContext, acc: ReqAcc, seen: Set<string>, depth: number) {
  const dev = isDevRequirements(rel);
  const un = new Unresolved();
  // join line continuations
  const logical = content.replace(/\\\r?\n/g, " ").split(/\r?\n/);
  for (const raw of logical) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("-")) {
      // pip takes "-r file", "-rfile", "--requirement=file"; "-c" constraints the same way (U-03)
      const inc = /^(?:(-[rc])\s*=?\s*|(--requirement|--constraint)(?:\s*=\s*|\s+))(\S+)/.exec(line);
      if (inc) {
        const constraint = (inc[1] ?? inc[2]) === "-c" || inc[2] === "--constraint";
        const raw = inc[3]!;
        // never fetched or opened outside the project: said out loud instead, the scan is incomplete
        const kind = SCHEME.test(raw) ? "url" : /^[\\/~]|^[A-Za-z]:/.test(raw) ? "absolute" : /\$\{|%[A-Za-z_]/.test(raw) ? "unresolved" : null;
        const target = kind ? null : joinRel(dirname(rel), raw);
        if (target === null) {
          acc.warnings.push({ code: "manifest.include_missing", file: rel, detail: kind ?? "outside" });
          continue;
        }
        if (seen.has(target)) continue;
        if (depth >= MAX_INCLUDE_DEPTH) {
          acc.warnings.push({ code: "manifest.include_too_deep", file: rel });
          continue;
        }
        seen.add(target);
        const text = ctx.read(target);
        if (text === null) acc.warnings.push({ code: "manifest.include_missing", file: rel, detail: target.slice(0, 200) });
        // a constraints file pins versions but installs nothing: only its presence matters
        else if (!constraint) parseRequirementsInto(text, target, ctx, acc, seen, depth + 1);
        continue;
      }
      // another index or a folder of archives (U-20): informational, the names are still checked against PyPI data
      const idx = /^(-i|--index-url|--extra-index-url|-f|--find-links)(?:\s*=\s*|\s+)(\S+)/.exec(line);
      const host = idx ? hostOfRef(idx[2]!) : "";
      if (idx && host !== "pypi.org" && host !== "files.pythonhosted.org") acc.warnings.push({ code: "manifest.custom_registry", file: rel, detail: `${idx[1]!.replace(/^-+/, "")}:${host}` });
      // -e/--editable installs a reference ("#egg=" is kept: a comment starts only after whitespace)
      const ed = /^(?:-e|--editable)(?:\s*=\s*|\s+|(?=[.\\/]))(\S+)/.exec(line);
      if (ed) addReference(ed[1]!, rel, dev, acc, un);
      // -c constraints, --index-url and other options add no packages
      continue;
    }
    const req = line.replace(/\s--hash[=\s]\S+/g, "").replace(/\s--\S+.*$/, "").trim();
    // URLs, archives and paths (pip treats anything with a path separator or an archive suffix as a path)
    const first = req.split(/\s+;|;\s/)[0]!.trim();
    const pep508Ref = /^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*@/.test(first);
    if (!pep508Ref && (SCHEME.test(first) || /^[.~\\/]/.test(first) || ARCHIVE.test(first) || /[\\/]/.test(first))) {
      addReference(first, rel, dev, acc, un);
      continue;
    }
    const r = parsePep508(req);
    if (!r) {
      un.unnamed++;
      continue;
    }
    if (r.url) acc.comps.push(directComp(r.name, r.ref ?? "", rel, dev));
    else acc.comps.push(reqComp(r, rel, dev));
  }
  acc.warnings.push(...un.warnings(rel));
  acc.refs.push(...un.refs);
}

/**
 * requirements*.txt. A file with nothing but blanks (0 bytes, a lost write, a truncated copy) gives
 * manifest.parse_failed "requirements:empty" (U-29); one with only comments is a deliberate empty list and passes.
 */
export function parseRequirements(content: string, rel: string, ctx: ParseContext): ParseOutput {
  if (!content.trim()) throw new FormatError("requirements", "empty");
  const acc: ReqAcc = { comps: [], warnings: [], refs: [] };
  parseRequirementsInto(content, rel, ctx, acc, new Set([rel]), 0);
  return out(acc.comps, acc.warnings, acc.refs);
}

// ---------------------------------------------------------------- poetry.lock

export function parsePoetryLock(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const comps: Component[] = [];
  for (const p of arrayOf(t.package)) {
    const r = recordOf(p);
    const name = strOf(r?.name);
    const version = strOf(r?.version);
    if (!r || !name) continue;
    const groups = arrayOf(r.groups).map((g) => String(g));
    const category = strOf(r.category);
    const dev = category ? category === "dev" : groups.length > 0 && !groups.includes("main");
    const srcType = strOf(recordOf(r.source)?.type);
    // a local folder is the project's own code; its dependencies are locked as packages of their own
    if (srcType === "directory") continue;
    if (srcType && srcType !== "legacy") {
      // git, url, file: not a registry release, the name is still checked (T-04)
      comps.push(comp(ECO, name, rel, { spec: directSpec(srcType === "git" ? "git" : srcType === "file" ? "file" : "url"), dev }));
      continue;
    }
    if (!version) continue;
    comps.push(comp(ECO, name, rel, { version, dev }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- uv.lock

export function parseUvLock(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const pkgs = arrayOf(t.package).map(recordOf).filter((x): x is Record<string, unknown> => x !== null);
  // the project itself and local folders (a path to a wheel or sdist is an archive from elsewhere, see below)
  const local = (p: Record<string, unknown>) => {
    const s = recordOf(p.source);
    return !!s && ("editable" in s || "virtual" in s || "directory" in s || ("path" in s && !ARCHIVE.test(strOf(s.path) ?? "")));
  };
  const names = (list: unknown) => arrayOf(list).map((d) => strOf(recordOf(d)?.name)).filter((n): n is string => !!n).map((n) => normalizeName(ECO, n));
  const prodRoots = new Set<string>();
  const devRoots = new Set<string>();
  const edges = new Map<string, string[]>();
  for (const p of pkgs) {
    const n = strOf(p.name);
    if (!n) continue;
    const deps = names(p.dependencies);
    for (const extra of Object.values(recordOf(p["optional-dependencies"]) ?? {})) deps.push(...names(extra));
    edges.set(normalizeName(ECO, n), deps);
    if (local(p)) {
      for (const d of names(p.dependencies)) prodRoots.add(d);
      for (const extra of Object.values(recordOf(p["optional-dependencies"]) ?? {})) for (const d of names(extra)) prodRoots.add(d);
      for (const grp of Object.values(recordOf(p["dev-dependencies"]) ?? {})) for (const d of names(grp)) devRoots.add(d);
    }
  }
  const next = (n: string) => edges.get(n) ?? [];
  const prod = reach(prodRoots, next);
  const dev = reach(devRoots, next);
  const comps: Component[] = [];
  for (const p of pkgs) {
    const name = strOf(p.name);
    const version = strOf(p.version);
    if (!name || local(p)) continue;
    const key = normalizeName(ECO, name);
    const flags = { direct: prodRoots.has(key) || devRoots.has(key), dev: devFlag(key, prod, dev) };
    const src = recordOf(p.source);
    // git, url and archive sources are not registry releases: the name is still checked (T-04)
    const ref = src ? (strOf(src.git) ?? strOf(src.url) ?? strOf(src.path)) : null;
    if (src && ref !== null && !("registry" in src)) {
      comps.push(comp(ECO, name, rel, { spec: directSpec("git" in src ? "git" : "path" in src ? "file" : sourceKind(ref)), ...flags }));
      continue;
    }
    if (!version) continue;
    comps.push(comp(ECO, name, rel, { version, ...flags }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- Pipfile.lock and Pipfile

export function parsePipfileLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const comps: Component[] = [];
  for (const [section, dev] of [
    ["default", false],
    ["develop", true],
  ] as const) {
    for (const [name, raw] of Object.entries(recordOf(j[section]) ?? {})) {
      const r = recordOf(raw);
      const v = strOf(r?.version);
      if (!r) continue;
      // git and file (URL or archive) sources: the name is still checked (T-04); a local folder's dependencies are
      // locked as entries of their own
      const ref = strOf(r.git) ?? strOf(r.file);
      if (ref !== null) {
        comps.push(comp(ECO, name, rel, { spec: directSpec(r.git ? "git" : sourceKind(ref)), dev }));
        continue;
      }
      if (!v || r.path) continue;
      const exact = /^===?(.+)$/.exec(v.trim());
      comps.push(comp(ECO, name, rel, { version: exact ? exact[1]!.trim() : null, spec: v, dev }));
    }
  }
  return out(comps);
}

/**
 * Poetry and Pipenv tables (name = spec or inline table). git, url and file sources give a component without version
 * (T-04); a local path to an archive too; a local folder is scanned on its own when it lies inside the root and is
 * counted as outside otherwise.
 */
function poetryStyleDeps(table: Record<string, unknown> | null, rel: string, dev: boolean, comps: Component[], un: Unresolved) {
  for (const [name, raw] of Object.entries(table ?? {})) {
    if (name.toLowerCase() === "python") {
      const spec = strOf(raw) ?? strOf(recordOf(raw)?.version);
      if (spec) comps.push(runtime("python", rel, versionFromSpec(spec), spec));
      continue;
    }
    let spec = strOf(raw);
    const r = recordOf(raw);
    if (r) {
      const git = strOf(r.git);
      const ref = strOf(r.url) ?? strOf(r.file);
      const path = strOf(r.path);
      if (git !== null || ref !== null || (path !== null && ARCHIVE.test(path))) {
        comps.push(directComp(name, git !== null ? "git+" + git : (ref ?? path)!, rel, dev));
        continue;
      }
      if (path !== null) {
        un.local(dirname(rel), path, PY_PROJECT_FILES);
        continue;
      }
      if (r.editable === true) continue;
      spec = strOf(r.version) ?? "*";
    }
    if (spec === null) continue;
    const s = spec.trim();
    // Poetry and Pipenv: a bare version is an exact pin, "==x" too
    const exact = /^(?:===?)?\s*(\d+(?:\.\d+)*(?:[a-z]+\d*)?(?:\.post\d+)?(?:\.dev\d+)?)$/i.exec(s);
    comps.push(comp(ECO, name, rel, { version: exact ? exact[1]! : null, spec: exact ? null : s, direct: true, dev }));
  }
}

export function parsePipfile(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const comps: Component[] = [];
  const un = new Unresolved();
  poetryStyleDeps(recordOf(t.packages), rel, false, comps, un);
  poetryStyleDeps(recordOf(t["dev-packages"]), rel, true, comps, un);
  const pyver = strOf(recordOf(t.requires)?.python_version) ?? strOf(recordOf(t.requires)?.python_full_version);
  if (pyver) comps.push(runtime("python", rel, versionFromSpec(pyver), pyver));
  return out(comps, un.warnings(rel), un.refs);
}

// ---------------------------------------------------------------- pdm.lock

export function parsePdmLock(content: string, rel: string): ParseOutput {
  const t = parseToml(content);
  const comps: Component[] = [];
  for (const p of arrayOf(t.package)) {
    const r = recordOf(p);
    const name = strOf(r?.name);
    const version = strOf(r?.version);
    if (!r || !name) continue;
    const groups = arrayOf(r.groups).map((g) => String(g));
    const dev = groups.length > 0 && !groups.includes("default");
    // git and url sources, and a path to an archive: the name is still checked (T-04)
    const path = strOf(r.path);
    const ref = strOf(r.git) ?? strOf(r.url) ?? (path !== null && ARCHIVE.test(path) ? path : null);
    if (ref !== null) {
      comps.push(comp(ECO, name, rel, { spec: directSpec(r.git ? "git" : sourceKind(ref)), dev }));
      continue;
    }
    // a local folder's dependencies are locked as packages of their own
    if (!version || r.editable === true || r.path) continue;
    comps.push(comp(ECO, name, rel, { version, dev }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- pyproject.toml

/** Detail of the manifest.unsupported warning for a pyproject.toml whose dependencies are computed at build time. */
export const PYPROJECT_DYNAMIC = "pyproject.toml:dynamic";

/** A "file" value of the setuptools or hatch dynamic tables: one string or a list of strings. */
const fileList = (v: unknown): string[] => (typeof v === "string" ? [v] : arrayOf(v).map(strOf).filter((x): x is string => !!x));

/**
 * pyproject.toml: PEP 621, PEP 735 groups, Poetry, PDM and uv tables, [build-system] requires (dev). Dependencies
 * declared "dynamic" (T-03, U-12) are read from the table of the backend [build-system] names, when a simple reader
 * can follow it and it lists at least one package (setuptools [tool.setuptools.dynamic] file = [...], the hatchling
 * requirements_txt hook, Poetry 2 [tool.poetry.dependencies]); otherwise the scan gets manifest.unsupported (detail
 * PYPROJECT_DYNAMIC), which only a Python lockfile next to it covers (known.ts).
 */
export function parsePyproject(content: string, rel: string, ctx: ParseContext = { read: () => null }): ParseOutput {
  const t = parseToml(content);
  const comps: Component[] = [];
  const warnings: ScanWarning[] = [];
  const refs: ProjectRef[] = [];
  const un = new Unresolved();
  const add = (list: unknown, dev: boolean) => {
    for (const item of arrayOf(list)) {
      const s = strOf(item);
      if (!s) continue; // PEP 735 {include-group = "..."} entries
      const r = parsePep508(s);
      if (!r) un.unnamed++;
      else if (r.url) comps.push(directComp(r.name, r.ref ?? "", rel, dev));
      else comps.push(reqComp(r, rel, dev));
    }
  };
  /** Reads requirement files named by the build backend; false when one of them is missing or unreadable. */
  const readFiles = (files: string[], dev: boolean): boolean => {
    let ok = files.length > 0;
    for (const f of files) {
      const target = joinRel(dirname(rel), f);
      const text = target === null ? null : ctx.read(target);
      if (target === null || text === null) {
        ok = false;
        continue;
      }
      const acc: ReqAcc = { comps: [], warnings: [], refs: [] };
      parseRequirementsInto(text, target, ctx, acc, new Set([target]), 1);
      for (const c of acc.comps) c.dev = c.dev || dev;
      comps.push(...acc.comps);
      warnings.push(...acc.warnings);
      refs.push(...acc.refs);
    }
    return ok;
  };
  const project = recordOf(t.project);
  const tool = recordOf(t.tool);
  const poetry = recordOf(tool?.poetry);
  const buildSystem = recordOf(t["build-system"]);
  // build dependencies are downloaded and run by "pip install ." (U-12): build-time tools, so marked dev
  add(buildSystem?.requires, true);
  if (project) {
    add(project.dependencies, false);
    for (const [group, list] of Object.entries(recordOf(project["optional-dependencies"]) ?? {})) add(list, DEV_GROUP.test(group));
    const rp = strOf(project["requires-python"]);
    if (rp) comps.push(runtime("python", rel, versionFromSpec(rp), rp));
    const dynamic = arrayOf(project.dynamic).map((d) => String(d));
    if (dynamic.includes("dependencies") || dynamic.includes("optional-dependencies")) {
      // a table counts only when the build backend that computes the list is the one that reads it (U-12);
      // without [build-system] pip uses setuptools
      const backend = strOf(buildSystem?.["build-backend"]) ?? "setuptools.build_meta:__legacy__";
      const isSetuptools = /^setuptools\.build_meta(:__legacy__)?$/.test(backend);
      const isHatch = backend === "hatchling.build";
      const isPoetry = /^poetry\.(core\.)?masonry\.api$/.test(backend);
      const setuptools = isSetuptools ? recordOf(recordOf(tool?.setuptools)?.dynamic) : null;
      const hatch = isHatch ? recordOf(recordOf(recordOf(recordOf(tool?.hatch)?.metadata)?.hooks)?.["requirements_txt"]) : null;
      const poetryDeps = isPoetry ? Object.keys(recordOf(poetry?.dependencies) ?? {}).filter((n) => n.toLowerCase() !== "python") : [];
      let complete = true;
      if (dynamic.includes("dependencies")) {
        const files = [...fileList(recordOf(setuptools?.dependencies)?.file), ...(hatch ? (hatch.files === undefined ? ["requirements.txt"] : fileList(hatch.files)) : [])];
        const before = comps.length;
        // Poetry 2 takes dynamic dependencies from [tool.poetry.dependencies], read below; the list must not be empty
        if (!poetryDeps.length && (!readFiles(files, false) || comps.length === before)) complete = false;
      }
      if (dynamic.includes("optional-dependencies")) {
        const groups: Array<[string, string[]]> = [
          ...Object.entries(recordOf(setuptools?.["optional-dependencies"]) ?? {}).map(([g, v]): [string, string[]] => [g, fileList(recordOf(v)?.file)]),
          ...Object.entries(recordOf(hatch?.["optional-dependencies"]) ?? {}).map(([g, v]): [string, string[]] => [g, fileList(v)]),
        ];
        if (!groups.length && !(isPoetry && recordOf(poetry?.extras))) complete = false;
        for (const [g, files] of groups) if (!readFiles(files, DEV_GROUP.test(g))) complete = false;
      }
      if (!complete) warnings.push({ code: "manifest.unsupported", file: rel, detail: PYPROJECT_DYNAMIC });
    }
  }
  for (const list of Object.values(recordOf(t["dependency-groups"]) ?? {})) add(list, true);
  if (poetry) {
    poetryStyleDeps(recordOf(poetry.dependencies), rel, false, comps, un);
    poetryStyleDeps(recordOf(poetry["dev-dependencies"]), rel, true, comps, un);
    for (const [g, grp] of Object.entries(recordOf(poetry.group) ?? {})) poetryStyleDeps(recordOf(recordOf(grp)?.dependencies), rel, g !== "main", comps, un);
  }
  const pdm = recordOf(tool?.pdm);
  for (const list of Object.values(recordOf(pdm?.["dev-dependencies"]) ?? {})) add(list, true);
  const uv = recordOf(tool?.uv);
  add(uv?.["dev-dependencies"], true);
  // uv workspace members (globs): read by the scan when they lie in a skipped folder (T-05 b)
  for (const m of fileList(recordOf(uv?.workspace)?.members)) {
    const dir = joinRel(dirname(rel), m);
    if (dir !== null) refs.push({ dir, files: PY_PROJECT_FILES });
    else un.outsideAt(dirname(rel), m);
  }
  // [tool.uv.sources] only says where a listed dependency comes from (its name is already a component); a local
  // folder is one more project to scan
  for (const raw of Object.values(recordOf(uv?.sources) ?? {})) {
    const p = strOf(recordOf(raw)?.path);
    if (p !== null && !ARCHIVE.test(p)) un.local(dirname(rel), p, PY_PROJECT_FILES);
  }
  warnings.push(...un.warnings(rel));
  // uv indexes other than PyPI and override-dependencies (U-20): informational, uv.lock records what they chose
  const notes = new RegistryNotes(rel, "PyPI");
  for (const idx of arrayOf(uv?.index)) notes.add("index", strOf(recordOf(idx)?.url));
  notes.add("index-url", strOf(uv?.["index-url"]));
  for (const u of arrayOf(uv?.["extra-index-url"])) notes.add("extra-index-url", strOf(u));
  // [[tool.poetry.source]] (U-20): a package index Poetry installs from besides or instead of PyPI
  for (const src of arrayOf(poetry?.source)) notes.add("source", strOf(recordOf(src)?.url));
  warnings.push(...notes.warnings, ...overrideNote(rel, "overrides", uvOverrideCount(uv)));
  return out(comps, warnings, [...refs, ...un.refs]);
}

export const pythonParsers: ParserDef[] = [
  { id: "pypi.poetry-lock", pattern: "poetry.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "poetry.lock", parse: parsePoetryLock },
  { id: "pypi.uv-lock", pattern: "uv.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "uv.lock", parse: parseUvLock },
  { id: "pypi.pipfile-lock", pattern: "Pipfile.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "pipfile.lock", parse: parsePipfileLock },
  { id: "pypi.pdm-lock", pattern: "pdm.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "pdm.lock", parse: parsePdmLock },
  {
    id: "pypi.requirements",
    pattern: "requirements*.txt",
    ecosystem: ECO,
    kind: "manifest",
    role: "manifest",
    match: (b, rel) => (/^requirements.*\.(txt|in)$/i.test(b) || /(^|[-_])requirements\.(txt|in)$/i.test(b) || /(^|\/)requirements\/[^/]+\.(txt|in)$/i.test(rel)),
    parse: parseRequirements,
  },
  { id: "pypi.pyproject", pattern: "pyproject.toml", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "pyproject.toml", parse: parsePyproject },
  { id: "pypi.pipfile", pattern: "Pipfile", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "pipfile", parse: parsePipfile },
];
