// npm ecosystem: package-lock.json (v1-v3), npm-shrinkwrap.json, pnpm-lock.yaml (v5-v9), yarn.lock (v1 and berry), bun.lock,
// deno.lock (v2-v5), package.json.

import type { Component } from "../../core/types.ts";
import { FormatError, parseJson, parseJsonc } from "../formats/jsonc.ts";
import { parseYaml } from "../formats/yaml.ts";
import { RegistryNotes } from "../registries.ts";
import {
  ARCHIVE,
  comp,
  devFlag,
  directSpec,
  dirname,
  exactSemver,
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

const ECO = "npm";
const MAX_TREE_DEPTH = 64;

/** Registry version or null (git, file, link and tarball references are not registry versions). */
function registryVersion(v: string): string | null {
  const t = v.trim();
  if (!t || /[:/\\]/.test(t) || /\s/.test(t)) return null;
  return t;
}

/** Splits "name@version" where the name may be scoped. */
export function splitAt(ident: string): { name: string; version: string } | null {
  const at = ident.lastIndexOf("@");
  if (at <= 0) return null;
  return { name: ident.slice(0, at), version: ident.slice(at + 1) };
}

/** "npm:real@^1.0.0" alias in a spec -> { name: "real", range: "^1.0.0" }. */
function npmAlias(spec: string): { name: string; range: string } | null {
  if (!spec.startsWith("npm:")) return null;
  const s = splitAt(spec.slice(4));
  if (s) return { name: s.name, range: s.version };
  const bare = spec.slice(4).trim();
  return bare ? { name: bare, range: "*" } : null;
}

function depNames(e: Record<string, unknown> | null, keys: string[]): Set<string> {
  const set = new Set<string>();
  for (const k of keys) {
    const r = recordOf(e?.[k]);
    if (r) for (const n of Object.keys(r)) set.add(n);
  }
  return set;
}

// ---------------------------------------------------------------- package-lock.json / npm-shrinkwrap.json

/**
 * A "resolved" URL (package-lock.json) or tarball (pnpm-lock.yaml) for a custom_registry note (U-20): only a URL with
 * a host; local paths ("file:", "../x") are the project's own folders, not a registry.
 */
function noteResolved(notes: RegistryNotes, option: string, ref: string | null): void {
  const t = ref?.trim() ?? "";
  if (/^[a-z][a-z0-9+.-]{1,30}:\/\/[^/]/i.test(t) && !/^file:/i.test(t)) notes.add(option, t);
}

/**
 * package-lock.json and npm-shrinkwrap.json (v1 to v3). "resolved" URLs outside the npm and yarn registries give
 * manifest.custom_registry (informational, U-20), like yarn.lock.
 */
export function parsePackageLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const packages = recordOf(j.packages);
  const comps: Component[] = [];
  const notes = new RegistryNotes(rel, "npm");
  if (packages && Object.keys(packages).length) {
    // v2 / v3: flat "packages" map keyed by install path
    const importers = new Map<string, Set<string>>();
    for (const [key, raw] of Object.entries(packages)) {
      if (key.includes("node_modules/")) continue;
      importers.set(key, depNames(recordOf(raw), ["dependencies", "devDependencies", "optionalDependencies"]));
    }
    const declaredAnywhere = new Set<string>();
    for (const s of importers.values()) for (const n of s) declaredAnywhere.add(n);
    for (const [key, raw] of Object.entries(packages)) {
      const idx = key.lastIndexOf("node_modules/");
      if (idx < 0) continue;
      const e = recordOf(raw);
      if (!e || e.link === true) continue;
      const keyName = key.slice(idx + "node_modules/".length);
      const name = strOf(e.name) ?? keyName;
      const ver = strOf(e.version);
      if (!ver) continue;
      noteResolved(notes, "resolved", strOf(e.resolved));
      const parent = key.slice(0, idx).replace(/\/$/, "");
      const direct = parent === "" ? declaredAnywhere.has(keyName) : (importers.get(parent)?.has(keyName) ?? false);
      const version = registryVersion(ver);
      comps.push(comp(ECO, name, rel, { version, spec: version ? null : ver, direct, dev: e.dev === true }));
    }
    return out(comps, notes.warnings);
  }
  // v1: nested "dependencies" tree; direct flags come from package.json
  const walk = (deps: Record<string, unknown> | null, depth: number) => {
    if (!deps || depth > MAX_TREE_DEPTH) return;
    for (const [key, raw] of Object.entries(deps)) {
      const e = recordOf(raw);
      if (!e) continue;
      const ver = strOf(e.version);
      if (ver && !e.bundled) {
        noteResolved(notes, "resolved", strOf(e.resolved));
        const alias = npmAlias(ver);
        if (alias) comps.push(comp(ECO, alias.name, rel, { version: registryVersion(alias.range), spec: alias.range, dev: e.dev === true }));
        else {
          const version = registryVersion(ver);
          comps.push(comp(ECO, key, rel, { version, spec: version ? null : ver, dev: e.dev === true }));
        }
      }
      walk(recordOf(e.dependencies), depth + 1);
    }
  };
  walk(recordOf(j.dependencies), 0);
  return out(comps, notes.warnings);
}

// ---------------------------------------------------------------- pnpm-lock.yaml

/** "/@scope/name@1.2.3(peer@1.0.0)" (v6), "/name/1.2.3_peer@1" (v5), "name@1.2.3(peer)" (v9). */
export function pnpmKey(key: string, major: number): { name: string; version: string } | null {
  let k = key.startsWith("/") ? key.slice(1) : key;
  const paren = k.indexOf("(");
  if (paren > 0) k = k.slice(0, paren);
  if (major < 6) {
    // v5: name/version[_peers]; peer suffixes use "+" instead of "/"
    const slash = k.lastIndexOf("/");
    const v = slash > 0 ? k.slice(slash + 1).split("_")[0]! : "";
    if (/^\d/.test(v)) return { name: k.slice(0, slash), version: v };
  }
  const at = k.lastIndexOf("@");
  if (at <= 0) return null;
  return { name: k.slice(0, at), version: k.slice(at + 1) };
}

/** Importer version string: strips peer suffixes and resolves "name@version" aliases. */
function pnpmDepVersion(name: string, raw: string): { name: string; version: string } | null {
  let v = raw;
  const paren = v.indexOf("(");
  if (paren > 0) v = v.slice(0, paren);
  if (/^(link|file|workspace|portal):/.test(v)) return null;
  const s = v.startsWith("@") || v.includes("@") ? splitAt(v) : null;
  if (s && s.name && !/^\d/.test(s.name)) return { name: s.name, version: s.version.split("_")[0]! };
  return { name, version: v.split("_")[0]! };
}

export function parsePnpmLock(content: string, rel: string): ParseOutput {
  const doc = recordOf(parseYaml(content));
  if (!doc) throw new Error("not_a_mapping");
  const major = Math.floor(Number.parseFloat(String(doc.lockfileVersion ?? "5")) || 5);
  const importers = recordOf(doc.importers) ?? { ".": doc };
  const directProd = new Set<string>();
  const directDev = new Set<string>();
  for (const imp of Object.values(importers)) {
    const r = recordOf(imp);
    if (!r) continue;
    for (const [section, target] of [
      ["dependencies", directProd],
      ["optionalDependencies", directProd],
      ["devDependencies", directDev],
    ] as const) {
      const deps = recordOf(r[section]);
      if (!deps) continue;
      for (const [name, val] of Object.entries(deps)) {
        const raw = strOf(recordOf(val)?.version) ?? strOf(val);
        if (!raw) continue;
        const d = pnpmDepVersion(name, raw);
        if (d) target.add(`${d.name}@${d.version}`);
      }
    }
  }
  const packages = recordOf(doc.packages) ?? {};
  const snapshots = recordOf(doc.snapshots);
  let prodReach: Set<string> | null = null;
  let devReach: Set<string> | null = null;
  if (major >= 9 && snapshots) {
    // v9 has no dev flag: derive it from the dependency graph in "snapshots"
    const edges = new Map<string, string[]>();
    for (const [key, raw] of Object.entries(snapshots)) {
      const base = pnpmKey(key, major);
      if (!base) continue;
      const id = `${base.name}@${base.version}`;
      const list = edges.get(id) ?? [];
      const r = recordOf(raw);
      for (const sec of ["dependencies", "optionalDependencies"]) {
        for (const [n, v] of Object.entries(recordOf(r?.[sec]) ?? {})) {
          const sv = strOf(v);
          const d = sv ? pnpmDepVersion(n, sv) : null;
          if (d) list.push(`${d.name}@${d.version}`);
        }
      }
      edges.set(id, list);
    }
    const next = (n: string) => edges.get(n) ?? [];
    prodReach = reach(directProd, next);
    devReach = reach(directDev, next);
  }
  const comps: Component[] = [];
  // a tarball URL is written for packages from a registry other than the default one (U-20, informational)
  const notes = new RegistryNotes(rel, "npm");
  for (const [key, raw] of Object.entries(packages)) {
    const e = recordOf(raw);
    noteResolved(notes, "tarball", strOf(recordOf(e?.resolution)?.tarball));
    let id = pnpmKey(key, major);
    // tarball and git keys carry name and version as fields
    const fname = strOf(e?.name);
    const fver = strOf(e?.version);
    if (fname && fver) id = { name: fname, version: fver };
    if (!id) continue;
    const version = registryVersion(id.version);
    if (!version) {
      // tarball and git packages keep their name (T-04); local ones are the project's own
      if (id.name && !/^(link|file|workspace):/.test(id.version)) comps.push(comp(ECO, id.name, rel, { spec: directSpec(sourceKind(id.version)) }));
      continue;
    }
    const ident = `${id.name}@${version}`;
    const direct = directProd.has(ident) || directDev.has(ident);
    let dev = false;
    if (e && typeof e.dev === "boolean") dev = e.dev;
    else if (prodReach && devReach) dev = devFlag(ident, prodReach, devReach);
    else dev = directDev.has(ident) && !directProd.has(ident);
    comps.push(comp(ECO, id.name, rel, { version, direct, dev }));
  }
  return out(comps, notes.warnings);
}

// ---------------------------------------------------------------- yarn.lock

function unq(s: string): string {
  const t = s.trim();
  return t.length >= 2 && t[0] === '"' && t[t.length - 1] === '"' ? t.slice(1, -1) : t;
}

/** Package name from a yarn descriptor ("@scope/a@^1.0.0", "alias@npm:real@^1"). Null for local protocols. */
function yarnDescriptorName(spec: string): string | null {
  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  if (at <= 0) return null;
  const range = spec.slice(at + 1);
  if (/^(workspace|file|link|portal|patch|exec):/.test(range)) return null;
  const alias = npmAlias(range);
  return alias ? alias.name : spec.slice(0, at);
}

/**
 * yarn.lock, classic (v1) or Berry. A file with neither the "yarn lockfile v1" header nor __metadata and no entries is
 * not one yarn wrote: "yarn-lock:empty" (nothing but blanks) or an unrecognised lockfile, both manifest.parse_failed
 * (U-29), never a silent pass. "resolved" URLs outside the npm and yarn registries give manifest.custom_registry
 * (informational, U-20; Berry lockfiles name no registry, .yarnrc.yml does).
 */
export function parseYarnLock(content: string, rel: string): ParseOutput {
  if (!content.trim()) throw new FormatError("yarn-lock", "empty");
  if (/^__metadata:/m.test(content)) return parseYarnBerry(content, rel);
  const notes = new RegistryNotes(rel, "npm");
  const comps: Component[] = [];
  let names: string[] = [];
  let version: string | null = null;
  const flush = () => {
    if (version && names.length) {
      const v = registryVersion(version);
      for (const n of new Set(names)) comps.push(comp(ECO, n, rel, { version: v, spec: v ? null : version }));
    }
    names = [];
    version = null;
  };
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    if (!line.trim() || line.startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      flush();
      const header = line.trimEnd().replace(/:$/, "");
      for (const part of header.split(",")) {
        const n = yarnDescriptorName(unq(part));
        if (n) names.push(n);
      }
      continue;
    }
    const m = /^ {2}version:?\s+(.+)$/.exec(line);
    if (m) version = unq(m[1]!);
    const res = /^ {2}resolved:?\s+(.+)$/.exec(line);
    if (res) notes.add("resolved", unq(res[1]!));
  }
  flush();
  if (!comps.length && !/yarn lockfile v1/.test(content)) throw new Error("unrecognised_yarn_lock");
  return out(comps, notes.warnings);
}

function parseYarnBerry(content: string, rel: string): ParseOutput {
  const doc = recordOf(parseYaml(content));
  if (!doc) throw new Error("not_a_mapping");
  const comps: Component[] = [];
  for (const [key, raw] of Object.entries(doc)) {
    if (key === "__metadata") continue;
    const e = recordOf(raw);
    const resolution = strOf(e?.resolution);
    const ver = strOf(e?.version);
    if (!e || !resolution || !ver) continue;
    const at = resolution.startsWith("@") ? resolution.indexOf("@", 1) : resolution.indexOf("@");
    if (at <= 0) continue;
    const protocol = resolution.slice(at + 1);
    const name = resolution.slice(0, at);
    const version = registryVersion(ver);
    if (!protocol.startsWith("npm:")) {
      // local packages are the project's own; a patch of a registry release is that release; git and URL packages
      // keep their name (T-04)
      if (/^(workspace|link|portal|file):/.test(protocol)) continue;
      if (protocol.startsWith("patch:") && /npm%3A/i.test(protocol) && version) comps.push(comp(ECO, name, rel, { version }));
      else comps.push(comp(ECO, name, rel, { spec: directSpec(protocol.startsWith("patch:") ? "patch" : sourceKind(protocol)) }));
      continue;
    }
    if (version) comps.push(comp(ECO, name, rel, { version }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- bun.lock (text, JSONC)

export function parseBunLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJsonc(content));
  if (!j) throw new Error("not_an_object");
  const workspaces = recordOf(j.workspaces) ?? {};
  const prodRoots = new Set<string>();
  const devRoots = new Set<string>();
  for (const ws of Object.values(workspaces)) {
    const w = recordOf(ws);
    for (const n of depNames(w, ["dependencies", "optionalDependencies"])) prodRoots.add(n);
    for (const n of depNames(w, ["devDependencies"])) devRoots.add(n);
  }
  const packages = recordOf(j.packages) ?? {};
  const resolveDep = (from: string, dep: string) => (Object.prototype.hasOwnProperty.call(packages, `${from}/${dep}`) ? `${from}/${dep}` : dep);
  const depsOf = (key: string): string[] => {
    const arr = packages[key];
    if (!Array.isArray(arr)) return [];
    const meta = arr.find((x) => recordOf(x) !== null);
    const r = recordOf(meta);
    return [...depNames(r, ["dependencies", "optionalDependencies", "peerDependencies"])].map((d) => resolveDep(key, d));
  };
  const prod = reach(prodRoots, depsOf);
  const dev = reach(devRoots, depsOf);
  const comps: Component[] = [];
  for (const [key, arr] of Object.entries(packages)) {
    if (!Array.isArray(arr)) continue;
    const ident = strOf(arr[0]);
    const s = ident ? splitAt(ident) : null;
    if (!s) continue;
    if (/^(workspace|link|file|root|portal):/.test(s.version)) continue;
    const version = registryVersion(s.version);
    // nested keys ("parent/dep", "@scope/parent/dep") are copies under another package, never direct
    const segments = key.split("/").length;
    const topLevel = segments === 1 || (key.startsWith("@") && segments === 2);
    const direct = topLevel && (prodRoots.has(key) || devRoots.has(key));
    comps.push(comp(ECO, s.name, rel, { version, spec: version ? null : s.version, direct, dev: devFlag(key, prod, dev) }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- deno.lock (JSON, versions 2 to 5)

/** "name@1.2.3", "@scope/name@1.2.3", "name@1.2.3_peer@2.0.0" (peer suffix of deno.lock keys) -> name and version. */
function denoKey(key: string): { name: string; version: string } | null {
  const at = key.startsWith("@") ? key.indexOf("@", 1) : key.indexOf("@");
  if (at <= 0) return null;
  const version = key.slice(at + 1).split("_")[0]!;
  return version ? { name: key.slice(0, at), version } : null;
}

/** Package name in a specifier such as "npm:chalk@5", "npm:@types/node@^20" or "jsr:@std/path@^1". */
function denoSpecName(spec: string, scheme: "npm" | "jsr"): string | null {
  if (!spec.startsWith(`${scheme}:`)) return null;
  const body = spec.slice(scheme.length + 1).replace(/^\//, "");
  const at = body.startsWith("@") ? body.indexOf("@", 1) : body.indexOf("@");
  const name = at > 0 ? body.slice(0, at) : body.split("/").slice(0, body.startsWith("@") ? 2 : 1).join("/");
  return name || null;
}

/**
 * deno.lock: npm packages become npm components, jsr packages become components of the "JSR" ecosystem (no
 * advisory feed knows it yet; the engine reports that). Direct: named in the workspace dependencies, or in the
 * specifiers when the lockfile has no workspace section. Unknown versions are refused (parse_failed, incomplete).
 */
export function parseDenoLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const version = strOf(j.version);
  let npm: Record<string, unknown>;
  let jsr: Record<string, unknown>;
  let specifiers: Record<string, unknown>;
  if (version === "2") {
    const n = recordOf(j.npm);
    npm = recordOf(n?.packages) ?? {};
    jsr = {};
    specifiers = Object.fromEntries(Object.entries(recordOf(n?.specifiers) ?? {}).map(([k, v]) => [`npm:${k}`, v]));
  } else if (version === "3") {
    const p = recordOf(j.packages);
    npm = recordOf(p?.npm) ?? {};
    jsr = recordOf(p?.jsr) ?? {};
    specifiers = recordOf(p?.specifiers) ?? {};
  } else if (version === "4" || version === "5") {
    npm = recordOf(j.npm) ?? {};
    jsr = recordOf(j.jsr) ?? {};
    specifiers = recordOf(j.specifiers) ?? {};
  } else {
    throw new Error(`unsupported_version_${String(version ?? "none").slice(0, 10)}`);
  }
  const directNpm = new Set<string>();
  const directJsr = new Set<string>();
  const ws = recordOf(j.workspace);
  const wsSpecs: string[] = [];
  const collect = (r: Record<string, unknown> | null) => {
    for (const s of Array.isArray(r?.dependencies) ? r.dependencies : []) if (typeof s === "string") wsSpecs.push(s);
    const pj = recordOf(r?.packageJson);
    for (const s of Array.isArray(pj?.dependencies) ? pj.dependencies : []) if (typeof s === "string") wsSpecs.push(s);
  };
  collect(ws);
  for (const m of Object.values(recordOf(ws?.members) ?? {})) collect(recordOf(m));
  for (const s of ws ? wsSpecs : Object.keys(specifiers)) {
    const n = denoSpecName(s, "npm");
    if (n) directNpm.add(n);
    const jn = denoSpecName(s, "jsr");
    if (jn) directJsr.add(jn);
  }
  const comps: Component[] = [];
  for (const key of Object.keys(npm)) {
    const k = denoKey(key);
    if (!k) continue;
    const v = registryVersion(k.version);
    comps.push(comp(ECO, k.name, rel, { version: v, spec: v ? null : k.version, direct: directNpm.has(k.name) }));
  }
  for (const key of Object.keys(jsr)) {
    const k = denoKey(key);
    if (!k) continue;
    comps.push(comp("JSR", k.name, rel, { version: k.version, direct: directJsr.has(k.name) }));
  }
  return out(comps);
}

// ---------------------------------------------------------------- package.json

/**
 * package.json. Dependencies from outside the registry keep their name (the key) and get a component without
 * version (T-04): git, GitHub shorthand, tarball URLs, local archives, yarn patches. pnpm catalogs are registry
 * packages whose range lives elsewhere: also a component without version. workspace: is a member of the same
 * repository; file:/link:/portal: folders are local projects: the walk scans them when they lie inside the root (refs
 * let the scan read them in a skipped folder), outside it they are counted (manifest.partial "outside:").
 * Workspace globs and pnpm-workspace.yaml packages become refs as well (T-05 b).
 */
export function parsePackageJson(content: string, rel: string, ctx: ParseContext = { read: () => null }): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const comps: Component[] = [];
  const un = new Unresolved();
  const dir = dirname(rel);
  // npm 7+ installs peers itself (U-13); a peer marked optional in peerDependenciesMeta is not installed
  const peerMeta = recordOf(j.peerDependenciesMeta) ?? {};
  const peers = Object.fromEntries(Object.entries(recordOf(j.peerDependencies) ?? {}).filter(([n]) => recordOf(peerMeta[n])?.optional !== true));
  for (const [section, dev, deps] of [
    ["dependencies", false, recordOf(j.dependencies)],
    ["optionalDependencies", false, recordOf(j.optionalDependencies)],
    ["peerDependencies", false, peers],
    ["devDependencies", true, recordOf(j.devDependencies)],
  ] as const) {
    if (!deps) continue;
    for (const [key, raw] of Object.entries(deps)) {
      const spec = strOf(raw);
      if (spec === null) continue;
      if (section === "peerDependencies" && (recordOf(j.dependencies)?.[key] !== undefined || recordOf(j.devDependencies)?.[key] !== undefined)) continue;
      let name = key;
      let range = spec.trim();
      const alias = npmAlias(range);
      if (alias) {
        name = alias.name;
        range = alias.range;
      }
      if (/^workspace:/i.test(range)) continue;
      // npm reads "../x", "./x", "/x", "~/x" and "C:\x" as a folder or file, not as a GitHub "user/repo" (U-13)
      const local = /^(file|link|portal):(.*)$/i.exec(range) ?? /^()((?:\.\.?|~)(?:[\\/].*)?|[\\/].*|[A-Za-z]:[\\/].*)$/.exec(range);
      if (local && !ARCHIVE.test(local[2]!)) {
        un.local(dir, local[2]!, ["package.json"]);
        continue;
      }
      const source = local
        ? "file"
        : /^patch:/i.test(range)
          ? "patch"
          : /^(git|git\+[a-z]+|github|gitlab|bitbucket):/i.test(range) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(range) // "user/repo" GitHub shorthand
            ? "git"
            : /^https?:/i.test(range)
              ? sourceKind(range)
              : null;
      if (source) {
        comps.push(comp(ECO, name, rel, { spec: directSpec(source), direct: true, dev }));
        continue;
      }
      if (/^catalog:/i.test(range)) {
        comps.push(comp(ECO, name, rel, { spec: range, direct: true, dev }));
        continue;
      }
      const version = exactSemver(range);
      comps.push(comp(ECO, name, rel, { version, spec: version ? null : range || "*", direct: true, dev }));
    }
  }
  // overrides (npm), resolutions (yarn) and pnpm.overrides force a version of a package somewhere in the tree:
  // without a lockfile that package and version are unseen otherwise (U-13)
  for (const table of [j.overrides, j.resolutions, recordOf(j.pnpm)?.overrides]) overrideComps(recordOf(table), rel, comps, 0);
  const engines = recordOf(j.engines);
  const node = strOf(engines?.node);
  if (node) comps.push(runtime("nodejs", rel, versionFromSpec(node), node));
  const refs = workspaceRefs(dir, Array.isArray(j.workspaces) ? j.workspaces : recordOf(j.workspaces)?.packages, un);
  // pnpm keeps its workspace globs next to the root package.json
  const pnpmWs = ctx.read(dir ? `${dir}/pnpm-workspace.yaml` : "pnpm-workspace.yaml");
  if (pnpmWs !== null) {
    try {
      refs.push(...workspaceRefs(dir, recordOf(parseYaml(pnpmWs))?.packages, un));
    } catch {
      // an unreadable pnpm-workspace.yaml: pnpm itself refuses to install
    }
  }
  return out(comps, un.warnings(rel), [...refs, ...un.refs]);
}

/** Package name at the end of an override key: "foo", "@s/foo@^1", "a>b", "**\/foo", "a/b" (yarn path). */
function overrideName(key: string): string | null {
  const last = key.split(">").pop()!.trim();
  const parts = last.split("/").filter((p) => p && p !== "**");
  let name = parts.at(-1) ?? "";
  if (parts.length >= 2 && parts.at(-2)!.startsWith("@")) name = `${parts.at(-2)}/${name}`;
  name = name.replace(/(.)@.*$/, "$1");
  return /^(@[\w.-]+\/)?[\w.-]+$/.test(name) ? name : null;
}

function overrideComps(table: Record<string, unknown> | null, rel: string, comps: Component[], depth: number): void {
  if (!table || depth > 8) return;
  for (const [key, raw] of Object.entries(table)) {
    const nested = recordOf(raw);
    // npm nests overrides under a parent: {"a": {".": "1.0.0", "b": "2.0.0"}}
    if (nested) {
      const self = strOf(nested["."]);
      const n = overrideName(key);
      if (self !== null && n) comps.push(overrideComp(n, self, rel));
      overrideComps(Object.fromEntries(Object.entries(nested).filter(([k]) => k !== ".")), rel, comps, depth + 1);
      continue;
    }
    const spec = strOf(raw);
    const n = key === "." ? null : overrideName(key);
    // "-" removes the package (pnpm): nothing is installed
    if (spec !== null && spec.trim() !== "-" && n) comps.push(overrideComp(n, spec, rel));
  }
}

function overrideComp(name: string, spec: string, rel: string): Component {
  const range = spec.trim();
  const alias = npmAlias(range);
  if (alias) return overrideComp(alias.name, alias.range, rel);
  // "$foo" takes the version of the direct dependency foo
  if (range.startsWith("$")) return comp(ECO, name, rel, { spec: "*" });
  if (/^(git|git\+[a-z]+|github|gitlab|bitbucket|file|link|https?):/i.test(range)) return comp(ECO, name, rel, { spec: directSpec(/^(file|link):/i.test(range) ? "file" : /^https?:/i.test(range) ? sourceKind(range) : "git") });
  const version = exactSemver(range);
  return comp(ECO, name, rel, { version, spec: version ? null : range || "*" });
}

/** Workspace globs ("packages/*", "./apps/web"), negations dropped, as refs to package.json files; outside the root counted. */
function workspaceRefs(dir: string, list: unknown, un: Unresolved): ProjectRef[] {
  const refs: ProjectRef[] = [];
  for (const p of Array.isArray(list) ? list : []) {
    if (typeof p !== "string" || !p.trim() || p.startsWith("!")) continue;
    const d = joinRel(dir, p.trim());
    if (d !== null) refs.push({ dir: d, files: ["package.json"] });
    else un.outsideAt(dir, p.trim());
  }
  return refs;
}

export const npmParsers: ParserDef[] = [
  { id: "npm.package-lock", pattern: "package-lock.json", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "package-lock.json", parse: parsePackageLock },
  { id: "npm.shrinkwrap", pattern: "npm-shrinkwrap.json", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "npm-shrinkwrap.json", parse: parsePackageLock },
  { id: "npm.pnpm-lock", pattern: "pnpm-lock.yaml", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "pnpm-lock.yaml", parse: parsePnpmLock },
  { id: "npm.yarn-lock", pattern: "yarn.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "yarn.lock", parse: parseYarnLock },
  { id: "npm.bun-lock", pattern: "bun.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "bun.lock", parse: parseBunLock },
  { id: "npm.deno-lock", pattern: "deno.lock", ecosystem: ECO, kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "deno.lock", parse: parseDenoLock },
  { id: "npm.package-json", pattern: "package.json", ecosystem: ECO, kind: "manifest", role: "manifest", match: (b) => b === "package.json", parse: parsePackageJson },
];
