// NuGet (packages.lock.json, *.csproj, packages.config, Directory.Packages.props), Packagist (composer.lock,
// composer.json), RubyGems (Gemfile.lock), Hex (mix.lock), Pub (pubspec.lock), SwiftURL (Package.resolved) and
// CocoaPods (Podfile.lock).

import type { Component } from "../../core/types.ts";
import { parseJson } from "../formats/jsonc.ts";
import { descendants, kidText, parseXml, type XmlElement } from "../formats/xml.ts";
import { parseYaml } from "../formats/yaml.ts";
import { pubHosted, RegistryNotes } from "../registries.ts";
import { arrayOf, comp, directSpec, dirname, out, recordOf, runtime, strOf, Unresolved, versionFromSpec, type ParseContext, type ParseOutput, type ParserDef } from "./common.ts";

// ---------------------------------------------------------------- NuGet

export function parseNugetLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const comps: Component[] = [];
  for (const fw of Object.values(recordOf(j.dependencies) ?? {})) {
    for (const [name, raw] of Object.entries(recordOf(fw) ?? {})) {
      const r = recordOf(raw);
      const type = strOf(r?.type);
      const version = strOf(r?.resolved);
      if (!r || !version || type === "Project") continue;
      comps.push(comp("NuGet", name, rel, { version, direct: type === "Direct" }));
    }
  }
  return out(comps);
}

/** NuGet version attribute: "1.2.3" and "[1.2.3]" are exact; ranges and floating versions are specs. */
function nugetExact(v: string): string | null {
  const t = v.trim();
  const m = /^\[?\s*(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?)\s*\]?$/.exec(t);
  if (!m) return null;
  if (t.startsWith("[") !== t.endsWith("]")) return null;
  return m[1]!;
}

function attrOrChild(el: XmlElement, name: string): string | null {
  return el.attrs[name] ?? kidText(el, name);
}

/** Central package versions from the nearest Directory.Packages.props (this folder or above). */
function centralVersions(rel: string, ctx: ParseContext): Map<string, string> {
  const map = new Map<string, string>();
  let dir = dirname(rel);
  for (let i = 0; i < 32; i++) {
    const p = dir ? `${dir}/Directory.Packages.props` : "Directory.Packages.props";
    const text = ctx.read(p);
    if (text !== null) {
      try {
        for (const pv of descendants(parseXml(text), "PackageVersion")) {
          const id = pv.attrs.Include ?? pv.attrs.Update;
          const v = attrOrChild(pv, "Version");
          if (id && v) map.set(id.toLowerCase(), v);
        }
      } catch {
        // unreadable props: versions stay unknown
      }
      break;
    }
    if (!dir) break;
    dir = dirname(dir);
  }
  return map;
}

export function parseCsproj(content: string, rel: string, ctx: ParseContext): ParseOutput {
  const root = parseXml(content);
  const refs = descendants(root, "PackageReference");
  const central = refs.some((r) => !attrOrChild(r, "Version")) ? centralVersions(rel, ctx) : new Map<string, string>();
  const comps: Component[] = [];
  for (const r of refs) {
    const id = r.attrs.Include ?? r.attrs.Update;
    if (!id || id.includes("$(")) continue;
    const v = attrOrChild(r, "VersionOverride") ?? attrOrChild(r, "Version") ?? central.get(id.toLowerCase()) ?? null;
    const version = v && !v.includes("$(") ? nugetExact(v) : null;
    // PrivateAssets=all marks build-time only packages (analyzers, source generators)
    const priv = (attrOrChild(r, "PrivateAssets") ?? "").toLowerCase();
    comps.push(comp("NuGet", id, rel, { version, spec: version ? null : (v ?? "*"), direct: true, dev: priv === "all" }));
  }
  return out(comps);
}

export function parsePackagesConfig(content: string, rel: string): ParseOutput {
  const root = parseXml(content);
  const comps: Component[] = [];
  for (const p of descendants(root, "package")) {
    const id = p.attrs.id;
    const v = p.attrs.version;
    if (!id || !v) continue;
    comps.push(comp("NuGet", id, rel, { version: nugetExact(v), spec: v, direct: true, dev: p.attrs.developmentDependency === "true" }));
  }
  return out(comps);
}

export function parseDirectoryPackagesProps(content: string, rel: string): ParseOutput {
  // PackageVersion entries only pin versions for projects (resolved from *.csproj); GlobalPackageReference is a real dependency
  const root = parseXml(content);
  const comps: Component[] = [];
  for (const g of descendants(root, "GlobalPackageReference")) {
    const id = g.attrs.Include ?? g.attrs.Update;
    const v = attrOrChild(g, "Version");
    if (!id) continue;
    const version = v ? nugetExact(v) : null;
    comps.push(comp("NuGet", id, rel, { version, spec: version ? null : (v ?? "*"), direct: true, dev: true }));
  }
  return out(comps);
}

export function parseGlobalJson(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  const v = strOf(recordOf(j?.sdk)?.version);
  return out(v ? [runtime("dotnet", rel, v)] : []);
}

// ---------------------------------------------------------------- Packagist

const composerVersion = (v: string) => {
  const t = v.trim().replace(/^v(?=\d)/, "");
  return /^\d+(\.\d+){0,3}([-.]?(alpha|beta|rc|a|b|p|pl|patch)\.?\d*)?$/i.test(t) ? t : null;
};

export function parseComposerLock(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const comps: Component[] = [];
  for (const [section, dev] of [
    ["packages", false],
    ["packages-dev", true],
  ] as const) {
    for (const p of arrayOf(j[section])) {
      const r = recordOf(p);
      const name = strOf(r?.name);
      const v = strOf(r?.version);
      if (!name || !v) continue;
      const version = composerVersion(v);
      comps.push(comp("Packagist", name, rel, { version, spec: version ? null : v, dev }));
    }
  }
  return out(comps);
}

const COMPOSER_PLATFORM = /^(php|php-64bit|php-ipv6|php-zts|php-debug|hhvm|composer|composer-plugin-api|composer-runtime-api|ext-.+|lib-.+)$/i;

export function parseComposerJson(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const comps: Component[] = [];
  for (const [section, dev] of [
    ["require", false],
    ["require-dev", true],
  ] as const) {
    for (const [name, raw] of Object.entries(recordOf(j[section]) ?? {})) {
      const spec = strOf(raw);
      if (!spec) continue;
      if (name.toLowerCase() === "php") {
        if (!dev) comps.push(runtime("php", rel, versionFromSpec(spec), spec));
        continue;
      }
      if (COMPOSER_PLATFORM.test(name) || !name.includes("/")) continue;
      const version = composerVersion(spec);
      comps.push(comp("Packagist", name, rel, { version, spec: version ? null : spec, direct: true, dev }));
    }
  }
  // "path" repositories (a list, or an object keyed by name): local folders, maybe a glob ("packages/*"), that a
  // required package comes from; each one is another project to scan (T-05 b), outside the root it is counted
  const un = new Unresolved();
  // "composer" repositories (a Packagist mirror or a private Satis) and VCS repositories (vcs, git, github, …) are
  // sources other than packagist.org (U-20): informational, the names are still checked against the Packagist data
  const notes = new RegistryNotes(rel, "Packagist");
  const repos = Array.isArray(j.repositories) ? j.repositories : Object.values(recordOf(j.repositories) ?? {});
  for (const raw of repos) {
    const r = recordOf(raw);
    const url = strOf(r?.url);
    const type = strOf(r?.type)?.toLowerCase() ?? "";
    if (type === "path" && url) un.local(dirname(rel), url, ["composer.json"]);
    else if (type === "composer") notes.add("composer", url);
    else if (/^(vcs|git|github|gitlab|bitbucket|git-bitbucket|hg|fossil|svn|perforce)$/.test(type)) notes.add("vcs", url);
    else if (type === "package") notes.add("package", strOf(recordOf(recordOf(r?.package)?.dist)?.url));
  }
  return out(comps, [...un.warnings(rel), ...notes.warnings], un.refs);
}

// ---------------------------------------------------------------- RubyGems

export function parseGemfileLock(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  const direct = new Set<string>();
  let section = "";
  let inSpecs = false;
  const specs: Array<{ name: string; version: string }> = [];
  /** Gems from a GIT section: not RubyGems releases, the name is still checked (T-04). PATH gems are local. */
  const gitGems = new Set<string>();
  let ruby: string | null = null;
  for (const line of content.split(/\r?\n/)) {
    if (/^[A-Z]/.test(line)) {
      section = line.trim();
      inSpecs = false;
      continue;
    }
    if (section === "GEM" || section === "GIT") {
      if (/^ {2}specs:\s*$/.test(line)) {
        inSpecs = true;
        continue;
      }
      const m = inSpecs ? /^ {4}([^\s(]+) \(([^)]+)\)\s*$/.exec(line) : null;
      // platform suffix: "nokogiri (1.15.4-x86_64-linux)"; gem versions never contain "-"
      if (m && section === "GEM") specs.push({ name: m[1]!, version: m[2]!.split("-")[0]! });
      else if (m) gitGems.add(m[1]!);
    } else if (section === "DEPENDENCIES") {
      const m = /^ {2}([^\s(!]+)/.exec(line);
      if (m) direct.add(m[1]!);
    } else if (section === "RUBY VERSION") {
      const m = /ruby (\d+\.\d+(?:\.\d+)?)/.exec(line);
      if (m) ruby = m[1]!;
    }
  }
  for (const s of specs) comps.push(comp("RubyGems", s.name, rel, { version: s.version, direct: direct.has(s.name) }));
  for (const g of gitGems) comps.push(comp("RubyGems", g, rel, { spec: directSpec("git"), direct: direct.has(g) }));
  if (ruby) comps.push(runtime("ruby", rel, ruby));
  return out(comps);
}

/**
 * Gems a Gemfile.lock takes from a git or path source: listed under DEPENDENCIES with "!" (path gems give no
 * component, the code is local).
 */
export function lockSourcedGems(content: string): string[] {
  const names: string[] = [];
  let section = "";
  for (const line of content.split(/\r?\n/)) {
    if (/^[A-Z]/.test(line)) {
      section = line.trim();
      continue;
    }
    if (section !== "DEPENDENCIES") continue;
    const m = /^ {2}([^\s(!]+)!/.exec(line);
    if (m) names.push(m[1]!);
  }
  return names;
}

// ---------------------------------------------------------------- Hex (mix.lock)

export function parseMixLock(content: string, rel: string): ParseOutput {
  const comps: Component[] = [];
  const re = /"([^"]+)"\s*:\s*\{\s*:hex\s*,\s*:"?([A-Za-z0-9_]+)"?\s*,\s*"([^"]+)"/g;
  for (const m of content.matchAll(re)) comps.push(comp("Hex", m[2]!, rel, { version: m[3]! }));
  // git dependencies are not Hex releases: the name is still checked (T-04)
  for (const m of content.matchAll(/"([A-Za-z0-9_]+)"\s*:\s*\{\s*:git\s*,/g)) comps.push(comp("Hex", m[1]!, rel, { spec: directSpec("git") }));
  return out(comps);
}

// ---------------------------------------------------------------- Pub (pubspec.lock)

export function parsePubspecLock(content: string, rel: string): ParseOutput {
  const doc = recordOf(parseYaml(content));
  if (!doc) throw new Error("not_a_mapping");
  const comps: Component[] = [];
  // a hosted package from another server than pub.dev (U-20): informational, the name is checked against pub.dev data
  const notes = new RegistryNotes(rel, "Pub");
  for (const [name, raw] of Object.entries(recordOf(doc.packages) ?? {})) {
    const r = recordOf(raw);
    const version = strOf(r?.version);
    if (!r) continue;
    const dep = strOf(r.dependency) ?? "";
    const flags = { direct: dep.startsWith("direct"), dev: dep === "direct dev" };
    const source = strOf(r.source);
    // git packages are not pub.dev releases: the name is still checked (T-04); path and sdk packages are local
    if (source === "git") comps.push(comp("Pub", name, rel, { spec: directSpec("git"), ...flags }));
    if (!version || source !== "hosted") continue;
    notes.add("hosted", pubHosted(r.description));
    comps.push(comp("Pub", name, rel, { version, ...flags }));
  }
  return out(comps, notes.warnings);
}

// ---------------------------------------------------------------- SwiftURL (Package.resolved, versions 1 to 3)

/** OSV SwiftURL name: the repository URL without scheme, user and ".git" ("github.com/apple/swift-nio"). */
export function swiftUrlName(location: string): string | null {
  let s = location.trim();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/^[^@/]+@/, "");
  // scp-like git@host:org/repo
  s = s.replace(/^([^/:]+):(?!\d)/, "$1/");
  s = s.replace(/\/+$/, "").replace(/\.git$/i, "");
  return /^[A-Za-z0-9.-]+\/[^\s]+$/.test(s) ? s : null;
}

export function parsePackageResolved(content: string, rel: string): ParseOutput {
  const j = recordOf(parseJson(content));
  if (!j) throw new Error("not_an_object");
  const v = Number(j.version);
  if (!(v >= 1 && v <= 3)) throw new Error(`unsupported_version_${String(j.version).slice(0, 10)}`);
  const pins = recordOf(j.object)?.pins ?? j.pins;
  if (!Array.isArray(pins)) throw new Error("no_pins");
  const comps: Component[] = [];
  // a registry pin ("kind": "registry", identity "scope.name") has no repository URL, and OSV names Swift packages
  // by that URL: not checked, so counted (manifest.partial "unnamed:<n>", incomplete), never skipped in silence
  let unnamed = 0;
  for (const raw of pins) {
    const p = recordOf(raw);
    if (!p) continue;
    const kind = strOf(p.kind);
    if (kind === "localSourceControl" || kind === "fileSystem") continue; // the project's own local packages
    if (kind && kind !== "remoteSourceControl") {
      unnamed++;
      continue;
    }
    const location = strOf(p.location) ?? strOf(p.repositoryURL);
    const name = location ? swiftUrlName(location) : null;
    if (!name) {
      unnamed++;
      continue;
    }
    const state = recordOf(p.state);
    const version = strOf(state?.version);
    const branch = strOf(state?.branch);
    const revision = strOf(state?.revision);
    const spec = version ? null : branch ? `branch:${branch}` : revision ? `revision:${revision.slice(0, 40)}` : "*";
    comps.push(comp("SwiftURL", name, rel, { version, spec }));
  }
  return out(comps, unnamed ? [{ code: "manifest.partial", file: rel, detail: `unnamed:${unnamed}` }] : []);
}

// ---------------------------------------------------------------- CocoaPods (Podfile.lock)

/**
 * Podfile.lock: every pod under PODS (subspecs folded into their pod), direct when named under DEPENDENCIES.
 * Ecosystem "CocoaPods": no advisory feed knows it yet, the engine reports that.
 */
export function parsePodfileLock(content: string, rel: string): ParseOutput {
  const pods = new Map<string, string>();
  const direct = new Set<string>();
  let section = "";
  const item = /^ {2}- "?([^"(]+?) \(([^)]+)\)"?:?\s*$/;
  for (const line of content.split(/\r?\n/)) {
    if (/^[A-Z][A-Z ]*:\s*$/.test(line)) {
      section = line.trim().slice(0, -1);
      continue;
    }
    if (section === "PODS") {
      const m = item.exec(line);
      if (m) {
        const name = m[1]!.split("/")[0]!.trim();
        if (name && !pods.has(name)) pods.set(name, m[2]!.trim());
      }
    } else if (section === "DEPENDENCIES") {
      const m = /^ {2}- "?([^"(\s]+)/.exec(line);
      if (m) direct.add(m[1]!.split("/")[0]!);
    }
  }
  if (!pods.size && !/^PODS:/m.test(content)) throw new Error("no_pods_section");
  const comps: Component[] = [];
  for (const [name, version] of pods) comps.push(comp("CocoaPods", name, rel, { version, direct: direct.has(name) }));
  return out(comps);
}

export const otherParsers: ParserDef[] = [
  { id: "nuget.lock", pattern: "packages.lock.json", ecosystem: "NuGet", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "packages.lock.json", parse: parseNugetLock },
  { id: "nuget.project", pattern: "*.csproj", ecosystem: "NuGet", kind: "manifest", role: "manifest", match: (b) => /\.(cs|fs|vb)proj$/i.test(b), parse: parseCsproj },
  { id: "nuget.packages-config", pattern: "packages.config", ecosystem: "NuGet", kind: "manifest", role: "manifest", match: (b) => b === "packages.config", parse: parsePackagesConfig },
  { id: "nuget.central", pattern: "Directory.Packages.props", ecosystem: "NuGet", kind: "manifest", role: "manifest", match: (b) => b === "directory.packages.props", parse: parseDirectoryPackagesProps },
  { id: "dotnet.global-json", pattern: "global.json", ecosystem: null, kind: "config", role: "manifest", match: (b) => b === "global.json", parse: parseGlobalJson },
  { id: "packagist.lock", pattern: "composer.lock", ecosystem: "Packagist", kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "composer.lock", parse: parseComposerLock },
  { id: "packagist.json", pattern: "composer.json", ecosystem: "Packagist", kind: "manifest", role: "manifest", match: (b) => b === "composer.json", parse: parseComposerJson },
  { id: "rubygems.lock", pattern: "Gemfile.lock", ecosystem: "RubyGems", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "gemfile.lock" || b === "gems.locked", parse: parseGemfileLock },
  { id: "hex.lock", pattern: "mix.lock", ecosystem: "Hex", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "mix.lock", parse: parseMixLock },
  { id: "pub.lock", pattern: "pubspec.lock", ecosystem: "Pub", kind: "lockfile", role: "lock", devInfo: true, match: (b) => b === "pubspec.lock", parse: parsePubspecLock },
  { id: "swift.resolved", pattern: "Package.resolved", ecosystem: "SwiftURL", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "package.resolved", parse: parsePackageResolved },
  { id: "cocoapods.lock", pattern: "Podfile.lock", ecosystem: "CocoaPods", kind: "lockfile", role: "lock", devInfo: false, match: (b) => b === "podfile.lock", parse: parsePodfileLock },
];
