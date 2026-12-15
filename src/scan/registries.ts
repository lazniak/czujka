// Packages installed from somewhere else than the public registry (U-20, security review 4). Informational notes,
// never a closed gate: Czujka still checks the names and versions against the public advisory data, and a package
// of the same name on a private or mirror server may be a different package. The note says where it comes from.
//
// manifest.custom_registry (detail "<option>:<host>", only the host of the URL, never its user info, path or query)
// and manifest.dependency_override (detail "patch:<count>" for Cargo [patch]/[replace], "overrides:<count>" for uv
// override-dependencies) are both outside INCOMPLETE_WARNING_CODES, like the requirements.txt index note.

import type { ScanWarning } from "../core/types.ts";
import { parseToml } from "./formats/toml.ts";
import { parseYaml } from "./formats/yaml.ts";
import { arrayOf, basename, recordOf, strOf } from "./parsers/common.ts";

/** Most custom_registry notes one file gives (one per option and host). */
const MAX_NOTES_PER_FILE = 10;

/** Default registries per ecosystem: a URL on one of these hosts (and path, for the crates.io git index) is no note. */
export type RegistryEcosystem = "npm" | "crates.io" | "RubyGems" | "Pub" | "Maven" | "PyPI" | "Packagist";

const OFFICIAL: Record<RegistryEcosystem, (u: URL) => boolean> = {
  npm: (u) => u.hostname === "registry.npmjs.org" || u.hostname === "registry.yarnpkg.com",
  // sparse index and the git index (registry+https://github.com/rust-lang/crates.io-index)
  "crates.io": (u) => u.hostname === "index.crates.io" || u.hostname === "static.crates.io" || (u.hostname === "github.com" && /^\/rust-lang\/crates\.io-index\/?$/i.test(u.pathname)),
  RubyGems: (u) => u.hostname === "rubygems.org" || u.hostname === "www.rubygems.org" || u.hostname === "index.rubygems.org",
  Pub: (u) => u.hostname === "pub.dev" || u.hostname === "pub.dartlang.org",
  // Maven Central, and the two public repositories Gradle builds name by function (google(), gradlePluginPortal())
  Maven: (u) =>
    u.hostname === "repo.maven.apache.org" ||
    u.hostname === "repo1.maven.org" ||
    u.hostname === "maven.google.com" ||
    (u.hostname === "dl.google.com" && /^\/dl\/android\/maven2\/?$/i.test(u.pathname)) ||
    (u.hostname === "plugins.gradle.org" && /^\/m2\/?$/i.test(u.pathname)),
  PyPI: (u) => u.hostname === "pypi.org" || u.hostname === "files.pythonhosted.org",
  Packagist: (u) => u.hostname === "packagist.org" || u.hostname === "repo.packagist.org",
};

/**
 * Host of a registry reference for a note: the host name of a URL; an environment variable as written ("${REG}",
 * "%REG%"), because the reader cannot know its value; "local" for anything else (a folder, a relative path).
 */
export function registryHost(ref: string): string {
  const t = ref.trim();
  try {
    const u = new URL(t);
    if (u.hostname) return u.hostname.slice(0, 100);
  } catch {
    // not a URL
  }
  const v = /^(\$\{[A-Za-z_][\w.-]{0,80}\}|\$[A-Za-z_]\w{0,80}|%[A-Za-z_]\w{0,80}%)/.exec(t);
  return v ? v[1]! : "local";
}

/** True when the reference is a URL of the ecosystem's public registry. */
export function isOfficialRegistry(ecosystem: RegistryEcosystem, ref: string): boolean {
  try {
    const u = new URL(ref.trim());
    u.hostname = u.hostname.toLowerCase();
    return OFFICIAL[ecosystem](u);
  } catch {
    return false;
  }
}

/** Collects custom_registry notes of one file: one per (option, host), at most MAX_NOTES_PER_FILE. */
export class RegistryNotes {
  private readonly seen = new Set<string>();
  readonly warnings: ScanWarning[] = [];

  constructor(
    private readonly rel: string,
    private readonly ecosystem: RegistryEcosystem,
  ) {}

  /** A package source given by `option` (index-url, registry, source, hosted, repository …) pointing to `ref`. */
  add(option: string, ref: string | null | undefined): void {
    if (typeof ref !== "string" || !ref.trim() || isOfficialRegistry(this.ecosystem, ref)) return;
    const detail = `${option}:${registryHost(ref)}`;
    if (this.seen.has(detail) || this.seen.size >= MAX_NOTES_PER_FILE) return;
    this.seen.add(detail);
    this.warnings.push({ code: "manifest.custom_registry", file: this.rel, detail });
  }
}

/** manifest.dependency_override note: `kind` "patch" (Cargo) or "overrides" (uv), `count` entries. */
export function overrideNote(rel: string, kind: "patch" | "overrides", count: number): ScanWarning[] {
  return count > 0 ? [{ code: "manifest.dependency_override", file: rel, detail: `${kind}:${count}` }] : [];
}

// ---------------------------------------------------------------- files no parser reads

/** Configuration files that choose a registry, and manifests no parser reads, that the scan reads for notes. */
const CONFIG_FILES = new Set([".npmrc", ".yarnrc.yml", ".yarnrc.yaml", "bunfig.toml", "gemfile", "gems.rb", "pubspec.yaml"]);

/** True for a file registryConfigNotes reads (name compared in lower case). */
export function isRegistryConfigFile(rel: string): boolean {
  return CONFIG_FILES.has(basename(rel).toLowerCase());
}

/** Value of an .npmrc line: quotes removed. */
const npmrcValue = (v: string) => v.trim().replace(/^(["'])(.*)\1$/, "$2");

/**
 * custom_registry notes of a registry configuration file or a manifest no parser reads: .npmrc (registry=,
 * @scope:registry=), .yarnrc.yml (npmRegistryServer, npmScopes.<scope>.npmRegistryServer), bunfig.toml ([install]
 * registry, [install.scopes]), Gemfile and gems.rb (source), pubspec.yaml (hosted). A file that does not parse gives
 * no note: the package manager refuses it too, and the files it would install from are judged on their own.
 */
export function registryConfigNotes(rel: string, text: string): ScanWarning[] {
  const name = basename(rel).toLowerCase();
  try {
    switch (name) {
      case ".npmrc": {
        const notes = new RegistryNotes(rel, "npm");
        for (const raw of text.split(/\r?\n/)) {
          const line = raw.trim();
          if (!line || line.startsWith("#") || line.startsWith(";")) continue;
          const eq = line.indexOf("=");
          if (eq <= 0) continue;
          const key = line.slice(0, eq).trim().toLowerCase();
          if (key === "registry") notes.add("registry", npmrcValue(line.slice(eq + 1)));
          else if (/^@[^:]{1,214}:registry$/.test(key)) notes.add("scope", npmrcValue(line.slice(eq + 1)));
        }
        return notes.warnings;
      }
      case ".yarnrc.yml":
      case ".yarnrc.yaml": {
        const doc = recordOf(parseYaml(text));
        const notes = new RegistryNotes(rel, "npm");
        notes.add("npmRegistryServer", strOf(doc?.npmRegistryServer));
        for (const scope of Object.values(recordOf(doc?.npmScopes) ?? {})) notes.add("scope", strOf(recordOf(scope)?.npmRegistryServer));
        return notes.warnings;
      }
      case "bunfig.toml": {
        const install = recordOf(recordOf(parseToml(text))?.install);
        const notes = new RegistryNotes(rel, "npm");
        const url = (v: unknown) => strOf(v) ?? strOf(recordOf(v)?.url);
        notes.add("registry", url(install?.registry));
        for (const scope of Object.values(recordOf(install?.scopes) ?? {})) notes.add("scope", url(scope));
        return notes.warnings;
      }
      case "gemfile":
      case "gems.rb": {
        const notes = new RegistryNotes(rel, "RubyGems");
        for (const raw of text.split(/\r?\n/)) {
          // source "url", source("url"), source 'url' do … end; the old symbol form (source :rubygems) is the default
          const m = /^\s*source\s{0,20}\(?\s{0,20}(["'])([^"'\r\n]{1,2000})\1/.exec(raw);
          if (m) notes.add("source", m[2]!);
        }
        return notes.warnings;
      }
      case "pubspec.yaml": {
        const doc = recordOf(parseYaml(text));
        const notes = new RegistryNotes(rel, "Pub");
        for (const key of ["dependencies", "dev_dependencies", "dependency_overrides"]) {
          for (const v of Object.values(recordOf(doc?.[key]) ?? {})) notes.add("hosted", pubHosted(recordOf(v)?.hosted));
        }
        return notes.warnings;
      }
    }
  } catch {
    // not readable: see the doc comment
  }
  return [];
}

/** URL of a pub "hosted" source: a string, or a map with url (older pubspecs: {name, url}). */
export function pubHosted(v: unknown): string | null {
  return strOf(v) ?? strOf(recordOf(v)?.url);
}

/** Count of the crates a Cargo [patch.<source>] table set and a [replace] table name. */
export function cargoPatchCount(t: Record<string, unknown>): number {
  let n = 0;
  for (const src of Object.values(recordOf(t.patch) ?? {})) n += Object.keys(recordOf(src) ?? {}).length;
  n += Object.keys(recordOf(t.replace) ?? {}).length;
  return n;
}

/** Entries of uv override-dependencies ([tool.uv]). */
export function uvOverrideCount(uv: Record<string, unknown> | null): number {
  return arrayOf(uv?.["override-dependencies"]).filter((x) => typeof x === "string" && x.trim() !== "").length;
}
