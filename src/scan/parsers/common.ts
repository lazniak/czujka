// Shared types and helpers for manifest and lockfile parsers.

import type { Component, ComponentKind, ScanWarning } from "../../core/types.ts";
import { normalizeName, resolveEcosystem } from "../../core/ecosystems.ts";

/** Ecosystem label for runtimes and operating systems found in files (not an OSV ecosystem). */
export const RUNTIME_ECOSYSTEM = "runtime";
/** Ecosystem label for container images (not an OSV ecosystem). */
export const IMAGE_ECOSYSTEM = "container";

export interface ParseContext {
  /** Reads another file of the project (path relative to the scan root, forward slashes). Null when missing, outside the root, a link or too big. */
  read(relPath: string): string | null;
}

/**
 * A folder of the project that a manifest points to (workspaces, members, local path dependencies). The walk lists
 * ordinary folders itself; the scan resolves a reference only when it leads into a skipped folder (T-05 b).
 */
export interface ProjectRef {
  /** Folder relative to the scan root (forward slashes); a segment may hold "*" (workspace globs). */
  dir: string;
  /** Lower-case names of the manifests to read in that folder. */
  files: readonly string[];
}

export interface ParseOutput {
  components: Component[];
  warnings: ScanWarning[];
  refs?: ProjectRef[];
}

export interface ParserDef {
  id: string;
  /** Glob shown in supported(). */
  pattern: string;
  ecosystem: string | null;
  kind: "lockfile" | "manifest" | "config";
  /**
   * Merge role. "lock" components are authoritative for their folder and the folders below;
   * "manifest" components only add what the nearest lock group lacks, plus direct/dev flags.
   */
  role: "lock" | "manifest";
  /** True when the lock format itself tells dev from prod (then manifests do not override dev). */
  devInfo?: boolean;
  /** base: file name, rel: path relative to the root with forward slashes; both in lower case (findParser). */
  match(base: string, rel: string): boolean;
  parse(content: string, rel: string, ctx: ParseContext): ParseOutput;
}

const PURL_TYPES: Record<string, string> = {};

function enc(s: string): string {
  return encodeURIComponent(s).replace(/%3A/gi, ":");
}

/** Package URL (https://github.com/package-url/purl-spec) for a registry package with a known version. */
export function purlOf(ecosystem: string, name: string, version: string | null): string | null {
  if (!version) return null;
  const info = resolveEcosystem(ecosystem);
  const type = info?.purl ?? PURL_TYPES[ecosystem];
  if (!type) return null;
  let path: string;
  switch (info?.id) {
    case "Maven": {
      const [g, a] = name.split(":");
      if (!g || !a) return null;
      path = `${g.split("/").map(enc).join("/")}/${enc(a)}`;
      break;
    }
    case "npm":
      path = name.startsWith("@") ? `%40${name.slice(1).split("/").map(enc).join("/")}` : enc(name);
      break;
    default:
      path = name.split("/").map(enc).join("/");
  }
  return `pkg:${type}/${path}@${enc(version)}`;
}

export interface CompOpts {
  version?: string | null;
  spec?: string | null;
  kind?: ComponentKind;
  direct?: boolean;
  dev?: boolean;
}

/**
 * Removes credentials from any text that may hold a URL or an image reference (U-27): "scheme://user:pass@host"
 * and "user:pass@host/..." become "***@host". Results, specs and warnings never carry a password or token.
 */
export function redactCredentials(s: string): string {
  if (!s.includes("@")) return s;
  // bounded quantifiers: linear in the length of s
  return s
    .replace(/([a-z][a-z0-9+.-]{0,30}:\/\/)[^\s/?#@]{0,1024}@/gi, "$1***@")
    .replace(/(^|[\s"'=(,])[^\s/@:"'=(,]{1,256}:[^\s/@"']{1,1024}@(?=[^\s@]{0,256}[./:])/g, "$1***@");
}

/** Builds a component with a normalised name (core/ecosystems normalizeName) and a purl when possible. */
export function comp(ecosystem: string, name: string, sourceFile: string, o: CompOpts = {}): Component {
  const kind = o.kind ?? "package";
  const n = kind === "package" || kind === "action" ? normalizeName(ecosystem, name) : name;
  const version = o.version && o.version.trim() ? o.version.trim() : null;
  const spec = o.spec?.trim() || null;
  const c: Component = {
    ecosystem,
    name: n,
    version,
    spec: version ? null : spec && redactCredentials(spec),
    kind,
    sourceFile,
    direct: o.direct ?? false,
    dev: o.dev ?? false,
  };
  const p = kind === "package" || kind === "action" ? purlOf(ecosystem, n, version) : null;
  if (p) c.purl = p;
  return c;
}

export function out(components: Component[] = [], warnings: ScanWarning[] = [], refs?: ProjectRef[]): ParseOutput {
  return refs?.length ? { components, warnings, refs } : { components, warnings };
}

/**
 * Spec of a dependency taken from outside the registry (T-04). The engine treats it like "no version": a
 * malicious-package record of the name matches every version. Only the kind of source is kept, never the URL
 * (it may carry credentials).
 */
export type DirectSource = "git" | "url" | "file" | "patch";
export const directSpec = (kind: DirectSource) => `direct:${kind}`;

/** Kind of a non-registry reference: git when the URL names a VCS, file for file: URLs and paths, url otherwise. */
export function sourceKind(ref: string): DirectSource {
  const r = ref.trim().toLowerCase();
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|ssh:\/\/|git@)/.test(r) || /\.git([#?/]|$)/.test(r) || /^(hg|svn|bzr)\+/.test(r)) return "git";
  // a scheme has two letters at least, so "C:\x.whl" is a path
  if (r.startsWith("file:") || !/^[a-z][a-z0-9+.-]+:/.test(r)) return "file";
  return "url";
}

/** Archive file names package managers install from (wheels, sdists, npm tarballs). */
export const ARCHIVE = /\.(whl|tar\.gz|tgz|tar\.bz2|tar\.xz|tar|zip)$/i;

/**
 * Folder of a local path dependency relative to the scan root, or null when it lies outside the root (absolute,
 * home-relative, "..", file:///). "file:" prefixes are accepted.
 */
export function localTarget(fromDir: string, target: string): string | null {
  let t = target.trim();
  if (/^file:\/\//i.test(t)) return null;
  t = t.replace(/^file:/i, "");
  if (!t || t.startsWith("~") || /^[\\/]/.test(t) || /^[A-Za-z]:/.test(t)) return null;
  return joinRel(fromDir, t.replace(/[\\/]+$/, "") || ".");
}

/**
 * Collects what a manifest points to but the parser cannot turn into a component (T-04): references without a
 * readable package name and local folders outside the scan root. Local folders inside the root become refs: the
 * walk scans them (or the scan reads them when they sit in a skipped folder).
 */
export class Unresolved {
  unnamed = 0;
  outside = 0;
  readonly refs: ProjectRef[] = [];
  /** Where each outside folder is, as the manifest wrote it (at most MAX_OUTSIDE_REFS; more: none is known). */
  readonly outsideRefs: OutsideRef[] = [];

  /**
   * A local folder dependency declared in a manifest in `fromDir`; `files` are the manifests to look for there. `name`
   * is the package name the manifest gives it (Cargo: the lockfile records a path crate by name only).
   */
  local(fromDir: string, target: string, files: readonly string[], name?: string): void {
    const dir = localTarget(fromDir, target);
    if (dir === null) this.outsideAt(fromDir, target, name);
    else this.refs.push({ dir, files });
  }

  /** One folder outside the root (a local dependency or a workspace member), counted and remembered. */
  outsideAt(fromDir: string, target: string, name?: string): void {
    this.outside++;
    if (this.outsideRefs.length < MAX_OUTSIDE_REFS) this.outsideRefs.push(name ? { from: fromDir, target, name } : { from: fromDir, target });
  }

  /** manifest.partial warnings for `rel` (the scan drops "outside:" ones when a lockfile next to or above names them). */
  warnings(rel: string): ScanWarning[] {
    const w: ScanWarning[] = [];
    if (this.unnamed) w.push({ code: "manifest.partial", file: rel, detail: `unnamed:${this.unnamed}` });
    if (this.outside) {
      const o: ScanWarning = { code: "manifest.partial", file: rel, detail: `outside:${this.outside}` };
      if (this.outsideRefs.length === this.outside) OUTSIDE_REFS.set(o, [...this.outsideRefs]);
      w.push(o);
    }
    return w;
  }
}

/** A local folder outside the scan root: the manifest's folder (relative to the root), the path as written, a name. */
export interface OutsideRef {
  from: string;
  target: string;
  name?: string;
}

const MAX_OUTSIDE_REFS = 200;
/** The folders behind a manifest.partial "outside:" warning (kept off the warning itself, which is stored as is). */
const OUTSIDE_REFS = new WeakMap<ScanWarning, readonly OutsideRef[]>();

/** The outside folders an "outside:" warning counts, or undefined when they are not all known (U-13). */
export function outsideRefsOf(w: ScanWarning): readonly OutsideRef[] | undefined {
  return OUTSIDE_REFS.get(w);
}

export function strOf(v: unknown): string | null {
  return typeof v === "string" ? v : typeof v === "number" ? String(v) : null;
}

export function recordOf(v: unknown): Record<string, unknown> | null {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

export function arrayOf(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

export function basename(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i < 0 ? rel : rel.slice(i + 1);
}

export function dirname(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i < 0 ? "" : rel.slice(0, i);
}

/** Joins a relative path to a folder; null when the result would leave the root. */
export function joinRel(dir: string, target: string): string | null {
  // "\\host\share" and "\x" are absolute too (U-03): checked after the separators are unified
  if (/^[\\/]/.test(target) || /^[A-Za-z]:/.test(target) || target.includes("\0")) return null;
  const parts = dir ? dir.split("/") : [];
  for (const seg of target.replace(/\\/g, "/").split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(seg);
  }
  return parts.join("/");
}

/** "18", "v18.17.0", "^18", "~3.11", "18.x", "=3.11.4" -> numeric version; ranges like ">=14" -> null. */
export function versionFromSpec(spec: string | null | undefined): string | null {
  if (!spec) return null;
  const m = /^\s*[v=^~]?\s*v?(\d+(?:\.\d+){0,3})(?:\.[x*])*\s*$/i.exec(spec);
  return m ? m[1]! : null;
}

/** Exact semver-like version ("1.2.3", "=1.2.3", "v1.2.3-rc.1"); null for ranges. */
export function exactSemver(spec: string): string | null {
  const m = /^\s*[=v]?\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*$/.exec(spec);
  return m ? m[1]! : null;
}

/** Runtime or OS component (EOL matching by endoflife.date slug). */
export function runtime(product: string, sourceFile: string, version: string | null, spec: string | null = null, kind: ComponentKind = "runtime"): Component {
  return comp(RUNTIME_ECOSYSTEM, product, sourceFile, { version, spec: version ? null : spec, kind, direct: true });
}

/** Breadth-first reachability over a name graph. */
export function reach(roots: Iterable<string>, edges: (node: string) => Iterable<string>, limit = 500_000): Set<string> {
  const seen = new Set<string>();
  const queue: string[] = [];
  for (const r of roots) if (!seen.has(r)) {
    seen.add(r);
    queue.push(r);
  }
  for (let i = 0; i < queue.length && seen.size < limit; i++) {
    for (const n of edges(queue[i]!)) {
      if (!seen.has(n)) {
        seen.add(n);
        queue.push(n);
      }
    }
  }
  return seen;
}

/** Dev flag from reachability: dev only when not reachable from production roots but reachable from dev roots. */
export function devFlag(node: string, prod: Set<string>, dev: Set<string>): boolean {
  return !prod.has(node) && dev.has(node);
}
