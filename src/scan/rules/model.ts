// Config rules: internal model shared by every area module.
// A rule is data (id, severity, area, references, cwe) plus a file matcher and a small check function.
// Checks return codes and short params only (Z8), never file content or secret values.

import type { ConfigRuleInfo, Severity } from "../../core/types.ts";

export type RuleSeverity = Exclude<Severity, "unknown">;

export interface RuleContext {
  /** Whether a path (relative to the scan root, forward slashes) is ignored by the repo's .gitignore files. null = unknown (then skip rules that need it). */
  isGitIgnored?: (relPath: string) => boolean | null;
}

/** Normalised view of a path, computed once per file. */
export interface FileInfo {
  /** Path as given, with forward slashes. */
  rel: string;
  /** Lower-cased path with one leading "/", so segment tests like includes("/.github/workflows/") work for relative paths too. */
  path: string;
  /** Lower-cased file name. */
  base: string;
  /** Lower-cased extension with the dot ("" when none or dot-file). */
  ext: string;
  /** Lower-cased name of the parent folder ("" at the root). */
  dir: string;
}

export interface SourceFile {
  info: FileInfo;
  content: string;
  /** Lines without terminators. Lines longer than MAX_LINE are replaced by "" (skipped by regex checks). */
  lines: string[];
  /** Per-file cache for parsed structures shared by several rules of one area. */
  memo: Map<string, unknown>;
}

export interface RuleHit {
  /** 1-based line, or null for a file-level finding. */
  line: number | null;
  params?: Record<string, string | number>;
}

export interface Rule extends ConfigRuleInfo {
  severity: RuleSeverity;
  files: (f: FileInfo) => boolean;
  check: (src: SourceFile, ctx: RuleContext) => RuleHit[];
}

export function memo<T>(src: SourceFile, key: string, make: () => T): T {
  if (src.memo.has(key)) return src.memo.get(key) as T;
  const value = make();
  src.memo.set(key, value);
  return value;
}

export function fileInfo(relPath: string): FileInfo {
  const rel = relPath.replace(/\\/g, "/");
  const path = "/" + rel.toLowerCase().replace(/^\/+/, "");
  const slash = path.lastIndexOf("/");
  const base = path.slice(slash + 1);
  const dirPath = path.slice(0, Math.max(0, slash));
  const dir = dirPath.slice(dirPath.lastIndexOf("/") + 1);
  const dot = base.lastIndexOf(".");
  const ext = dot > 0 ? base.slice(dot) : "";
  return { rel, path, base, ext, dir };
}

export const cwe = (n: number): string => `https://cwe.mitre.org/data/definitions/${n}.html`;

/** Calls fn for every line; collects returned hits. Lines are 1-based in hits. */
export function eachLine(src: SourceFile, fn: (line: string, n: number) => RuleHit | RuleHit[] | null | undefined): RuleHit[] {
  const out: RuleHit[] = [];
  const lines = src.lines;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const r = fn(line, i + 1);
    if (!r) continue;
    if (Array.isArray(r)) out.push(...r);
    else out.push(r);
  }
  return out;
}
