// Config rules ("crosskonfiguracja"): registry and the API the scanner core uses.
// Rules are data plus a small check; they return codes and short redacted params, never file content (Z8).

import type { ConfigHit, ConfigRuleInfo } from "../../core/types.ts";
import { actionsRules } from "./actions.ts";
import { composeRules } from "./compose.ts";
import { dockerRules } from "./docker.ts";
import { generalRules } from "./general.ts";
import { k8sRules } from "./k8s.ts";
import { fileInfo, type Rule, type RuleContext, type RuleHit, type SourceFile } from "./model.ts";
import { nginxRules } from "./nginx.ts";
import { npmRules } from "./npm.ts";
import { pythonRules } from "./python.ts";
import { secretsRules } from "./secrets.ts";
import { sshRules } from "./ssh.ts";
import { terraformRules } from "./terraform.ts";
import { redactCredentials } from "../parsers/common.ts";
import { splitLines } from "./text.ts";

export type { RuleContext } from "./model.ts";

/** Files bigger than this are skipped, except lockfiles read by the npm rules. */
export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_LOCKFILE_BYTES = 32 * 1024 * 1024;
const MAX_CONTENT_CHARS = 64 * 1024 * 1024;
const MAX_PARAM_CHARS = 120;
const MAX_HITS_PER_RULE = 500;

const RULES: Rule[] = [
  ...dockerRules,
  ...composeRules,
  ...actionsRules,
  ...secretsRules,
  ...npmRules,
  ...pythonRules,
  ...sshRules,
  ...nginxRules,
  ...k8sRules,
  ...terraformRules,
  ...generalRules,
].sort((a, b) => (a.area === b.area ? (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) : a.area < b.area ? -1 : 1));

/** Metadata of every rule, stable order (area, then id). */
export function ruleInfos(): ConfigRuleInfo[] {
  return RULES.map((r) => {
    const info: ConfigRuleInfo = { id: r.id, severity: r.severity, area: r.area, references: [...r.references] };
    if (r.cwe) info.cwe = r.cwe;
    return info;
  });
}

const isLockfile = (base: string): boolean => base === "package-lock.json" || base === "npm-shrinkwrap.json";

/** Cheap pre-filter for the folder walker: true when some rule may want to read this file. relPath uses forward slashes (may also be an absolute path). size in bytes. */
export function wantsFile(relPath: string, size: number): boolean {
  if (typeof relPath !== "string" || relPath === "") return false;
  const f = fileInfo(relPath);
  const bytes = Number.isFinite(size) && size > 0 ? size : 0;
  if (bytes > (isLockfile(f.base) ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES)) return false;
  if (/\.min\.(?:js|mjs|cjs|css)$/.test(f.base) || f.ext === ".map") return false;
  return RULES.some((r) => r.files(f));
}

/**
 * V-04: what a file too big for the rules would have been for them, size aside: "config" when a deployment area reads
 * it by name (Dockerfile, compose, workflow, nginx, sshd, Terraform, pip settings), "k8s" when only the Kubernetes
 * rules would (any YAML: the content decides), "other" for the rest (secrets and general rules); null when no rule
 * reads it at any size. probed: a file found by the probe of a skipped folder, where only deployment areas read.
 */
export function oversizedRuleFile(relPath: string, probed = false): "config" | "k8s" | "other" | null {
  if (typeof relPath !== "string" || relPath === "") return null;
  const f = fileInfo(relPath);
  if (/\.min\.(?:js|mjs|cjs|css)$/.test(f.base) || f.ext === ".map") return null;
  const areas = new Set(RULES.filter((r) => r.files(f)).map((r) => r.area));
  if ([...areas].some((a) => CONFIG_AREAS.has(a) && a !== "k8s")) return "config";
  if (areas.has("k8s")) return "k8s";
  return areas.size > 0 && !probed ? "other" : null;
}

/** Areas whose rules read configuration files by name (not every source file): read also in skipped folders (U-19). */
const CONFIG_AREAS = new Set(["actions", "compose", "docker", "k8s", "nginx", "ssh", "terraform", "python"]);

/**
 * wantsFile narrowed to configuration files a deployment uses (Dockerfile, compose, workflows, Kubernetes, nginx,
 * sshd, Terraform, pip settings): the probe of a skipped folder (dist/, build/ …) returns these too (U-19), source
 * files there stay unread.
 */
export function wantsConfigFile(relPath: string, size: number): boolean {
  if (!wantsFile(relPath, size)) return false;
  const f = fileInfo(relPath);
  return RULES.some((r) => CONFIG_AREAS.has(r.area) && r.files(f));
}

/** Disabled set accepts rule ids, area names ("docker") and area wildcards ("docker.*"). */
function disabledSet(list: string[] | undefined): (r: Rule) => boolean {
  if (!list || list.length === 0) return () => false;
  const set = new Set(list.map((s) => String(s).trim().toLowerCase()));
  return (r) => set.has(r.id) || set.has(r.area) || set.has(`${r.area}.*`);
}

function looksBinary(text: string): boolean {
  const head = text.length > 8192 ? text.slice(0, 8192) : text;
  return head.includes("\u0000");
}

function sanitizeParams(params: RuleHit["params"]): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  if (!params) return out;
  for (const [k, v] of Object.entries(params)) {
    if (!/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(k)) continue;
    if (typeof v === "number") {
      if (Number.isFinite(v)) out[k] = v;
    } else if (typeof v === "string") {
      // credentials in an image name, a dependency URL or a host value never leave the rule (U-27)
      // eslint-disable-next-line no-control-regex
      const s = redactCredentials(v.slice(0, MAX_PARAM_CHARS + 2048).replace(/[\u0000-\u001f\u007f]/g, " "));
      out[k] = s.length > MAX_PARAM_CHARS ? s.slice(0, MAX_PARAM_CHARS) : s;
    }
  }
  return out;
}

/**
 * Runs every rule that applies to the file. Never throws. Hits sorted by line. A rule that throws (stack overflow,
 * a bug, hostile input) is reported through onError with its id (U-26): the caller turns it into rule.crashed, which
 * marks the scan incomplete, because the findings of that rule on that file are unknown, not absent.
 */
export function runRules(
  relPath: string,
  content: string,
  opts?: { disabledRules?: string[]; context?: RuleContext; onError?: (ruleId: string) => void },
): ConfigHit[] {
  const onError = (id: string) => {
    try {
      opts?.onError?.(id);
    } catch {
      // the callback never breaks the rules
    }
  };
  try {
    if (typeof relPath !== "string" || typeof content !== "string") return [];
    if (content.length > MAX_CONTENT_CHARS) {
      onError("*:too_large");
      return [];
    }
    const info = fileInfo(relPath);
    const disabled = disabledSet(opts?.disabledRules);
    const applicable = RULES.filter((r) => !disabled(r) && r.files(info));
    if (applicable.length === 0) return [];
    const text = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
    if (looksBinary(text)) return [];
    const src: SourceFile = { info, content: text, lines: splitLines(text), memo: new Map() };
    const ctx = opts?.context ?? {};
    const out: ConfigHit[] = [];
    const seen = new Set<string>();
    for (const rule of applicable) {
      let hits: RuleHit[];
      try {
        hits = rule.check(src, ctx);
      } catch {
        onError(rule.id);
        continue;
      }
      let count = 0;
      for (const h of hits) {
        if (count >= MAX_HITS_PER_RULE) break;
        const line = typeof h.line === "number" && Number.isInteger(h.line) && h.line >= 1 && h.line <= src.lines.length ? h.line : null;
        const params = sanitizeParams(h.params);
        const key = `${rule.id}\u0000${line}\u0000${JSON.stringify(params)}`;
        if (seen.has(key)) continue;
        seen.add(key);
        count++;
        out.push({ ruleId: rule.id, severity: rule.severity, file: info.rel, line, params });
      }
    }
    out.sort((a, b) => {
      const la = a.line ?? Number.MAX_SAFE_INTEGER;
      const lb = b.line ?? Number.MAX_SAFE_INTEGER;
      if (la !== lb) return la - lb;
      return a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0;
    });
    return out;
  } catch {
    onError("*");
    return [];
  }
}

