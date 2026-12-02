// GitHub Actions workflow rules (.github/workflows/*.yml).

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip, falsy, pipesDownloadToShell, unquote } from "./text.ts";
import { childrenEnd, enclosingItem, isBlockScalar, itemEnd, parseYaml, type YLine } from "./yaml.ts";

export function isWorkflow(f: FileInfo): boolean {
  return f.path.includes("/.github/workflows/") && (f.ext === ".yml" || f.ext === ".yaml");
}

const ys = (src: SourceFile): YLine[] => memo(src, "yaml", () => parseYaml(src.lines));

const sig = (y: YLine): boolean => !y.blank && !y.scalar;

interface UsesRef {
  y: YLine;
  i: number;
  action: string;
  ref: string;
}

function usesRefs(src: SourceFile): UsesRef[] {
  return memo(src, "actions.uses", () => {
    const out: UsesRef[] = [];
    const lines = ys(src);
    for (let i = 0; i < lines.length; i++) {
      const y = lines[i] as YLine;
      if (!sig(y) || y.key !== "uses") continue;
      const v = unquote(y.value);
      if (v === "" || v.startsWith("./") || v.startsWith("docker://") || v.includes("${{")) continue;
      const at = v.lastIndexOf("@");
      if (at <= 0) continue;
      out.push({ y, i, action: v.slice(0, at), ref: v.slice(at + 1) });
    }
    return out;
  });
}

const isCheckout = (u: UsesRef): boolean => u.action.toLowerCase() === "actions/checkout";

/** Lines of the step that holds line i. */
function stepRange(lines: YLine[], i: number): [number, number] {
  const d = enclosingItem(lines, i);
  if (d < 0) return [i, childrenEnd(lines, i)];
  return [d, itemEnd(lines, d)];
}

function topLevel(lines: YLine[], key: string): number {
  return lines.findIndex((y) => sig(y) && y.indent === 0 && !y.dash && y.key === key);
}

const PR_HEAD = /github\.event\.pull_request\.head\.(?:sha|ref|repo\.full_name)|github\.head_ref|refs\/pull\//;

/** github.* expressions an outside contributor controls (titles, bodies, branch names, commit messages, ...). */
function isUntrusted(path: string): boolean {
  if (path === "github.head_ref") return true;
  if (!path.startsWith("github.event.")) return false;
  return (
    /\.(?:title|body|message|page_name|head_branch|default_branch)$/.test(path) ||
    /\.(?:author|committer)\.(?:name|email)$/.test(path) ||
    /\.pull_request\.head\.(?:ref|label)$/.test(path)
  );
}

/** Untrusted github.* paths inside ${{ }} expressions of one text line. */
function untrustedExpressions(text: string): string[] {
  const found: string[] = [];
  let from = 0;
  for (let guard = 0; guard < 200; guard++) {
    const start = text.indexOf("${{", from);
    if (start < 0) break;
    let end = text.indexOf("}}", start + 3);
    if (end < 0) end = Math.min(text.length, start + 400);
    const expr = text.slice(start + 3, Math.min(end, start + 400));
    for (const m of expr.matchAll(/\bgithub\.(head_ref|event(?:\.[A-Za-z0-9_*-]{1,80}|\[[^\]]{1,40}\]){1,12})/g)) {
      const path = ("github." + (m[1] as string)).replace(/\[[^\]]{1,40}\]/g, ".*");
      if (isUntrusted(path) && !found.includes(path)) found.push(path);
    }
    from = end + 2;
  }
  return found;
}

/** Workflow triggers on pull_request_target. */
function onPrTarget(lines: YLine[]): boolean {
  const on = topLevel(lines, "on");
  if (on < 0) return false;
  const end = childrenEnd(lines, on);
  for (let j = on; j < end; j++) {
    const y = lines[j] as YLine;
    if (!sig(y)) continue;
    if (y.key === "pull_request_target" || /\bpull_request_target\b/.test(y.value)) return true;
  }
  return false;
}

/** Text lines of run:/script: steps, with their 0-based line index. */
function scriptLines(src: SourceFile): Array<{ n: number; text: string }> {
  return memo(src, "actions.scripts", () => {
    const out: Array<{ n: number; text: string }> = [];
    const lines = ys(src);
    for (let i = 0; i < lines.length; i++) {
      const y = lines[i] as YLine;
      if (!sig(y) || (y.key !== "run" && y.key !== "script")) continue;
      if (isBlockScalar(y)) {
        for (let j = i + 1; j < lines.length && (lines[j] as YLine).scalar; j++) {
          const s = lines[j] as YLine;
          out.push({ n: s.n, text: src.lines[s.n] ?? "" });
        }
      } else out.push({ n: y.n, text: y.value });
    }
    return out;
  });
}

const base = { area: "actions", files: isWorkflow } as const;

export const actionsRules: Rule[] = [
  {
    ...base,
    id: "actions.unpinned_action",
    severity: "medium",
    cwe: "CWE-829",
    references: [REF.ghThirdParty, REF.owaspCicd],
    check: (src) => unpinned(src, false),
  },
  {
    ...base,
    id: "actions.unpinned_first_party",
    severity: "low",
    cwe: "CWE-829",
    references: [REF.ghThirdParty, REF.owaspCicd],
    check: (src) => unpinned(src, true),
  },
  {
    ...base,
    id: "actions.pr_target_checkout",
    severity: "critical",
    cwe: "CWE-829",
    references: [REF.ghPrTarget, REF.ghPwnRequests, REF.ghSecureUse],
    check(src) {
      const lines = ys(src);
      if (!onPrTarget(lines)) return [];
      const out: RuleHit[] = [];
      for (const u of usesRefs(src)) {
        if (!isCheckout(u)) continue;
        const [a, b] = stepRange(lines, u.i);
        for (let j = a; j < b; j++) {
          const y = lines[j] as YLine;
          if (sig(y) && (y.key === "ref" || y.key === "repository") && PR_HEAD.test(y.value)) {
            out.push({ line: y.n + 1 });
            break;
          }
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "actions.permissions_write_all",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.ghPermissions, REF.ghSecureUse, REF.owaspCicd],
    check(src) {
      return ys(src)
        .filter((y) => sig(y) && y.key === "permissions" && unquote(y.value) === "write-all")
        .map((y) => ({ line: y.n + 1 }));
    },
  },
  {
    ...base,
    id: "actions.no_permissions",
    severity: "medium",
    cwe: "CWE-250",
    references: [REF.ghPermissions, REF.ghSecureUse, REF.owaspCicd],
    check(src) {
      const lines = ys(src);
      if (topLevel(lines, "permissions") >= 0) return [];
      const jobs = topLevel(lines, "jobs");
      if (jobs < 0) return [];
      const end = childrenEnd(lines, jobs);
      let jobIndent = -1;
      for (let j = jobs + 1; j < end; j++) {
        const y = lines[j] as YLine;
        if (!sig(y)) continue;
        if (jobIndent < 0) jobIndent = y.indent;
        if (y.indent !== jobIndent || y.dash || y.key === null) continue;
        const jobEnd = childrenEnd(lines, j);
        let childIndent = -1;
        let has = false;
        for (let k = j + 1; k < jobEnd; k++) {
          const c = lines[k] as YLine;
          if (!sig(c)) continue;
          if (childIndent < 0) childIndent = c.indent;
          if (c.indent === childIndent && c.key === "permissions") {
            has = true;
            break;
          }
        }
        if (!has) return [{ line: null }];
      }
      return [];
    },
  },
  {
    ...base,
    id: "actions.script_injection",
    severity: "high",
    cwe: "CWE-78",
    references: [REF.ghScriptInjection, REF.ghUntrustedInput, REF.owaspCmdInjection],
    check(src) {
      const out: RuleHit[] = [];
      for (const s of scriptLines(src)) {
        if (!s.text.includes("${{")) continue;
        for (const expr of untrustedExpressions(s.text)) out.push({ line: s.n + 1, params: { expression: clip(expr) } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "actions.self_hosted_runner",
    severity: "low",
    references: [REF.ghSelfHosted, REF.ghRunsOn],
    check(src) {
      const lines = ys(src);
      const out: RuleHit[] = [];
      for (let i = 0; i < lines.length; i++) {
        const y = lines[i] as YLine;
        if (!sig(y) || y.key !== "runs-on") continue;
        let hit = /\bself-hosted\b/.test(y.value);
        if (!hit && y.value === "") {
          const end = childrenEnd(lines, i);
          for (let j = i + 1; j < end && !hit; j++) hit = /\bself-hosted\b/.test(src.lines[(lines[j] as YLine).n] ?? "");
        }
        if (hit) out.push({ line: y.n + 1 });
      }
      return out;
    },
  },
  {
    ...base,
    id: "actions.secrets_inherit",
    severity: "low",
    cwe: "CWE-200",
    references: [REF.ghSecretsInherit, REF.owaspCicd],
    check(src) {
      return ys(src)
        .filter((y) => sig(y) && y.key === "secrets" && unquote(y.value) === "inherit")
        .map((y) => ({ line: y.n + 1 }));
    },
  },
  {
    ...base,
    id: "actions.unsecure_commands",
    severity: "high",
    cwe: "CWE-94",
    references: [REF.ghUnsecureCommands, REF.ghAdvisorySetEnv],
    check(src) {
      const out: RuleHit[] = [];
      src.lines.forEach((l, i) => {
        if (/ACTIONS_ALLOW_UNSECURE_COMMANDS["']?\s{0,5}[:=]\s{0,5}["']?true\b/i.test(l) && !l.trim().startsWith("#")) {
          out.push({ line: i + 1 });
        }
      });
      return out;
    },
  },
  {
    ...base,
    id: "actions.checkout_persist_credentials",
    severity: "low",
    cwe: "CWE-522",
    references: [REF.ghCheckout, REF.owaspCicd],
    check(src) {
      const lines = ys(src);
      const out: RuleHit[] = [];
      for (const u of usesRefs(src)) {
        if (!isCheckout(u)) continue;
        const [a, b] = stepRange(lines, u.i);
        let off = false;
        for (let j = a; j < b; j++) {
          const y = lines[j] as YLine;
          if (sig(y) && y.key === "persist-credentials" && falsy(y.value)) off = true;
        }
        if (!off) out.push({ line: u.y.n + 1 });
      }
      return out;
    },
  },
  {
    ...base,
    id: "actions.curl_pipe_shell",
    severity: "medium",
    cwe: "CWE-494",
    references: [REF.owaspCicd, REF.ghSecureUse],
    check: (src) => scriptLines(src).filter((s) => pipesDownloadToShell(s.text)).map((s) => ({ line: s.n + 1 })),
  },
];

function unpinned(src: SourceFile, firstParty: boolean): RuleHit[] {
  const out: RuleHit[] = [];
  for (const u of usesRefs(src)) {
    if (/^[0-9a-f]{40}$/i.test(u.ref)) continue;
    const owner = (u.action.split("/")[0] ?? "").toLowerCase();
    const fp = owner === "actions" || owner === "github";
    if (fp !== firstParty) continue;
    out.push({ line: u.y.n + 1, params: { action: clip(u.action), ref: clip(u.ref, 80) } });
  }
  return out;
}
