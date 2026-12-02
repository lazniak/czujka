// Python packaging rules: pip options in requirements files, pip.conf / pip.ini, Pipfile, pyproject / uv.toml.

import type { FileInfo, Rule, RuleHit, SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { falsy, hostOf, unquote } from "./text.ts";

const isRequirements = (f: FileInfo): boolean => /^(?:requirements|constraints)[\w.-]{0,60}\.(?:txt|in)$/.test(f.base) || (f.dir === "requirements" && (f.ext === ".txt" || f.ext === ".in"));
const isPipConf = (f: FileInfo): boolean => f.base === "pip.conf" || f.base === "pip.ini";
const isPipfile = (f: FileInfo): boolean => f.base === "pipfile";
const isToml = (f: FileInfo): boolean => f.base === "pyproject.toml" || f.base === "uv.toml";
const anyPip = (f: FileInfo): boolean => isRequirements(f) || isPipConf(f) || isPipfile(f) || isToml(f);

interface PipOption {
  name: "trusted-host" | "extra-index-url" | "index-url";
  value: string;
  line: number;
}

/** pip options from requirements lines (--opt value, --opt=value, -i value) and config keys (opt = value). */
function pipOptions(src: SourceFile): PipOption[] {
  const out: PipOption[] = [];
  const req = isRequirements(src.info);
  src.lines.forEach((line, i) => {
    const t = line.trim();
    if (t === "" || t.startsWith("#") || t.startsWith(";")) return;
    if (req) {
      for (const m of t.matchAll(/(?:^|\s)(--trusted-host|--extra-index-url|--index-url|-i)(?:\s{1,10}|=)(\S{1,2000})/g)) {
        const opt = m[1] as string;
        const name = opt === "-i" ? "index-url" : (opt.slice(2) as PipOption["name"]);
        out.push({ name, value: m[2] as string, line: i + 1 });
      }
      return;
    }
    const m = /^(trusted[-_]host|extra[-_]index[-_]url|index[-_]url)\s{0,10}=\s{0,10}(.*)$/i.exec(t);
    if (!m) return;
    const name = (m[1] as string).toLowerCase().replace(/_/g, "-") as PipOption["name"];
    let value = (m[2] ?? "").trim();
    if (value.startsWith("[")) value = value.slice(1, value.endsWith("]") ? -1 : undefined);
    for (const part of value.split(/[,\s]+/)) {
      const v = unquote(part);
      if (v !== "") out.push({ name, value: v, line: i + 1 });
    }
  });
  return out;
}

const hostParam = (url: string): Record<string, string> => {
  const host = url.includes("${") ? "" : hostOf(url);
  return host ? { host } : {};
};

export const pythonRules: Rule[] = [
  {
    id: "python.trusted_host",
    severity: "medium",
    area: "python",
    cwe: "CWE-295",
    references: [REF.pipTrustedHost, REF.pipSecure],
    files: (f) => isRequirements(f) || isPipConf(f),
    check: (src) =>
      pipOptions(src)
        .filter((o) => o.name === "trusted-host")
        // only the host: user info before "@" may hold a password (U-27)
        .map((o) => ({ line: o.line, params: { host: o.value.slice(0, 2000).split(/\s+/).map((h) => h.replace(/^.*@/, "")).join(" ").slice(0, 120) } })),
  },
  {
    id: "python.extra_index_url",
    severity: "high",
    area: "python",
    cwe: "CWE-427",
    references: [REF.pipExtraIndex, REF.pep708, REF.pipSecure],
    files: (f) => isRequirements(f) || isPipConf(f) || isToml(f),
    check: (src) =>
      pipOptions(src)
        .filter((o) => o.name === "extra-index-url")
        .map((o) => ({ line: o.line, params: hostParam(o.value) })),
  },
  {
    id: "python.index_http",
    severity: "high",
    area: "python",
    cwe: "CWE-319",
    references: [REF.pipIndexUrl, REF.pipSecure, REF.pipenvIndexes],
    files: anyPip,
    check(src) {
      const out: RuleHit[] = [];
      if (isPipfile(src.info)) {
        src.lines.forEach((line, i) => {
          const m = /^\s{0,20}url\s{0,10}=\s{0,10}["']http:\/\//i.exec(line);
          if (m) out.push({ line: i + 1, params: hostParam(unquote(line.slice(line.indexOf("=") + 1))) });
        });
        return out;
      }
      for (const o of pipOptions(src)) {
        if ((o.name === "index-url" || o.name === "extra-index-url") && /^http:\/\//i.test(o.value)) {
          out.push({ line: o.line, params: hostParam(o.value) });
        }
      }
      return out;
    },
  },
  {
    id: "python.pipfile_no_verify",
    severity: "medium",
    area: "python",
    cwe: "CWE-295",
    references: [REF.pipenvIndexes, REF.pipSecure],
    files: isPipfile,
    check(src) {
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        const m = /^\s{0,20}verify_ssl\s{0,10}=\s{0,10}(\S{1,10})/.exec(line);
        if (m && falsy(m[1] as string)) out.push({ line: i + 1 });
      });
      return out;
    },
  },
];
