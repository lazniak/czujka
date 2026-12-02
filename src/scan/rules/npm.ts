// npm rules: install scripts, dependencies from URLs, .npmrc / .yarnrc.yml settings.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip, falsy, lineAt, lineStarts, unquote } from "./text.ts";

const isPackageJson = (f: FileInfo): boolean => f.base === "package.json" && !f.path.includes("/node_modules/");
const isPackageLock = (f: FileInfo): boolean =>
  (f.base === "package-lock.json" || f.base === "npm-shrinkwrap.json") && !f.path.includes("/node_modules/");
const isNpmrc = (f: FileInfo): boolean => f.base === ".npmrc" || f.base === ".yarnrc.yml" || f.base === ".yarnrc";

function json(src: SourceFile): Record<string, unknown> | null {
  return memo(src, "json", () => {
    try {
      const v: unknown = JSON.parse(src.content);
      return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  });
}

const obj = (v: unknown): Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

const starts = (src: SourceFile): number[] => memo(src, "starts", () => lineStarts(src.content));

/** Line of `"key": "value"` (value optional) in raw JSON text, or null. */
function findPair(src: SourceFile, key: string, value?: string): number | null {
  const k = JSON.stringify(key);
  const v = value === undefined ? undefined : JSON.stringify(value);
  let from = 0;
  for (let guard = 0; guard < 10_000; guard++) {
    const at = src.content.indexOf(k, from);
    if (at < 0) return null;
    const after = src.content.slice(at + k.length, at + k.length + 20 + (v?.length ?? 0));
    const m = /^\s{0,10}:\s{0,10}/.exec(after);
    if (m && (v === undefined || after.slice(m[0].length).startsWith(v))) return lineAt(starts(src), at);
    from = at + k.length;
  }
  return null;
}

const DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

type DepKind = "git" | "github" | "tarball" | "http";

function depKind(spec: string): DepKind | null {
  const s = spec.trim();
  if (/^(?:http:\/\/|git:\/\/|git\+http:\/\/)/i.test(s)) return "http";
  if (/^(?:git\+ssh:|git\+https:|git@|ssh:\/\/|git\+file:)/i.test(s)) return "git";
  if (/^(?:github|gitlab|bitbucket|gist):/i.test(s)) return "github";
  if (/^https:\/\//i.test(s)) return /\.git(?:#|$)/i.test(s) ? "git" : "tarball";
  if (/^(?:file|link|workspace|npm|portal|catalog|patch|exec|jsr):/i.test(s)) return null;
  if (/^[A-Za-z0-9][\w.-]{0,100}\/[\w.-]{1,100}(?:#[\w./-]{0,100})?$/.test(s)) return "github";
  return null;
}

function depHits(src: SourceFile, insecure: boolean): RuleHit[] {
  const pkg = json(src);
  if (!pkg) return [];
  const out: RuleHit[] = [];
  for (const field of DEP_FIELDS) {
    for (const [name, spec] of Object.entries(obj(pkg[field]))) {
      if (typeof spec !== "string") continue;
      const kind = depKind(spec);
      if (!kind || (kind === "http") !== insecure) continue;
      out.push({ line: findPair(src, name, spec), params: { package: clip(name), kind } });
    }
  }
  return out;
}

/** key=value pairs of .npmrc / .yarnrc and key: value of .yarnrc.yml. */
function rcPairs(src: SourceFile): Array<{ key: string; value: string; line: number }> {
  return memo(src, "npmrc", () => {
    const out: Array<{ key: string; value: string; line: number }> = [];
    src.lines.forEach((line, i) => {
      const t = line.trim();
      if (t === "" || t.startsWith("#") || t.startsWith(";")) return;
      let idx: number;
      if (src.info.base === ".npmrc") idx = t.indexOf("=");
      else if (src.info.base === ".yarnrc.yml") {
        idx = t.indexOf(": ");
        if (idx < 0 && t.endsWith(":")) idx = t.length - 1;
      } else {
        const m = /\s/.exec(t);
        idx = m ? m.index : -1;
      }
      if (idx <= 0) return;
      const key = unquote(t.slice(0, idx).trim());
      let value = t.slice(idx + 1).trim();
      if (!/^["']/.test(value)) {
        const hash = value.indexOf(" #");
        if (hash >= 0) value = value.slice(0, hash).trim();
      }
      out.push({ key, value: unquote(value), line: i + 1 });
    });
    return out;
  });
}

const base = { area: "npm" } as const;

export const npmRules: Rule[] = [
  {
    ...base,
    id: "npm.install_script",
    severity: "low",
    cwe: "CWE-829",
    references: [REF.npmScripts, REF.npmIgnoreScripts, REF.owaspNpm],
    files: isPackageJson,
    check(src) {
      const scripts = obj(json(src)?.scripts);
      const out: RuleHit[] = [];
      for (const s of ["preinstall", "install", "postinstall"]) {
        if (typeof scripts[s] === "string") out.push({ line: findPair(src, s), params: { script: s } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "npm.dep_install_script",
    severity: "low",
    cwe: "CWE-829",
    references: [REF.npmLock, REF.npmIgnoreScripts, REF.owaspNpm],
    files: isPackageLock,
    check(src) {
      if (!src.content.includes('"hasInstallScript"')) return [];
      const lock = json(src);
      const packages = obj(lock?.packages);
      const root = obj(packages[""]);
      const out: RuleHit[] = [];
      const seen = new Set<string>();
      for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
        for (const name of Object.keys(obj(root[field]))) {
          if (seen.has(name)) continue;
          seen.add(name);
          const key = `node_modules/${name}`;
          if (obj(packages[key]).hasInstallScript === true) {
            out.push({ line: findPair(src, key), params: { package: clip(name) } });
          }
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "npm.dep_url",
    severity: "medium",
    cwe: "CWE-829",
    references: [REF.npmGitUrls, REF.npmUrls, REF.owaspNpm],
    files: isPackageJson,
    check: (src) => depHits(src, false),
  },
  {
    ...base,
    id: "npm.dep_http",
    severity: "high",
    cwe: "CWE-319",
    references: [REF.npmUrls, REF.owaspNpm],
    files: isPackageJson,
    check: (src) => depHits(src, true),
  },
  {
    ...base,
    id: "npm.strict_ssl_off",
    severity: "high",
    cwe: "CWE-295",
    references: [REF.npmStrictSsl, REF.yarnrc, REF.owaspNpm],
    files: isNpmrc,
    check(src) {
      return rcPairs(src)
        .filter((p) => {
          const k = p.key.toLowerCase();
          return (k === "strict-ssl" || k === "strict_ssl" || k === "enablestrictssl" || k === "strictssl") && falsy(p.value);
        })
        .map((p) => ({ line: p.line }));
    },
  },
  {
    ...base,
    id: "npm.auth_token_literal",
    severity: "high",
    cwe: "CWE-798",
    references: [REF.npmrcAuth, REF.npmTokens, REF.owaspSecrets],
    files: isNpmrc,
    check(src) {
      const out: RuleHit[] = [];
      for (const p of rcPairs(src)) {
        const m = /(?:^|[:/])(_authToken|_auth|_password|npmAuthToken|npmAuthIdent)$/.exec(p.key);
        if (!m) continue;
        const v = p.value;
        if (v === "" || v.startsWith("${") || v.startsWith("$") || /^\$\{?[A-Z_]/.test(v)) continue;
        out.push({ line: p.line, params: { variable: m[1] as string } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "npm.http_registry",
    severity: "medium",
    cwe: "CWE-319",
    references: [REF.npmRegistry, REF.owaspNpm],
    files: isNpmrc,
    check(src) {
      return rcPairs(src)
        .filter((p) => /(?:^|:)registry$|^npmRegistryServer$/i.test(p.key) && /^http:\/\//i.test(p.value))
        .filter((p) => !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::|\/|$)/i.test(p.value))
        .map((p) => ({ line: p.line }));
    },
  },
];
