// nginx rules. Statements are split on ; { } outside quotes, so multi-line directives work.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip } from "./text.ts";

export function isNginxConf(f: FileInfo): boolean {
  if (f.base === "nginx.conf") return true;
  const inNginxDir = /\/(?:nginx|sites-available|sites-enabled)\//.test(f.path);
  if (/\/(?:sites-available|sites-enabled)\//.test(f.path) && !f.base.startsWith(".")) return true;
  if (f.ext === ".conf" && (inNginxDir || f.path.includes("/conf.d/") || f.base.startsWith("nginx"))) return true;
  return inNginxDir && f.base.endsWith(".conf.template");
}

interface Stmt {
  line: number;
  words: string[];
  /** Head of the innermost enclosing block ("location /static"), "" at top level. */
  block: string;
}

function words(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(/"([^"]{0,4000})"|'([^']{0,4000})'|(\S{1,4000})/g)) out.push(m[1] ?? m[2] ?? m[3] ?? "");
  return out;
}

const MAX_DEPTH = 64;
const MAX_STATEMENT = 100_000;

function statements(src: SourceFile): Stmt[] {
  return memo(src, "nginx", () => {
    const out: Stmt[] = [];
    const stack: string[] = [];
    let depth = 0;
    let buf = "";
    let start = -1;
    let quote = 0;
    const append = (seg: string, line: number): void => {
      if (seg === "" || buf.length > MAX_STATEMENT) return;
      if (start < 0 && seg.trim() !== "") start = line;
      buf += seg;
    };
    for (let i = 0; i < src.lines.length; i++) {
      const line = src.lines[i] ?? "";
      let seg = 0;
      for (let k = 0; k < line.length; k++) {
        const c = line.charCodeAt(k);
        if (quote) {
          if (c === 92) k++;
          else if (c === quote) quote = 0;
          continue;
        }
        if (c === 35) {
          // "#" starts a comment
          append(line.slice(seg, k), i);
          seg = line.length;
          break;
        }
        if (c === 34 || c === 39) {
          quote = c;
          continue;
        }
        if (c === 59 || c === 123 || c === 125) {
          // ";" "{" "}"
          append(line.slice(seg, k), i);
          seg = k + 1;
          const text = buf.trim();
          if (c === 59 && text) out.push({ line: start + 1, words: words(text), block: depth > 0 && depth <= MAX_DEPTH ? (stack[depth - 1] ?? "") : "" });
          if (c === 123) {
            if (depth < MAX_DEPTH) stack[depth] = text.replace(/\s+/g, " ").slice(0, 300);
            depth++;
          }
          if (c === 125 && depth > 0) depth--;
          buf = "";
          start = -1;
        }
      }
      append(line.slice(seg), i);
      if (buf.length > 0) buf += " ";
    }
    return out;
  });
}

const WEAK_PROTOCOLS = new Set(["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]);
const WEAK_CIPHER_PARTS = new Set(["RC4", "DES", "3DES", "CBC3", "MD5", "NULL", "ENULL", "ANULL", "EXPORT", "EXP", "EXPORT40", "EXPORT56", "EXP1024", "LOW", "ADH", "AECDH", "RC2"]);

function directive(src: SourceFile, name: string, bad: (args: string[]) => RuleHit["params"] | boolean): RuleHit[] {
  const out: RuleHit[] = [];
  for (const s of statements(src)) {
    if (s.words[0] !== name) continue;
    const r = bad(s.words.slice(1));
    if (r === false) continue;
    out.push(r === true ? { line: s.line } : { line: s.line, params: r });
  }
  return out;
}

const base = { area: "nginx", files: isNginxConf } as const;

export const nginxRules: Rule[] = [
  {
    ...base,
    id: "nginx.server_tokens",
    severity: "low",
    cwe: "CWE-200",
    references: [REF.ngxServerTokens, REF.cisNginx],
    check: (src) => directive(src, "server_tokens", (a) => a[0] === "on" || a[0] === "build"),
  },
  {
    ...base,
    id: "nginx.weak_tls_protocols",
    severity: "high",
    cwe: "CWE-327",
    references: [REF.ngxSslProtocols, REF.rfc8996, REF.owaspTls, REF.cisNginx],
    check: (src) =>
      directive(src, "ssl_protocols", (a) => {
        const weak = a.filter((p) => WEAK_PROTOCOLS.has(p));
        return weak.length > 0 ? { protocol: weak.join(", ") } : false;
      }),
  },
  {
    ...base,
    id: "nginx.weak_ciphers",
    severity: "high",
    cwe: "CWE-327",
    references: [REF.ngxSslCiphers, REF.rfc7465, REF.owaspTls, REF.cisNginx],
    check: (src) =>
      directive(src, "ssl_ciphers", (a) => {
        for (const token of (a[0] ?? "").split(/[:\s,]+/)) {
          if (token === "" || token.startsWith("!") || token.startsWith("-")) continue;
          const t = token.replace(/^\+/, "").toUpperCase();
          if (t.split(/[-+_]/).some((part) => WEAK_CIPHER_PARTS.has(part))) return { cipher: clip(token, 60) };
        }
        return false;
      }),
  },
  {
    ...base,
    id: "nginx.autoindex",
    severity: "medium",
    cwe: "CWE-548",
    references: [REF.ngxAutoindex, REF.cisNginx],
    check: (src) => directive(src, "autoindex", (a) => a[0] === "on"),
  },
  {
    ...base,
    id: "nginx.alias_traversal",
    severity: "high",
    cwe: "CWE-22",
    references: [REF.ngxAlias, REF.cisNginx],
    check(src) {
      const out: RuleHit[] = [];
      for (const s of statements(src)) {
        if (s.words[0] !== "alias") continue;
        const target = s.words[1] ?? "";
        const loc = words(s.block);
        if (loc[0] !== "location") continue;
        const modifier = loc.length >= 3 ? loc[1] : undefined;
        const path = loc.length >= 3 ? loc[2] : loc[1];
        if (path === undefined || (modifier !== undefined && modifier !== "^~")) continue;
        if (!path.endsWith("/") && target.endsWith("/")) out.push({ line: s.line, params: { location: clip(path, 80) } });
      }
      return out;
    },
  },
];
