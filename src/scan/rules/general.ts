// Cross-cutting rules in source and settings files: debug modes, CORS, disabled TLS verification, insecure downloads.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { isComposeFile } from "./compose.ts";
import { isDockerfile, parseDockerfile } from "./docker.ts";
import { isNginxConf } from "./nginx.ts";
import { isSecretScanFile } from "./secrets.ts";
import { isCommentLine, isPlaceholder, pipesDownloadToIex, pipesDownloadToShell } from "./text.ts";

const JS_EXTS = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"];
const SOURCE_EXTS = new Set([...JS_EXTS, ".py", ".go", ".java", ".kt", ".cs", ".rb", ".php"]);

const isSource = (f: FileInfo): boolean => SOURCE_EXTS.has(f.ext);
const isDjangoSettings = (f: FileInfo): boolean => f.ext === ".py" && (f.base.includes("settings") || f.dir === "settings");
const isShellScript = (f: FileInfo): boolean =>
  [".sh", ".bash", ".zsh", ".ps1", ".psm1"].includes(f.ext) || f.base === "makefile" || f.base === ".gitlab-ci.yml" || f.base === "jenkinsfile";
const isEnvLike = (f: FileInfo): boolean => f.base.startsWith(".env") || f.base === ".flaskenv";
const isWorkflowFile = (f: FileInfo): boolean => f.path.includes("/.github/workflows/") && (f.ext === ".yml" || f.ext === ".yaml");
const isSpringConfig = (f: FileInfo): boolean => /^(?:application|bootstrap)[\w-]{0,60}\.(?:properties|ya?ml)$/.test(f.base);

/** Non-comment lines of a file. */
function codeLines(src: SourceFile, fn: (line: string, n: number) => RuleHit | null): RuleHit[] {
  const out: RuleHit[] = [];
  src.lines.forEach((line, i) => {
    if (!line || isCommentLine(line.trim())) return;
    const h = fn(line, i + 1);
    if (h) out.push(h);
  });
  return out;
}

/** Command texts with their line: RUN instructions for Dockerfiles, raw lines elsewhere. */
function commands(src: SourceFile): Array<{ text: string; line: number }> {
  return memo(src, "general.commands", () => {
    if (isDockerfile(src.info)) return parseDockerfile(src.lines).filter((i) => i.cmd === "RUN").map((i) => ({ text: i.args, line: i.line }));
    const out: Array<{ text: string; line: number }> = [];
    src.lines.forEach((l, i) => {
      if (l && !l.trim().startsWith("#")) out.push({ text: l, line: i + 1 });
    });
    return out;
  });
}

/** curl -k / --insecure, wget --no-check-certificate, Invoke-WebRequest -SkipCertificateCheck. */
function insecureDownload(text: string): boolean {
  if (!/curl|wget|iwr|irm|invoke-/i.test(text)) return false;
  if (!/\s-[A-Za-z]{0,10}k|--insecure|--proxy-insecure|--no-check-certificate|-skipcertificatecheck/i.test(text)) return false;
  let tool = "";
  const tokens = text.split(/\s+/, 4000);
  for (const raw of tokens) {
    if (raw === "|" || raw === "||" || raw === "&&" || raw === ";" || raw === "&") {
      tool = "";
      continue;
    }
    const tok = raw.replace(/^["'`(]{1,5}/, "").replace(/["'`);]{1,5}$/, "");
    const lower = tok.toLowerCase();
    if (/(?:^|\/)curl(?:\.exe)?$/.test(lower)) tool = "curl";
    else if (/(?:^|\/)wget(?:\.exe)?$/.test(lower)) tool = "wget";
    else if (/^(?:iwr|irm|invoke-webrequest|invoke-restmethod)$/.test(lower)) tool = "iwr";
    else if (tool === "curl" && (tok === "--insecure" || tok === "--proxy-insecure" || /^-[A-Za-z]{0,10}k[A-Za-z]{0,10}$/.test(tok))) return true;
    else if (tool === "wget" && lower === "--no-check-certificate") return true;
    else if (tool === "iwr" && lower === "-skipcertificatecheck") return true;
    if (raw.endsWith(";")) tool = "";
  }
  return false;
}

interface TlsPattern {
  exts: string[];
  re: RegExp;
  pattern: string;
}

const TLS_PATTERNS: TlsPattern[] = [
  { exts: [".py"], re: /\bverify\s{0,3}=\s{0,3}False\b/, pattern: "verify_false" },
  { exts: [".py"], re: /\b_create_unverified_context\b/, pattern: "unverified_context" },
  { exts: [".py"], re: /\bCERT_NONE\b/, pattern: "cert_none" },
  { exts: [".py"], re: /\bcheck_hostname\s{0,3}=\s{0,3}False\b/, pattern: "check_hostname_false" },
  { exts: JS_EXTS, re: /\brejectUnauthorized["']?\s{0,3}:\s{0,3}false\b/, pattern: "reject_unauthorized_false" },
  { exts: JS_EXTS, re: /\bstrictSSL["']?\s{0,3}:\s{0,3}false\b/, pattern: "strict_ssl_false" },
  { exts: [".go"], re: /\bInsecureSkipVerify\s{0,3}:\s{0,3}true\b/, pattern: "insecure_skip_verify" },
  {
    exts: [".java", ".kt"],
    re: /\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy|trustAllCerts|TrustAllCerts|InsecureTrustManagerFactory)\b/,
    pattern: "trust_all",
  },
  {
    exts: [".cs"],
    re: /\bDangerousAcceptAnyServerCertificateValidator\b|ServerCertificate(?:Custom)?ValidationCallback\s{0,3}\+?=\s{0,3}(?:\([^()]{0,120}\)|[A-Za-z_]\w{0,40})\s{0,3}=>\s{0,3}true\b/,
    pattern: "accept_any_certificate",
  },
  { exts: [".rb"], re: /\bVERIFY_NONE\b/, pattern: "verify_none" },
  { exts: [".php"], re: /CURLOPT_SSL_VERIFY(?:PEER|HOST)\s{0,3},\s{0,3}(?:false|0)\b|["']verify_peer["']\s{0,3}=>\s{0,3}false\b/i, pattern: "verify_peer_false" },
];

const LANG: Record<string, string> = {
  ".py": "python", ".go": "go", ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".rb": "ruby", ".php": "php",
};

const CORS_WILDCARD: Array<[RegExp, string]> = [
  [/Access-Control-Allow-Origin["']?(?:\s{0,5}[,:=]\s{0,5}|\s{1,5})["']?\*/i, "header"],
  [/\borigin["']?\s{0,3}:\s{0,3}(?:["'`]\*["'`]|true\b)/, "express"],
  [/\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s{0,5}=\s{0,5}True\b/, "django"],
  [/\ballow_origins\s{0,5}=\s{0,5}\[\s{0,5}["']\*["']/, "fastapi"],
  [/\bAllowAllOrigins\s{0,3}:\s{0,3}true\b|\bAllowOrigins\s{0,3}:\s{0,3}\[\]string\{\s{0,3}"\*"/, "go"],
  [/\bCORS\s{0,3}\([^)]{0,200}\borigins\s{0,3}=\s{0,3}(?:["']\*["']|\[\s{0,3}["']\*["'])/, "flask"],
];

const CORS_CREDENTIALS = [
  /Access-Control-Allow-Credentials["']?(?:\s{0,5}[,:=]\s{0,5}|\s{1,5})["']?true\b/i,
  /\bcredentials["']?\s{0,3}:\s{0,3}true\b/,
  /\bCORS_ALLOW_CREDENTIALS\s{0,5}=\s{0,5}True\b/,
  /\ballow_credentials\s{0,5}=\s{0,5}True\b/,
  /\bAllowCredentials\s{0,3}:\s{0,3}true\b/,
  /\bsupports_credentials\s{0,3}=\s{0,3}True\b/,
];

export const generalRules: Rule[] = [
  {
    id: "general.django_debug",
    severity: "high",
    area: "general",
    cwe: "CWE-489",
    references: [REF.djangoDebug, REF.djangoChecklist, REF.owaspDjango],
    files: isDjangoSettings,
    check: (src) => codeLines(src, (l, n) => (/^DEBUG\s{0,10}=\s{0,10}True\b/.test(l) ? { line: n } : null)),
  },
  {
    id: "general.django_secret_key",
    severity: "high",
    area: "general",
    cwe: "CWE-798",
    references: [REF.djangoSecretKey, REF.djangoChecklist, REF.owaspDjango],
    files: isDjangoSettings,
    check: (src) =>
      codeLines(src, (l, n) => {
        const m = /^SECRET_KEY\s{0,10}=\s{0,10}[rbuRBU]{0,2}(["'])/.exec(l);
        if (!m) return null;
        const q = m[1] as string;
        const rest = l.slice(m[0].length);
        const end = rest.indexOf(q);
        const value = end >= 0 ? rest.slice(0, end) : "";
        if (value.length < 8 || value.includes("{") || isPlaceholder(value)) return null;
        return { line: n, params: { variable: "SECRET_KEY" } };
      }),
  },
  {
    id: "general.django_allowed_hosts_wildcard",
    severity: "medium",
    area: "general",
    cwe: "CWE-644",
    references: [REF.djangoAllowedHosts, REF.djangoChecklist],
    files: isDjangoSettings,
    check: (src) =>
      codeLines(src, (l, n) => (/^ALLOWED_HOSTS\s{0,10}[=+]/.test(l) && /["']\*["']/.test(l) ? { line: n } : null)),
  },
  {
    id: "general.flask_debug",
    severity: "high",
    area: "general",
    cwe: "CWE-489",
    references: [REF.flaskDebug, REF.flaskConfigDebug],
    files: (f) => f.ext === ".py" || isEnvLike(f) || isDockerfile(f) || isComposeFile(f),
    check(src) {
      const py = src.info.ext === ".py";
      return codeLines(src, (l, n) => {
        if (py) {
          if ((l.includes(".run(") && /\bdebug\s{0,3}=\s{0,3}True\b/.test(l)) || /\bconfig\[["']DEBUG["']\]\s{0,3}=\s{0,3}True\b/.test(l)) {
            return { line: n };
          }
          return null;
        }
        if (/\bFLASK_DEBUG["']?(?:\s{0,5}[=:]\s{0,5}|\s{1,5})["']?(?:1|true)\b/i.test(l) || /\bFLASK_ENV["']?(?:\s{0,5}[=:]\s{0,5}|\s{1,5})["']?development\b/i.test(l)) {
          return { line: n };
        }
        return null;
      });
    },
  },
  {
    id: "general.cors_wildcard_credentials",
    severity: "high",
    area: "general",
    cwe: "CWE-942",
    references: [REF.mdnCors, REF.mdnAcac, REF.owaspHeaders, REF.expressCors, REF.fastapiCors],
    files: (f) => isSource(f) || isNginxConf(f) || f.base === ".htaccess" || f.ext === ".conf",
    check(src) {
      const lines = src.lines.map((l) => (l && !isCommentLine(l.trim()) ? l : ""));
      if (!lines.some((l) => CORS_CREDENTIALS.some((re) => re.test(l)))) {
        return [];
      }
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i] as string;
        if (!l) continue;
        for (const [re, framework] of CORS_WILDCARD) {
          if (re.test(l)) return [{ line: i + 1, params: { framework } }];
        }
        if (/\bCORS\s{0,3}\(/.test(l) && /\bsupports_credentials\s{0,3}=\s{0,3}True\b/.test(l) && !/\borigins\s{0,3}=/.test(l)) {
          return [{ line: i + 1, params: { framework: "flask" } }];
        }
      }
      return [];
    },
  },
  {
    id: "general.tls_verify_disabled",
    severity: "high",
    area: "general",
    cwe: "CWE-295",
    references: [REF.owaspTls, REF.requestsVerify, REF.pythonSsl, REF.nodeTlsConnect, REF.goTlsConfig],
    files: isSource,
    check(src) {
      const ext = src.info.ext;
      const patterns = TLS_PATTERNS.filter((p) => p.exts.includes(ext));
      const lang = LANG[ext] ?? "javascript";
      return codeLines(src, (l, n) => {
        for (const p of patterns) if (p.re.test(l)) return { line: n, params: { lang, pattern: p.pattern } };
        return null;
      });
    },
  },
  {
    id: "general.node_tls_reject_disabled",
    severity: "high",
    area: "general",
    cwe: "CWE-295",
    references: [REF.nodeTlsEnv, REF.owaspTls],
    files: (f) => isSecretScanFile(f) || isWorkflowFile(f),
    check(src) {
      if (!src.content.includes("NODE_TLS_REJECT_UNAUTHORIZED")) return [];
      return codeLines(src, (l, n) =>
        /NODE_TLS_REJECT_UNAUTHORIZED["'\]]{0,2}(?:\s{0,5}[=:,]\s{0,5}|\s{1,5})["']?0(?![\d.])/.test(l) ? { line: n } : null,
      );
    },
  },
  {
    id: "general.curl_insecure",
    severity: "medium",
    area: "general",
    cwe: "CWE-295",
    references: [REF.curlInsecure, REF.owaspTls],
    files: (f) => isShellScript(f) || isDockerfile(f) || isWorkflowFile(f),
    check: (src) => commands(src).filter((c) => insecureDownload(c.text)).map((c) => ({ line: c.line })),
  },
  {
    id: "general.curl_pipe_shell",
    severity: "medium",
    area: "general",
    cwe: "CWE-494",
    references: [REF.owaspCicd, REF.owaspCmdInjection],
    files: isShellScript,
    check: (src) =>
      commands(src)
        .filter((c) => pipesDownloadToShell(c.text) || pipesDownloadToIex(c.text))
        .map((c) => ({ line: c.line })),
  },
  {
    id: "general.spring_actuator_exposed",
    severity: "medium",
    area: "general",
    cwe: "CWE-200",
    references: [REF.springActuator],
    files: isSpringConfig,
    check(src) {
      const yaml = src.info.ext !== ".properties" && src.content.includes("exposure");
      return codeLines(src, (l, n) => {
        if (/management\.endpoints\.web\.exposure\.include["']?\s{0,5}[=:]\s{0,5}["']?\*/.test(l)) return { line: n };
        if (yaml && /^\s{0,40}include\s{0,5}:\s{0,5}["']?\*["']?\s{0,5}$/.test(l)) return { line: n };
        return null;
      });
    },
  },
];
