// Secret rules: committed .env files, private keys, provider tokens, credentials in URLs and config values.
// Hits never carry the value or any part of it: params are {type, variable?} only.

import { cwe, memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { assignedName, clip, isLiteralSecret, isPlaceholder, isSensitiveName, unquote, WEAK_PASSWORDS } from "./text.ts";

const LOCKFILES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "composer.lock",
  "gemfile.lock", "cargo.lock", "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock", "go.sum", "mix.lock",
  "pubspec.lock", "packages.lock.json", "gradle.lockfile", "flake.lock", "deno.lock", "podfile.lock",
]);

export const SECRET_EXTS = new Set([
  ".env", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".config", ".properties", ".xml", ".tf",
  ".tfvars", ".tfstate", ".hcl", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".vue",
  ".svelte", ".go", ".rb", ".php", ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".cs", ".swift", ".rs",
  ".dart", ".ex", ".exs", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".pem", ".key", ".p8",
]);

export const SECRET_NAMES = new Set([
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".yarnrc", ".pypirc", ".netrc", "_netrc", ".git-credentials",
  ".htpasswd", "credentials", ".dockercfg", ".s3cfg", ".flaskenv", "makefile", "jenkinsfile", "pipfile", "procfile",
  "dockerfile", "containerfile",
]);

/** Files the secret scan reads: config and source text, never lockfiles or minified bundles. */
export function isSecretScanFile(f: FileInfo): boolean {
  const b = f.base;
  if (LOCKFILES.has(b) || b.endsWith(".lock")) return false;
  if (/\.min\.(?:js|css|mjs)$/.test(b) || b.endsWith(".map")) return false;
  return (
    SECRET_EXTS.has(f.ext) ||
    SECRET_NAMES.has(b) ||
    b.startsWith(".env") ||
    b.startsWith("dockerfile.") ||
    b.endsWith(".dockerfile") ||
    /^(?:requirements|constraints)[\w.-]{0,60}\.(?:txt|in)$/.test(b) ||
    /^(?:pip\.conf|pip\.ini)$/.test(b)
  );
}

const ENV_TEMPLATE = /\.(?:example|sample|template|dist|defaults|schema|tpl)$/;

export function isEnvFile(f: FileInfo): boolean {
  return f.base === ".env" || (f.base.startsWith(".env.") && !ENV_TEMPLATE.test(f.base));
}

/** Templates (.env.example, config.sample.yml) and test code: name-based findings there are almost always fake values. */
function isTemplateOrTest(f: FileInfo): boolean {
  return (
    /\.(?:example|sample|template|dist|tpl)(?:\.[a-z0-9]{1,8})?$/.test(f.base) ||
    /\/(?:tests?|__tests__|spec|fixtures?|testdata|__mocks__)\//.test(f.path) ||
    /\.(?:test|spec)\.[a-z0-9]{1,5}$/.test(f.base) ||
    /^test_[\w-]{1,100}\.py$/.test(f.base)
  );
}

/** Files where KEY=value / key: value lines are configuration (not source code). */
function isConfigFile(f: FileInfo): boolean {
  if (isTemplateOrTest(f)) return false;
  if (/\/(?:locales?|i18n|lang|langs|translations?)\//.test(f.path)) return false;
  if (f.path.includes("/.github/workflows/")) return false;
  return (
    f.base.startsWith(".env") ||
    [".yml", ".yaml", ".ini", ".cfg", ".properties", ".toml", ".tfvars", ".conf"].includes(f.ext) ||
    f.base === ".pypirc" ||
    f.base === ".flaskenv"
  );
}

interface TokenSpec {
  id: string;
  type: string;
  severity: Rule["severity"];
  /** Cheap substring test before the regex. */
  hints: string[];
  re: RegExp;
  references: string[];
  skip?: (value: string, line: string) => boolean;
}

/** Placeholder-looking token values (documentation examples, masks). */
const TOKEN_PLACEHOLDER = /example|xxxxxx|placeholder|dummy|redacted|0123456789|1234567890|abcdefghij|your[_-]?(?:api|token|key|secret)/i;

const TOKENS: TokenSpec[] = [
  {
    id: "secrets.aws_access_key", type: "aws_access_key", severity: "critical", hints: ["AKIA", "ASIA"],
    re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, references: [REF.awsAccessKeys, REF.ghSecretPatterns],
  },
  {
    id: "secrets.github_token", type: "github_token", severity: "critical", hints: ["gh", "github_pat_"],
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g, references: [REF.ghTokenFormats, REF.ghSecretPatterns],
  },
  {
    id: "secrets.gitlab_token", type: "gitlab_token", severity: "critical", hints: ["glpat-"],
    re: /\bglpat-[A-Za-z0-9_.-]{20,100}/g, references: ["https://docs.gitlab.com/security/tokens/", REF.ghSecretPatterns],
  },
  {
    id: "secrets.slack_token", type: "slack_token", severity: "high", hints: ["xox"],
    re: /\bxox[abposr]-[A-Za-z0-9-]{10,250}/g, references: ["https://api.slack.com/authentication/token-types", REF.ghSecretPatterns],
  },
  {
    id: "secrets.slack_webhook", type: "slack_webhook", severity: "medium", hints: ["hooks.slack.com"],
    re: /hooks\.slack\.com\/(?:services|workflows|triggers)\/T[A-Z0-9]{6,12}\/[A-Z0-9]{6,14}\/[A-Za-z0-9]{16,48}/g,
    references: ["https://api.slack.com/messaging/webhooks", REF.ghSecretPatterns],
  },
  {
    id: "secrets.stripe_live_key", type: "stripe_live_key", severity: "critical", hints: ["_live_"],
    re: /\b[sr]k_live_[A-Za-z0-9]{20,247}\b/g, references: ["https://docs.stripe.com/keys", REF.ghSecretPatterns],
  },
  {
    id: "secrets.google_api_key", type: "google_api_key", severity: "high", hints: ["AIza"],
    re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
    references: ["https://cloud.google.com/docs/authentication/api-keys", REF.ghSecretPatterns],
  },
  {
    id: "secrets.openai_key", type: "openai_key", severity: "critical", hints: ["sk-"],
    re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,300}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
    references: ["https://platform.openai.com/docs/api-reference/authentication", REF.ghSecretPatterns],
  },
  {
    id: "secrets.anthropic_key", type: "anthropic_key", severity: "critical", hints: ["sk-ant-"],
    re: /\bsk-ant-[a-z]{2,8}[0-9]{2}-[A-Za-z0-9_-]{20,300}/g,
    references: ["https://docs.anthropic.com/en/api/overview", REF.ghSecretPatterns],
  },
  {
    id: "secrets.npm_token", type: "npm_token", severity: "critical", hints: ["npm_"],
    re: /\bnpm_[A-Za-z0-9]{36}\b/g, references: [REF.npmTokens, REF.ghSecretPatterns],
  },
  {
    id: "secrets.pypi_token", type: "pypi_token", severity: "critical", hints: ["pypi-AgE"],
    re: /\bpypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,400}/g, references: [REF.pypiTokens, REF.ghSecretPatterns],
  },
  {
    id: "secrets.twilio_api_key", type: "twilio_api_key", severity: "high", hints: ["SK"],
    re: /\bSK[0-9a-f]{32}\b/g, references: ["https://www.twilio.com/docs/iam/api-keys", REF.ghSecretPatterns],
  },
  {
    id: "secrets.sendgrid_key", type: "sendgrid_key", severity: "high", hints: ["SG."],
    re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
    references: ["https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys", REF.ghSecretPatterns],
  },
  {
    id: "secrets.azure_storage_key", type: "azure_storage_key", severity: "critical", hints: ["AccountKey="],
    re: /AccountKey=[A-Za-z0-9+/]{86}==/g,
    references: ["https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage", REF.ghSecretPatterns],
    // Azurite's well-known development key is public.
    skip: (v, line) => line.includes("devstoreaccount1") || v.startsWith("AccountKey=Eby8vdM02xNO"),
  },
  {
    id: "secrets.telegram_bot_token", type: "telegram_bot_token", severity: "medium", hints: [":AA"],
    re: /\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g, references: ["https://core.telegram.org/bots/api#authorizing-your-bot", REF.owaspSecrets],
  },
  {
    id: "secrets.huggingface_token", type: "huggingface_token", severity: "high", hints: ["hf_"],
    re: /\bhf_[A-Za-z]{34}\b/g, references: ["https://huggingface.co/docs/hub/security-tokens", REF.ghSecretPatterns],
  },
];

function tokenRule(spec: TokenSpec): Rule {
  return {
    id: spec.id,
    severity: spec.severity,
    area: "secrets",
    cwe: "CWE-798",
    references: [...spec.references, REF.owaspSecrets],
    files: isSecretScanFile,
    check(src) {
      if (!spec.hints.some((h) => src.content.includes(h))) return [];
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        if (!line || !spec.hints.some((h) => line.includes(h))) return;
        spec.re.lastIndex = 0;
        for (const m of line.matchAll(spec.re)) {
          const v = m[0];
          if (TOKEN_PLACEHOLDER.test(v) || spec.skip?.(v, line)) continue;
          const variable = assignedName(line, m.index ?? 0);
          out.push({ line: i + 1, params: variable ? { type: spec.type, variable } : { type: spec.type } });
          break; // one hit per line and token type
        }
      });
      return out;
    },
  };
}

/** Next lines after a PEM header look like key material (not a regex or a doc mention). */
function looksLikeKeyBody(lines: string[], i: number, rest: string): boolean {
  if (/^(?:\\r)?\\n[A-Za-z0-9+/=]{16}/.test(rest)) return true; // one-line JSON form ("...-----\nMIIE...")
  for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
    const t = (lines[j] ?? "").trim();
    if (t === "" || /^(?:Proc-Type|DEK-Info|Version|Comment|Hash):/i.test(t)) continue;
    return /^[A-Za-z0-9+/=]{16,}$/.test(t);
  }
  return false;
}

const PEM_RE = /-----BEGIN ((?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----/;

const base = { area: "secrets", cwe: "CWE-798", files: isSecretScanFile } as const;

export const secretsRules: Rule[] = [
  {
    id: "secrets.env_not_ignored",
    severity: "high",
    area: "secrets",
    cwe: "CWE-538",
    references: [REF.gitignore, REF.owaspSecrets],
    files: isEnvFile,
    check(src, ctx) {
      if (!ctx.isGitIgnored) return [];
      const has = src.lines.some((l) => /^\s{0,20}(?:export\s{1,10})?[A-Za-z_][A-Za-z0-9_.-]{0,200}\s{0,10}=\s{0,10}\S/.test(l));
      if (!has) return [];
      let ignored: boolean | null;
      try {
        ignored = ctx.isGitIgnored(src.info.rel);
      } catch {
        return [];
      }
      return ignored === false ? [{ line: null, params: { file: clip(src.info.base, 80) } }] : [];
    },
  },
  {
    ...base,
    id: "secrets.private_key",
    severity: "critical",
    cwe: "CWE-321",
    references: [REF.owaspSecrets, cwe(321)],
    check(src) {
      if (!src.content.includes("PRIVATE KEY")) return [];
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        if (!line.includes("-----BEGIN ")) return;
        const m = PEM_RE.exec(line);
        if (!m) return;
        const rest = line.slice((m.index ?? 0) + m[0].length);
        if (!looksLikeKeyBody(src.lines, i, rest)) return;
        let type = (m[1] ?? "").trim().toLowerCase() || "pkcs8";
        const next = src.lines.slice(i + 1, i + 3).join("\n");
        if (/Proc-Type:\s{0,5}4,ENCRYPTED/.test(next) || rest.includes("ENCRYPTED")) type = "encrypted";
        out.push({ line: i + 1, params: { type } });
      });
      return out;
    },
  },
  ...TOKENS.map(tokenRule),
  {
    ...base,
    id: "secrets.aws_secret_key",
    severity: "critical",
    references: [REF.awsAccessKeys, REF.owaspSecrets],
    check(src) {
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        if (!/aws_?secret_?access_?key/i.test(line)) return;
        const m = /(aws_?secret_?access_?key)["']?\s{0,4}[:=]\s{0,4}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/i.exec(line);
        if (!m || TOKEN_PLACEHOLDER.test(m[2] as string)) return;
        out.push({ line: i + 1, params: { type: "aws_secret_key", variable: clip(m[1] as string, 80) } });
      });
      return out;
    },
  },
  {
    ...base,
    id: "secrets.url_credentials",
    severity: "high",
    cwe: "CWE-522",
    references: [REF.owaspSecrets, cwe(522)],
    files: (f) => isSecretScanFile(f) && !isTemplateOrTest(f),
    check(src) {
      if (!src.content.includes("://")) return [];
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        if (!line.includes("@") || !line.includes("://")) return;
        const re = /\b([A-Za-z][A-Za-z0-9+.-]{1,20}):\/\/([^\s:/@'"`<>]{1,100}):([^\s/@'"`<>]{1,200})@([^\s/:'"`?#<>]{1,200})/g;
        for (const m of line.matchAll(re)) {
          const pass = decodeSafe(m[3] as string);
          const host = (m[4] as string).toLowerCase();
          if (!isLiteralSecret(pass) || /^[$%{]/.test(pass)) continue;
          if (/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/.test(host)) continue;
          if (/(?:^|\.)example\.(?:com|org|net)$|\.example$|\.test$|\.invalid$/.test(host)) continue;
          const variable = assignedName(line, m.index ?? 0);
          const params: Record<string, string> = { type: "url_credentials", scheme: clip((m[1] as string).toLowerCase(), 20) };
          if (variable) params.variable = variable;
          out.push({ line: i + 1, params });
          break;
        }
      });
      return out;
    },
  },
  {
    ...base,
    id: "secrets.netrc_password",
    severity: "high",
    cwe: "CWE-256",
    references: [REF.owaspSecrets, "https://everything.curl.dev/usingcurl/netrc.html"],
    files: (f) => f.base === ".netrc" || f.base === "_netrc",
    check(src) {
      const out: RuleHit[] = [];
      src.lines.forEach((line, i) => {
        const m = /(?:^|\s)password\s{1,20}(\S{1,500})/.exec(line);
        if (m && !line.trim().startsWith("#") && !isPlaceholder(m[1] as string) && !(m[1] as string).startsWith("$")) {
          out.push({ line: i + 1, params: { type: "netrc_password" } });
        }
      });
      return out;
    },
  },
  {
    ...base,
    id: "secrets.generic_password",
    severity: "medium",
    references: [REF.owaspSecrets, cwe(798)],
    files: (f) => isSecretScanFile(f) && isConfigFile(f),
    check(src) {
      return memo(src, "secrets.generic", () => {
        const out: RuleHit[] = [];
        src.lines.forEach((line, i) => {
          const m = /^\s{0,200}(?:export\s{1,10})?(?:-\s{1,10})?["']?([A-Za-z_][A-Za-z0-9_.-]{0,100})["']?\s{0,10}(?:=|:)\s{0,10}(.*)$/.exec(line);
          if (!m) return;
          const name = m[1] as string;
          if (!isSensitiveName(name)) return;
          let value = (m[2] ?? "").trim();
          if (!/^["']/.test(value)) {
            const hash = value.indexOf(" #");
            if (hash >= 0) value = value.slice(0, hash).trim();
          }
          value = unquote(value);
          if (!isLiteralSecret(value) || WEAK_PASSWORDS.has(value.toLowerCase())) return;
          out.push({ line: i + 1, params: { type: "password_assignment", variable: clip(name, 80) } });
        });
        return out;
      });
    },
  },
];

function decodeSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
