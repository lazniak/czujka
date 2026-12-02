// Text helpers shared by config rules.
// Every regex here runs in linear time: quantifiers are bounded or cannot overlap, patterns are short.

import { redactCredentials } from "../parsers/common.ts";

/**
 * Lines longer than this are skipped by line rules (security review S-07): every line regex is linear or bounded,
 * and this caps the bounded ones ({0,4000} classes) at a few million steps per line. Minified code and
 * generated blobs are not configuration anyway.
 */
export const MAX_LINE = 4000;

/** Splits on \n, \r\n or \r. Over-long lines become "" so regex checks skip them. */
export function splitLines(content: string): string[] {
  const lines = content.split(/\r\n|\n|\r/);
  for (let i = 0; i < lines.length; i++) if ((lines[i] as string).length > MAX_LINE) lines[i] = "";
  return lines;
}

/** Offsets where each line starts (same line breaks as splitLines). */
export function lineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    const c = content.charCodeAt(i);
    if (c === 10) starts.push(i + 1);
    else if (c === 13) {
      if (content.charCodeAt(i + 1) === 10) i++;
      starts.push(i + 1);
    }
  }
  return starts;
}

/** 1-based line of a content offset. */
export function lineAt(starts: number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] as number) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function unquote(v: string): string {
  const s = v.trim();
  if (s.length >= 2) {
    const q = s[0];
    if ((q === '"' || q === "'" || q === "`") && s[s.length - 1] === q) return s.slice(1, -1);
  }
  return s;
}

/** YAML-ish boolean true. */
export function truthy(v: string): boolean {
  const s = unquote(v).toLowerCase();
  return s === "true" || s === "yes" || s === "on";
}

export function falsy(v: string): boolean {
  const s = unquote(v).toLowerCase();
  return s === "false" || s === "no" || s === "off" || s === "0";
}

export function clip(s: string, n = 120): string {
  // credentials go before the cut, so a long password is never left half visible (U-27)
  // eslint-disable-next-line no-control-regex
  const clean = redactCredentials(s.slice(0, n + 2048).replace(/[\u0000-\u001f\u007f]/g, " "));
  return clean.length > n ? clean.slice(0, n) : clean;
}

/** Hostname of a URL, "" when it does not parse. Never returns user info, path or query. */
export function hostOf(url: string): string {
  try {
    return new URL(url.trim()).hostname.slice(0, 120);
  } catch {
    return "";
  }
}

/** Trimmed line starts a comment in most config and source languages. */
export function isCommentLine(trimmed: string): boolean {
  return (
    trimmed.startsWith("#") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("<!--") ||
    trimmed.startsWith(";")
  );
}

/** Default or trivial passwords seen in examples and dev setups. */
export const WEAK_PASSWORDS = new Set([
  "postgres", "password", "passw0rd", "password1", "password123", "admin", "admin123", "administrator", "root", "toor",
  "example", "changeme", "change_me", "123456", "1234567", "12345678", "123456789", "1234", "12345", "qwerty",
  "secret", "pass", "test", "test123", "guest", "mysql", "mongo", "mongodb", "redis", "elastic", "changeit",
  "minioadmin", "letmein", "default", "dev", "development", "user", "demo", "sa", "oracle", "welcome", "pa55word",
]);

/** Values that are clearly placeholders or references, not secrets. */
const PLACEHOLDER_RE =
  /x{4,}|\*{3,}|\.{3}|<[^<>]{0,80}>|\$\{|\{\{|%\(|example|changeme|change[_-]me|placeholder|your[_-]?(?:own[_-]?)?(?:password|pass|secret|token|key|api)|replace[_-]?(?:me|this)|dummy|redacted|insert[_-]?here|^todo$|^tbd$|^none$|^null$|^nil$|^undefined$|^true$|^false$|^~$/i;

const PLACEHOLDER_WORDS = new Set([
  "password", "passwd", "pass", "secret", "token", "apikey", "api_key", "key", "value", "string", "test", "testing",
  "foo", "bar", "baz", "abc", "abc123", "na", "n/a", "empty", "required", "optional", "env", "default",
]);

export function isPlaceholder(v: string): boolean {
  const s = v.trim();
  if (s === "") return true;
  return PLACEHOLDER_RE.test(s) || PLACEHOLDER_WORDS.has(s.toLowerCase());
}

/** A literal value that may be a real secret (not empty, not a reference, path or placeholder). */
export function isLiteralSecret(v: string): boolean {
  const s = unquote(v).trim();
  if (s.length < 3 || s.length > 4096) return false;
  if (isPlaceholder(s)) return false;
  if (/^[$%{<!@&*|>]/.test(s)) return false; // env refs, templates, YAML tags/anchors/blocks
  if (/^(?:ENC\[|vault:|ref\+|arn:|sm:\/\/|secret:\/\/|op:\/\/|akv:\/\/|projects\/)/i.test(s)) return false;
  if (/^(?:\/|\.\.?\/|~\/|[A-Za-z]:[\\/])/.test(s)) return false; // file paths
  if (/^[\w.-]{1,200}\.(?:json|pem|key|txt|p12|pfx|crt|cer|jks|keystore|asc|gpg)$/i.test(s)) return false;
  if (/^\d{1,3}$/.test(s)) return false;
  if (/\s/.test(s)) return false; // sentences (UI labels, prompts)
  if (WEAK_PASSWORDS.has(s.toLowerCase())) return false; // handled by dedicated weak-password rules
  return true;
}

/** Splits a variable name into lower-case words (snake, kebab, dotted and camelCase). */
export function nameWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length > 0);
}

const SENSITIVE_WORDS = new Set([
  "password", "passwd", "passphrase", "pass", "secret", "token", "apikey", "secretkey", "accesskey", "privatekey",
  "credential", "credentials", "authtoken", "clientsecret", "pwd",
]);
const SENSITIVE_PAIRS = new Set([
  "api_key", "access_key", "private_key", "secret_key", "client_secret", "auth_token", "access_token",
  "refresh_token", "bearer_token", "master_key", "signing_key", "encryption_key", "account_key", "app_secret",
]);
/** Last words that turn a sensitive-looking name into metadata (TOKEN_URL, PASSWORD_MIN_LENGTH, ...). */
const META_TAIL = new Set([
  "file", "files", "path", "url", "uri", "name", "type", "length", "len", "min", "max", "expiry", "expires",
  "expiration", "ttl", "header", "endpoint", "dir", "env", "var", "enabled", "enable", "required", "policy", "mode",
  "prompt", "label", "field", "hash", "hashed", "id", "prefix", "suffix", "format", "regex", "pattern", "count",
  "size", "age", "lifetime", "timeout", "host", "port", "user", "username", "method", "location", "ref", "arn",
  "version", "rotation", "command", "cmd", "provider", "store", "manager", "kind", "algorithm", "algo",
  "duration", "validity", "hint", "rule", "rules", "reset", "strength", "digits", "sid", "salt", "placeholder",
  "error", "message", "msg", "text", "title", "key_id", "keyid", "source", "secret_name", "query", "param",
  "parameter", "input", "output", "class", "handler", "id_token", "audience", "scope", "scopes", "issuer", "public",
]);

/** Name of a variable that by convention holds a secret. */
export function isSensitiveName(name: string): boolean {
  const w = nameWords(name);
  if (w.length === 0 || w.length > 12) return false;
  const last = w[w.length - 1] as string;
  if (META_TAIL.has(last)) return false;
  for (let i = 0; i < w.length; i++) {
    const word = w[i] as string;
    if (word === "pwd" && w.length === 1) continue; // shell's current directory
    if (word === "pass" && i !== w.length - 1) continue; // PASS_THROUGH, PASS_HOST_HEADER
    if (SENSITIVE_WORDS.has(word)) return true;
    const next = w[i + 1];
    if (next !== undefined && SENSITIVE_PAIRS.has(`${word}_${next}`)) return true;
  }
  return false;
}

/** Variable name of an assignment that ends right before `index` in `line`, if the line looks like KEY=, "key": or key: ... */
export function assignedName(line: string, index: number): string | undefined {
  const prefix = line.slice(Math.max(0, index - 200), index);
  const m = /([A-Za-z_][A-Za-z0-9_.-]{0,80})["'`]?\s{0,4}(?:=|:=|=>|:)\s{0,4}(?:["'`]|[A-Za-z]{2,12}\s)?\s{0,4}$/.exec(prefix);
  // Fallback: the key that starts the line (value embedded in a longer string, e.g. a connection string).
  const name = m?.[1] ?? /^\s{0,40}[{,]?\s{0,10}(?:export\s{1,10})?["']?([A-Za-z_][A-Za-z0-9_.-]{0,80})["']?\s{0,4}(?:=|:)/.exec(line)?.[1];
  if (!name) return undefined;
  return name.slice(0, 80);
}

export type PinState = "digest" | "tag" | "latest" | "untagged";

/** How a container image reference is pinned. */
export function imagePin(image: string): PinState {
  if (image.includes("@")) return "digest";
  const last = image.slice(image.lastIndexOf("/") + 1);
  const c = last.indexOf(":");
  if (c < 0) return "untagged";
  return last.slice(c + 1).toLowerCase() === "latest" ? "latest" : "tag";
}

/** Container ports of databases, caches and search engines that should not face every interface. */
export const DB_PORTS = new Set([
  1433, 1521, 2379, 3306, 5432, 5984, 6379, 7474, 7687, 8086, 8123, 9042, 9200, 9300, 11211, 26257, 27017, 27018,
  28015,
]);

/** Linux capabilities that break container isolation. */
export const DANGEROUS_CAPS = new Set([
  "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN", "BPF", "SYS_BOOT",
  "PERFMON", "SYS_TIME",
]);

/** Download piped into an interpreter: curl ... | sh, sh -c "$(curl ...)", bash <(wget ...). */
export function pipesDownloadToShell(text: string): boolean {
  const dl = /\b(?:curl|wget)\b/.exec(text);
  if (dl) {
    const after = text.slice(dl.index);
    if (
      /\|\s{0,10}(?:sudo\s{1,10}(?:-[A-Za-z]{1,10}\s{1,10}){0,3})?(?:env\s{1,10})?(?:\/usr)?(?:\/local)?(?:\/bin\/)?(?:ba|z|da|k|a)?sh\b/.test(after) ||
      /\|\s{0,10}(?:sudo\s{1,10})?(?:\/usr)?(?:\/bin\/)?(?:python[23]?|perl|ruby|node)\b/.test(after)
    ) {
      return true;
    }
  }
  return /\b(?:ba|z)?sh\s{1,10}(?:-c\s{1,10}["']?\$\(\s{0,5}|<\(\s{0,5})(?:curl|wget)\b/.test(text);
}

/** PowerShell download piped into Invoke-Expression. */
export function pipesDownloadToIex(text: string): boolean {
  if (!/\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b/i.test(text)) return false;
  return /\|\s{0,10}(?:iex|Invoke-Expression)\b/i.test(text) || /\b(?:iex|Invoke-Expression)\s{0,10}\(/i.test(text);
}
