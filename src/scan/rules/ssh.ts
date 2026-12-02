// OpenSSH server rules (sshd_config, sshd_config.d/*.conf).
// sshd uses the first value of each keyword; settings after the first Match block are conditional and skipped.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip } from "./text.ts";

export function isSshdConfig(f: FileInfo): boolean {
  return f.base.startsWith("sshd_config") || (f.dir === "sshd_config.d" && f.ext === ".conf");
}

interface Setting {
  value: string;
  line: number;
}

function settings(src: SourceFile): Map<string, Setting> {
  return memo(src, "sshd", () => {
    const out = new Map<string, Setting>();
    for (let i = 0; i < src.lines.length; i++) {
      const t = (src.lines[i] ?? "").trim();
      if (t === "" || t.startsWith("#")) continue;
      const m = /^([A-Za-z][A-Za-z0-9]{0,40})(?:\s{0,10}=\s{0,10}|\s{1,10})(.*)$/.exec(t);
      if (!m) continue;
      const kw = (m[1] as string).toLowerCase();
      if (kw === "match") break;
      let value = (m[2] ?? "").trim();
      const hash = value.indexOf(" #");
      if (hash >= 0) value = value.slice(0, hash).trim();
      value = value.replace(/^"(.*)"$/, "$1");
      if (!out.has(kw)) out.set(kw, { value, line: i + 1 });
    }
    return out;
  });
}

function flag(keyword: string, bad: (v: string) => boolean): (src: SourceFile) => RuleHit[] {
  return (src) => {
    const s = settings(src).get(keyword);
    return s && bad(s.value.toLowerCase()) ? [{ line: s.line }] : [];
  };
}

const yes = (v: string): boolean => v === "yes";

/** Weak entries of an algorithm list. "-list" removes algorithms and is never weak. */
function weakAlgos(keyword: string, weak: (a: string) => boolean): (src: SourceFile) => RuleHit[] {
  return (src) => {
    const s = settings(src).get(keyword);
    if (!s) return [];
    const v = s.value.toLowerCase();
    if (v.startsWith("-")) return [];
    const found = v
      .replace(/^[+^]/, "")
      .split(",")
      .map((a) => a.trim())
      .filter((a) => a !== "" && weak(a));
    return found.length > 0 ? [{ line: s.line, params: { algorithms: clip(found.join(", ")) } }] : [];
  };
}

const WEAK_CIPHERS = new Set([
  "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc",
  "cast128-cbc", "rijndael-cbc@lysator.liu.se", "des-cbc", "none",
]);
const WEAK_KEX = new Set([
  "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
  "gss-gex-sha1-", "gss-group1-sha1-", "gss-group14-sha1-",
]);

const base = { area: "ssh", files: isSshdConfig } as const;

export const sshRules: Rule[] = [
  {
    ...base,
    id: "ssh.permit_root_login",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.sshdPermitRootLogin, REF.cisLinux, REF.mozillaSsh],
    check: flag("permitrootlogin", yes),
  },
  {
    ...base,
    id: "ssh.password_auth",
    severity: "medium",
    cwe: "CWE-307",
    references: [REF.sshdPasswordAuthentication, REF.cisLinux, REF.mozillaSsh],
    check: flag("passwordauthentication", yes),
  },
  {
    ...base,
    id: "ssh.empty_passwords",
    severity: "critical",
    cwe: "CWE-258",
    references: [REF.sshdPermitEmptyPasswords, REF.cisLinux],
    check: flag("permitemptypasswords", yes),
  },
  {
    ...base,
    id: "ssh.protocol_1",
    severity: "critical",
    cwe: "CWE-327",
    references: [REF.sshd, REF.rfc4253, REF.cisLinux],
    check: flag("protocol", (v) => v.split(/[,\s]+/).includes("1")),
  },
  {
    ...base,
    id: "ssh.weak_ciphers",
    severity: "high",
    cwe: "CWE-327",
    references: [REF.sshdCiphers, REF.cisLinux, REF.mozillaSsh],
    check: weakAlgos("ciphers", (a) => WEAK_CIPHERS.has(a)),
  },
  {
    ...base,
    id: "ssh.weak_macs",
    severity: "medium",
    cwe: "CWE-327",
    references: [REF.sshdMacs, REF.cisLinux, REF.mozillaSsh],
    check: weakAlgos("macs", (a) => /^(?:hmac-md5|hmac-sha1|umac-64|hmac-ripemd160)/.test(a)),
  },
  {
    ...base,
    id: "ssh.weak_kex",
    severity: "medium",
    cwe: "CWE-327",
    references: [REF.sshdKex, REF.rfc9142, REF.cisLinux],
    check: weakAlgos("kexalgorithms", (a) => WEAK_KEX.has(a) || [...WEAK_KEX].some((w) => w.endsWith("-") && a.startsWith(w))),
  },
  {
    ...base,
    id: "ssh.x11_forwarding",
    severity: "low",
    references: [REF.sshdX11, REF.cisLinux],
    check: flag("x11forwarding", yes),
  },
  {
    ...base,
    id: "ssh.max_auth_tries",
    severity: "low",
    cwe: "CWE-307",
    references: [REF.sshdMaxAuthTries, REF.cisLinux],
    check(src) {
      const s = settings(src).get("maxauthtries");
      if (!s || !/^\d{1,6}$/.test(s.value)) return [];
      const n = Number(s.value);
      return n > 4 ? [{ line: s.line, params: { value: n } }] : [];
    },
  },
  {
    ...base,
    id: "ssh.hostbased_auth",
    severity: "medium",
    cwe: "CWE-287",
    references: [REF.sshdHostbased, REF.cisLinux],
    check: flag("hostbasedauthentication", yes),
  },
  {
    ...base,
    id: "ssh.permit_user_environment",
    severity: "medium",
    cwe: "CWE-15",
    references: [REF.sshdUserEnvironment, REF.cisLinux],
    check: flag("permituserenvironment", (v) => v !== "no"),
  },
];
