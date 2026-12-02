// Docker Compose rules (docker-compose*.yml, compose*.yml).

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip, DANGEROUS_CAPS, DB_PORTS, imagePin, truthy, unquote, WEAK_PASSWORDS } from "./text.ts";
import { childrenEnd, itemFields, listValues, parseYaml, type YLine } from "./yaml.ts";

export function isComposeFile(f: FileInfo): boolean {
  return /^(?:docker-)?compose(?:[.-][\w.-]{0,80})?\.ya?ml$/.test(f.base);
}

const ys = (src: SourceFile): YLine[] => memo(src, "yaml", () => parseYaml(src.lines));

/** KEY/value pairs in environment lists (- KEY=value) and maps (KEY: value). */
function envEntries(src: SourceFile): Array<{ name: string; value: string; line: number }> {
  return memo(src, "compose.env", () => {
    const out: Array<{ name: string; value: string; line: number }> = [];
    for (const y of ys(src)) {
      if (y.blank || y.scalar) continue;
      if (y.dash && y.key === null) {
        const v = unquote(y.value);
        const eq = v.indexOf("=");
        if (eq > 0) out.push({ name: v.slice(0, eq).trim(), value: unquote(v.slice(eq + 1)), line: y.n + 1 });
      } else if (y.key !== null && y.value !== "") {
        out.push({ name: y.key, value: unquote(y.value), line: y.n + 1 });
      }
    }
    return out;
  });
}

/** Short port syntax: [IP:][HOST:]CONTAINER[/proto]. */
function parsePort(spec: string): { ip: string; container: number } | null {
  let s = unquote(spec).trim().replace(/\/(?:tcp|udp|sctp)$/i, "");
  let ip = "";
  if (s.startsWith("[")) {
    const j = s.indexOf("]");
    if (j < 0) return null;
    ip = s.slice(1, j);
    s = s.slice(j + 1).replace(/^:/, "");
  }
  const parts = s.split(":");
  if (parts.length >= 3) ip = parts.slice(0, -2).join(":");
  const c = parts[parts.length - 1] ?? "";
  if (!/^\d{1,5}$/.test(c)) return null;
  return { ip, container: Number(c) };
}

const isPublicIp = (ip: string): boolean => ip === "" || ip === "0.0.0.0" || ip === "::" || ip === "[::]";

const SENSITIVE_HOST_PATHS = new Set(["/", "/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/run", "/run", "/var/lib/docker", "/home"]);

function keyValueHits(src: SourceFile, key: string, test: (v: string) => boolean): RuleHit[] {
  return ys(src)
    .filter((y) => !y.blank && !y.scalar && y.key === key && test(unquote(y.value)))
    .map((y) => ({ line: y.n + 1 }));
}

const base = { area: "compose", files: isComposeFile } as const;

export const composeRules: Rule[] = [
  {
    ...base,
    id: "compose.privileged",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.composePrivileged, REF.dockerRunPrivileged, REF.owaspDocker, REF.cisDocker],
    check: (src) => keyValueHits(src, "privileged", truthy),
  },
  {
    ...base,
    id: "compose.network_host",
    severity: "medium",
    references: [REF.composeNetworkMode, REF.dockerNetwork, REF.cisDocker],
    check: (src) => keyValueHits(src, "network_mode", (v) => v === "host"),
  },
  {
    ...base,
    id: "compose.pid_host",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.composePid, REF.cisDocker],
    check: (src) => keyValueHits(src, "pid", (v) => v === "host"),
  },
  {
    ...base,
    id: "compose.ipc_host",
    severity: "medium",
    references: [REF.composeIpc, REF.cisDocker],
    check: (src) => keyValueHits(src, "ipc", (v) => v === "host"),
  },
  {
    ...base,
    id: "compose.docker_sock",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.dockerDaemonSurface, REF.owaspDocker, REF.cisDocker],
    check(src) {
      return ys(src)
        .filter(
          (y) =>
            !y.blank &&
            !y.scalar &&
            ((y.dash && y.key === null) || y.key === "source" || y.key === "volumes") &&
            y.value.includes("docker.sock"),
        )
        .map((y) => ({ line: y.n + 1 }));
    },
  },
  {
    ...base,
    id: "compose.host_root_mount",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.composeVolumes, REF.owaspDocker, REF.cisDocker],
    check(src) {
      const out: RuleHit[] = [];
      for (const y of ys(src)) {
        if (y.blank || y.scalar) continue;
        let host: string | null = null;
        if (y.dash && y.key === null) {
          const v = unquote(y.value);
          if (v.startsWith("/") && v.includes(":")) host = v.slice(0, v.indexOf(":"));
        } else if (y.key === "source") host = unquote(y.value);
        if (host === null) continue;
        const norm = host.length > 1 ? host.replace(/\/+$/, "") : host;
        if (SENSITIVE_HOST_PATHS.has(norm)) out.push({ line: y.n + 1, params: { path: norm } });
      }
      return out;
    },
  },
  {
    ...base,
    id: "compose.db_port_public",
    severity: "high",
    cwe: "CWE-284",
    references: [REF.composePorts, REF.dockerPortFirewall, REF.cisDocker],
    check(src) {
      const out: RuleHit[] = [];
      const lines = ys(src);
      for (let i = 0; i < lines.length; i++) {
        const y = lines[i] as YLine;
        if (y.blank || y.scalar || y.key !== "ports") continue;
        for (const e of listValues(lines, i)) {
          const p = parsePort(e.value);
          if (p && isPublicIp(p.ip) && DB_PORTS.has(p.container)) out.push({ line: e.n + 1, params: { port: p.container } });
        }
        const end = childrenEnd(lines, i);
        for (let j = i + 1; j < end; j++) {
          const d = lines[j] as YLine;
          if (!d.dash || d.key === null || d.scalar) continue;
          const f = itemFields(lines, j);
          const target = f.get("target");
          if (!target) continue;
          const port = Number(unquote(target.value));
          const ip = unquote(f.get("host_ip")?.value ?? "");
          if (DB_PORTS.has(port) && isPublicIp(ip)) out.push({ line: target.n + 1, params: { port } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "compose.weak_db_password",
    severity: "high",
    cwe: "CWE-1393",
    references: [REF.composeSecrets, REF.postgresImage, REF.mysqlImage, REF.owaspSecrets],
    check(src) {
      return envEntries(src)
        .filter((e) => /^[A-Z][A-Z0-9_]{0,100}(?:PASSWORD|PASSWD|_PASS|_PWD)$/.test(e.name) && WEAK_PASSWORDS.has(e.value.toLowerCase()))
        .map((e) => ({ line: e.line, params: { variable: clip(e.name, 80) } }));
    },
  },
  {
    ...base,
    id: "compose.db_no_auth",
    severity: "high",
    cwe: "CWE-306",
    references: [REF.postgresImage, REF.mysqlImage, REF.owaspDocker],
    check(src) {
      return envEntries(src)
        .filter((e) => {
          const n = e.name.toUpperCase();
          const v = e.value.toLowerCase();
          if (n === "POSTGRES_HOST_AUTH_METHOD") return v === "trust";
          if (/^(?:MYSQL|MARIADB)_ALLOW_EMPTY(?:_ROOT)?_PASSWORD$/.test(n) || n === "ALLOW_EMPTY_PASSWORD") {
            return v === "yes" || v === "true" || v === "1";
          }
          if (n === "XPACK.SECURITY.ENABLED") return v === "false";
          return false;
        })
        .map((e) => ({ line: e.line, params: { variable: clip(e.name, 80) } }));
    },
  },
  {
    ...base,
    id: "compose.cap_add",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.composeCapAdd, REF.owaspDocker, REF.cisDocker],
    check(src) {
      const out: RuleHit[] = [];
      const lines = ys(src);
      for (let i = 0; i < lines.length; i++) {
        const y = lines[i] as YLine;
        if (y.blank || y.scalar || y.key !== "cap_add") continue;
        for (const e of listValues(lines, i)) {
          const cap = e.value.toUpperCase().replace(/^CAP_/, "");
          if (DANGEROUS_CAPS.has(cap)) out.push({ line: e.n + 1, params: { capability: cap } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "compose.security_opt_unconfined",
    severity: "high",
    cwe: "CWE-693",
    references: [REF.composeSecurityOpt, REF.dockerSeccomp, REF.cisDocker],
    check(src) {
      const out: RuleHit[] = [];
      const lines = ys(src);
      for (let i = 0; i < lines.length; i++) {
        const y = lines[i] as YLine;
        if (y.blank || y.scalar || y.key !== "security_opt") continue;
        for (const e of listValues(lines, i)) {
          const opt = e.value.toLowerCase().replace("=", ":").replace(/\s+/g, "");
          if (opt === "seccomp:unconfined" || opt === "apparmor:unconfined" || opt === "label:disable" || opt === "systempaths:unconfined") {
            out.push({ line: e.n + 1, params: { option: opt } });
          }
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "compose.image_unpinned",
    severity: "low",
    cwe: "CWE-1357",
    references: [REF.composeImage, REF.dockerPinBase],
    check(src) {
      const out: RuleHit[] = [];
      for (const y of ys(src)) {
        if (y.blank || y.scalar || y.key !== "image") continue;
        const img = unquote(y.value);
        if (img === "" || img.includes("$")) continue;
        const pin = imagePin(img);
        if (pin === "latest" || pin === "untagged") out.push({ line: y.n + 1, params: { image: clip(img), reason: pin } });
      }
      return out;
    },
  },
];

