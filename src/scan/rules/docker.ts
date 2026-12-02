// Dockerfile rules. Instructions are parsed with line continuations, comments, heredocs and multi-stage builds.

import { memo, type FileInfo, type Rule, type RuleHit, type SourceFile } from "./model.ts";
import { REF } from "./refs.ts";
import { clip, hostOf, imagePin, isLiteralSecret, isSensitiveName, pipesDownloadToShell, unquote } from "./text.ts";

export function isDockerfile(f: FileInfo): boolean {
  const b = f.base;
  return (
    b === "dockerfile" ||
    b.startsWith("dockerfile.") ||
    b.endsWith(".dockerfile") ||
    b === "containerfile" ||
    b.startsWith("containerfile.")
  );
}

export interface Instr {
  /** 1-based line of the instruction keyword. */
  line: number;
  cmd: string;
  args: string;
}

interface Stage {
  from: Instr;
  image: string;
  alias: string | null;
  instrs: Instr[];
}

const MAX_ARGS = 200_000;

export function parseDockerfile(lines: string[]): Instr[] {
  let escape = "\\";
  for (const l of lines) {
    const m = /^#\s{0,10}([A-Za-z]{1,20})\s{0,10}=\s{0,10}(\S{1,100})\s{0,10}$/.exec(l);
    if (!m) break;
    if ((m[1] as string).toLowerCase() === "escape" && (m[2] === "`" || m[2] === "\\")) escape = m[2];
  }
  const out: Instr[] = [];
  let start = -1;
  let buf: string[] = [];
  let size = 0;
  let heredoc: string | null = null;
  const flush = (): void => {
    if (start >= 0) {
      const text = buf.join(" ").trim();
      const m = /^([A-Za-z]{2,12})(?:\s+([\s\S]*))?$/.exec(text);
      if (m) out.push({ line: start + 1, cmd: (m[1] as string).toUpperCase(), args: (m[2] ?? "").trim() });
    }
    start = -1;
    buf = [];
    size = 0;
  };
  const push = (s: string): void => {
    if (size > MAX_ARGS) return;
    buf.push(s);
    size += s.length + 1;
  };
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i] ?? "";
    if (heredoc !== null) {
      if (raw.trim() === heredoc) {
        heredoc = null;
        flush();
      } else push(raw.trim());
      continue;
    }
    const t = raw.trim();
    if (start < 0) {
      if (t === "" || t.startsWith("#")) continue;
      start = i;
    } else if (t === "" || t.startsWith("#")) continue;
    let piece = raw.trimEnd();
    const cont = piece.endsWith(escape);
    if (cont) piece = piece.slice(0, -1);
    push(piece);
    if (!cont) {
      const first = (buf[0] ?? "").trimStart().slice(0, 4).toUpperCase();
      const hd = /<<-?\s{0,3}["']?([A-Za-z_][A-Za-z0-9_]{0,40})["']?/.exec(piece);
      if (hd && (first.startsWith("RUN") || first.startsWith("COPY") || first.startsWith("ADD"))) {
        heredoc = hd[1] as string;
        continue;
      }
      flush();
    }
  }
  flush();
  return out;
}

function stagesOf(instrs: Instr[]): Stage[] {
  const stages: Stage[] = [];
  for (const ins of instrs) {
    if (ins.cmd === "FROM") {
      const tokens = ins.args.split(/\s+/).filter((t) => t !== "" && !t.startsWith("--"));
      const image = tokens[0] ?? "";
      const alias = (tokens[1] ?? "").toLowerCase() === "as" ? (tokens[2] ?? "").toLowerCase() || null : null;
      stages.push({ from: ins, image, alias, instrs: [] });
    } else {
      stages[stages.length - 1]?.instrs.push(ins);
    }
  }
  return stages;
}

function parsed(src: SourceFile): { instrs: Instr[]; stages: Stage[] } {
  return memo(src, "docker", () => {
    const instrs = parseDockerfile(src.lines);
    return { instrs, stages: stagesOf(instrs) };
  });
}

/** Non-flag tokens of COPY/ADD (JSON array form supported). */
function copyTokens(args: string): { flags: string[]; paths: string[] } {
  const t = args.trim();
  const words = t.split(/\s+/).filter((w) => w !== "");
  const flags = words.filter((w) => w.startsWith("--"));
  const rest = t.replace(/^(?:--\S+\s+)+/, "").trim();
  if (rest.startsWith("[")) {
    try {
      const arr: unknown = JSON.parse(rest);
      if (Array.isArray(arr)) return { flags, paths: arr.filter((x): x is string => typeof x === "string") };
    } catch {
      /* fall through to word split */
    }
  }
  return { flags, paths: words.filter((w) => !w.startsWith("--")) };
}

const SENSITIVE_FILES = new Set([
  ".env", ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
  "credentials", ".htpasswd", ".dockercfg", "secrets.json", "service-account.json",
]);
const ENV_TEMPLATE = /\.(?:example|sample|template|dist|defaults|schema|tpl)$/;

function isSensitiveFile(base: string): boolean {
  if (SENSITIVE_FILES.has(base)) return true;
  if (base.startsWith(".env.") && !ENV_TEMPLATE.test(base)) return true;
  return /\.(?:pem|key|p12|pfx|jks|keystore)$/.test(base);
}

/** ENV/ARG pairs: KEY=value (quoted or not) and legacy "ENV KEY value". */
function envPairs(cmd: string, args: string): Array<{ name: string; value: string }> {
  const t = args.trim();
  const first = /^([A-Za-z_][A-Za-z0-9_.-]{0,200})(=|\s+)/.exec(t);
  if (!first) return [];
  if (first[2] !== "=") {
    if (cmd !== "ENV") return [];
    return [{ name: first[1] as string, value: t.slice(first[0].length).trim() }];
  }
  const out: Array<{ name: string; value: string }> = [];
  const re = /([A-Za-z_][A-Za-z0-9_.-]{0,200})=("(?:[^"\\]|\\.){0,4000}"|'[^']{0,4000}'|[^\s"']\S{0,4000}|)/g;
  for (const m of t.matchAll(re)) out.push({ name: m[1] as string, value: unquote(m[2] ?? "") });
  return out;
}

const runs = (src: SourceFile): Instr[] => parsed(src).instrs.filter((i) => i.cmd === "RUN");

const base = { area: "docker", files: isDockerfile } as const;

export const dockerRules: Rule[] = [
  {
    ...base,
    id: "docker.user_root",
    severity: "high",
    cwe: "CWE-250",
    references: [REF.dockerUser, REF.dockerfileUser, REF.owaspDocker, REF.cisDocker],
    check(src) {
      const u = finalUser(parsed(src).stages);
      if (!u || !u.instr) return [];
      const name = (u.instr.args.split(/\s+/)[0] ?? "").split(":")[0]?.toLowerCase() ?? "";
      return name === "root" || name === "0" ? [{ line: u.instr.line }] : [];
    },
  },
  {
    ...base,
    id: "docker.no_user",
    severity: "medium",
    cwe: "CWE-250",
    references: [REF.dockerUser, REF.dockerfileUser, REF.owaspDocker, REF.cisDocker],
    check(src) {
      const u = finalUser(parsed(src).stages);
      if (!u || u.instr) return [];
      if (/nonroot|rootless/i.test(u.baseImage)) return [];
      return [{ line: u.finalFrom.line, params: { image: clip(u.baseImage) } }];
    },
  },
  {
    ...base,
    id: "docker.from_latest",
    severity: "medium",
    cwe: "CWE-1357",
    references: [REF.dockerPinBase, REF.owaspDocker],
    check: (src) => fromHits(src, "latest"),
  },
  {
    ...base,
    id: "docker.from_untagged",
    severity: "medium",
    cwe: "CWE-1357",
    references: [REF.dockerPinBase, REF.owaspDocker],
    check: (src) => fromHits(src, "untagged"),
  },
  {
    ...base,
    id: "docker.add_url",
    severity: "medium",
    cwe: "CWE-494",
    references: [REF.dockerAddCopy, REF.dockerfileAdd],
    check(src) {
      const out: RuleHit[] = [];
      for (const ins of parsed(src).instrs) {
        if (ins.cmd !== "ADD") continue;
        const { flags, paths } = copyTokens(ins.args);
        if (flags.some((f) => f.toLowerCase().startsWith("--checksum"))) continue;
        for (const p of paths.slice(0, -1)) {
          if (/^https?:\/\//i.test(p)) out.push({ line: ins.line, params: { host: hostOf(p) } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "docker.curl_pipe_shell",
    severity: "medium",
    cwe: "CWE-494",
    references: [REF.owaspDocker, REF.dockerBest],
    check: (src) => runs(src).filter((i) => pipesDownloadToShell(i.args)).map((i) => ({ line: i.line })),
  },
  {
    ...base,
    id: "docker.secret_env",
    severity: "high",
    cwe: "CWE-798",
    references: [REF.dockerBuildSecrets, REF.owaspDocker, REF.owaspSecrets],
    check(src) {
      const out: RuleHit[] = [];
      for (const ins of parsed(src).instrs) {
        if (ins.cmd !== "ENV" && ins.cmd !== "ARG") continue;
        for (const p of envPairs(ins.cmd, ins.args)) {
          if (!isSensitiveName(p.name) || p.value.includes("$") || !isLiteralSecret(p.value)) continue;
          out.push({ line: ins.line, params: { instruction: ins.cmd, variable: clip(p.name, 80) } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "docker.apt_no_recommends",
    severity: "low",
    references: [REF.dockerApt],
    check(src) {
      if (src.content.includes("Install-Recommends")) return [];
      return runs(src)
        .filter(
          (i) =>
            /\bapt(?:-get)?\s{1,10}(?:-{1,2}[A-Za-z][\w=.-]{0,40}\s{1,10}){0,6}install\b/.test(i.args) &&
            !i.args.includes("--no-install-recommends"),
        )
        .map((i) => ({ line: i.line }));
    },
  },
  {
    ...base,
    id: "docker.sudo",
    severity: "low",
    cwe: "CWE-250",
    references: [REF.dockerUser],
    check: (src) => runs(src).filter((i) => /\bsudo\b/.test(i.args)).map((i) => ({ line: i.line })),
  },
  {
    ...base,
    id: "docker.no_healthcheck",
    severity: "low",
    references: [REF.dockerfileHealthcheck, REF.cisDocker],
    check(src) {
      const { instrs, stages } = parsed(src);
      if (stages.length === 0 || instrs.some((i) => i.cmd === "HEALTHCHECK")) return [];
      return [{ line: null }];
    },
  },
  {
    ...base,
    id: "docker.chmod_777",
    severity: "medium",
    cwe: "CWE-732",
    references: [REF.owaspDocker, REF.dockerfileCopyChmod],
    check(src) {
      const out: RuleHit[] = [];
      for (const ins of parsed(src).instrs) {
        if (
          (ins.cmd === "RUN" &&
            /\bchmod\s{1,10}(?:-[A-Za-z]{1,5}\s{1,10}){0,3}(?:0?777\b|[ugoa]{0,4}\+rwx\b|o\+w\b)/.test(ins.args)) ||
          ((ins.cmd === "COPY" || ins.cmd === "ADD") && /--chmod=0?777\b/.test(ins.args))
        ) {
          out.push({ line: ins.line });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "docker.copy_sensitive",
    severity: "medium",
    cwe: "CWE-538",
    references: [REF.dockerBuildSecrets, REF.dockerIgnore, REF.owaspDocker],
    check(src) {
      const out: RuleHit[] = [];
      for (const ins of parsed(src).instrs) {
        if (ins.cmd !== "COPY" && ins.cmd !== "ADD") continue;
        const { flags, paths } = copyTokens(ins.args);
        if (flags.some((f) => f.toLowerCase().startsWith("--from"))) continue;
        for (const p of paths.slice(0, -1)) {
          const b = p.replace(/\/+$/, "").split("/").pop()?.toLowerCase() ?? "";
          if (isSensitiveFile(b)) out.push({ line: ins.line, params: { file: clip(b, 60) } });
        }
      }
      return out;
    },
  },
  {
    ...base,
    id: "docker.expose_ssh",
    severity: "low",
    references: [REF.dockerfileExpose, REF.owaspDocker],
    check(src) {
      return parsed(src)
        .instrs.filter((i) => i.cmd === "EXPOSE" && i.args.split(/\s+/).some((t) => t.split("/")[0] === "22"))
        .map((i) => ({ line: i.line, params: { port: 22 } }));
    },
  },
];

function fromHits(src: SourceFile, want: "latest" | "untagged"): RuleHit[] {
  const out: RuleHit[] = [];
  const aliases = new Set<string>();
  for (const st of parsed(src).stages) {
    const img = st.image;
    const lower = img.toLowerCase();
    if (img !== "" && !img.includes("$") && lower !== "scratch" && !aliases.has(lower) && imagePin(img) === want) {
      out.push({ line: st.from.line, params: { image: clip(img) } });
    }
    if (st.alias) aliases.add(st.alias);
  }
  return out;
}

/** Effective USER of the final stage, following FROM <earlier stage> chains. */
function finalUser(stages: Stage[]): { instr: Instr | null; baseImage: string; finalFrom: Instr } | null {
  const last = stages[stages.length - 1];
  if (!last) return null;
  let idx = stages.length - 1;
  for (let depth = 0; depth < 50; depth++) {
    const st = stages[idx] as Stage;
    let user: Instr | null = null;
    for (const ins of st.instrs) if (ins.cmd === "USER") user = ins;
    if (user) return { instr: user, baseImage: st.image, finalFrom: last.from };
    const parent = stages.findIndex((s, j) => j < idx && s.alias !== null && s.alias === st.image.toLowerCase());
    if (parent < 0) return { instr: null, baseImage: st.image, finalFrom: last.from };
    idx = parent;
  }
  return null;
}
