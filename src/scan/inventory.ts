// System inventory: OS version, runtimes on PATH, installed applications (Windows registry) and OS packages
// (dpkg, rpm, apk database). Fixed programs only, absolute paths, never a shell, short timeouts, capped output (Z6).
//
// S-04, N-05: toolchain proxies (rustup, dotnet, go, volta, asdf, mise, pyenv) read configuration from the current
// folder AND every folder above it (rust-toolchain.toml, global.json, go.work, .tool-versions, .python-version …)
// and may run a program it points at. So every program runs in a fresh, empty folder under Czujka's own run folder
// (user-only; never the system temp folder, where another account can drop a rust-toolchain.toml one level up),
// every folder above it is checked for such files first (a tool they affect is not run: inventory.toolchain_override),
// with a minimal environment, and programs are found by our own PATH search that skips relative entries, the current
// folder and network paths (no planted binary next to the daemon's working folder).
//
// N-14: programs run by the inventory must not reach the internet (update checks, telemetry, toolchain downloads):
// every documented opt-out is set and the proxy variables point at a dead local port. Per-probe review:
// docs/research/uwagi-scan.md, "Runda 2".

import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { homedir, release } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, parse as parsePath, resolve as resolvePath, sep } from "node:path";
import { resolvePaths } from "../core/paths.ts";
import type { InventoryItem, InventoryResult, ScanWarning } from "../core/types.ts";
import { parseToml } from "./formats/toml.ts";

const RUNTIME_TIMEOUT_MS = 3000;
const REGISTRY_TIMEOUT_MS = 20_000;
const PACKAGES_TIMEOUT_MS = 20_000;
const MAX_OUTPUT = 64 * 1024;
const MAX_BIG_OUTPUT = 48 * 1024 * 1024;
const MAX_APPS = 2000;
const MAX_OS_PACKAGES = 50_000;
const CONCURRENCY = 6;

export interface RunResult {
  code: number | null;
  out: string;
  timedOut: boolean;
}

const WIN = process.platform === "win32";

/** Options every inventory program is started with. */
export interface NeutralSpawnOptions {
  cwd: string;
  env: Record<string, string>;
  stdin: "ignore";
  stdout: "pipe";
  stderr: "pipe";
  windowsHide: true;
}

/** Starts a process. Replaceable in tests to inspect what would be started. */
export type Spawner = (cmd: string[], opts: NeutralSpawnOptions) => ReturnType<typeof Bun.spawn>;

const defaultSpawner: Spawner = (cmd, opts) => Bun.spawn(cmd, opts);

/** Variables copied from the daemon's environment: where things are installed, never what to run. */
const ENV_KEEP = [
  "PATH", "SystemRoot", "windir", "SystemDrive", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
  "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
  "PATHEXT", "USER", "LOGNAME",
  // tool homes (installation folders chosen by the user; the per-project selectors such as RUSTUP_TOOLCHAIN,
  // PYENV_VERSION or GOTOOLCHAIN are left out on purpose)
  "RUSTUP_HOME", "CARGO_HOME", "VOLTA_HOME", "PYENV_ROOT", "PYENV", "PYENV_HOME", "ASDF_DIR", "ASDF_DATA_DIR", "MISE_DATA_DIR",
  "NVM_DIR", "NVM_HOME", "NVM_SYMLINK", "JAVA_HOME", "DOTNET_ROOT", "GOROOT", "GOPATH",
];

function envGet(name: string): string | undefined {
  const direct = process.env[name];
  if (direct !== undefined || !WIN) return direct;
  const low = name.toLowerCase();
  for (const [k, v] of Object.entries(process.env)) if (k.toLowerCase() === low) return v;
  return undefined;
}

/** A local port nothing listens on: a program that still tries the network gets "connection refused" at once. */
export const DEAD_PROXY = "http://127.0.0.1:9";

/**
 * Opt-outs of update checks, telemetry and downloads (N-14), all documented by their tools, plus proxies pointing at
 * DEAD_PROXY for anything that ignores them.
 */
const OFFLINE_ENV: Readonly<Record<string, string>> = {
  // HashiCorp Checkpoint (Terraform, Packer, Vagrant, Consul)
  CHECKPOINT_DISABLE: "1",
  DO_NOT_TRACK: "1",
  NEXT_TELEMETRY_DISABLED: "1",
  // .NET SDK
  DOTNET_CLI_TELEMETRY_OPTOUT: "1",
  DOTNET_NOLOGO: "1",
  DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
  DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE: "1",
  DOTNET_GENERATE_ASPNET_CERTIFICATE: "false",
  DOTNET_ADD_GLOBAL_TOOLS_TO_PATH: "false",
  // package managers and CLIs
  HOMEBREW_NO_AUTO_UPDATE: "1",
  HOMEBREW_NO_ANALYTICS: "1",
  NPM_CONFIG_UPDATE_NOTIFIER: "false",
  NO_UPDATE_NOTIFIER: "1",
  PIP_DISABLE_PIP_VERSION_CHECK: "1",
  YARN_ENABLE_TELEMETRY: "0",
  AZURE_CORE_COLLECT_TELEMETRY: "0",
  SAM_CLI_TELEMETRY: "0",
  POWERSHELL_TELEMETRY_OPTOUT: "1",
  POWERSHELL_UPDATECHECK: "Off",
  GH_NO_UPDATE_NOTIFIER: "1",
  DENO_NO_UPDATE_CHECK: "1",
  // Go: no toolchain switch, no module proxy, no telemetry upload
  GOTOOLCHAIN: "local",
  GOPROXY: "off",
  GOTELEMETRY: "off",
  // rustup and mise must not install anything
  RUSTUP_AUTO_INSTALL: "0",
  MISE_YES: "0",
  MISE_OFFLINE: "1",
  // anything left goes to a dead port
  HTTPS_PROXY: DEAD_PROXY,
  HTTP_PROXY: DEAD_PROXY,
  ALL_PROXY: DEAD_PROXY,
  NO_PROXY: "",
};

/**
 * Default toolchain from rustup's settings.toml (RUSTUP_HOME or ~/.rustup), read without running the proxy. Null when
 * the file is missing or the value is not a plain toolchain name (a path is never passed on).
 */
export function rustupDefaultToolchain(rustupHome: string | undefined = envGet("RUSTUP_HOME"), home: string = homedir()): string | null {
  const dir = rustupHome && isAbsolute(rustupHome) ? rustupHome : join(home, ".rustup");
  try {
    const file = join(dir, "settings.toml");
    const st = statSync(file);
    if (!st.isFile() || st.size > 256 * 1024) return null;
    const t = parseToml(readFileSync(file, "utf8"));
    const name = typeof t.default_toolchain === "string" ? t.default_toolchain : null;
    return name && /^[A-Za-z0-9][A-Za-z0-9._+-]{0,100}$/.test(name) ? name : null;
  } catch {
    return null;
  }
}

/** Minimal, fixed environment for inventory programs (S-04, N-14). */
export function neutralEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of ENV_KEEP) {
    const v = envGet(k);
    if (typeof v === "string" && v !== "" && !v.includes("\0")) env[k] = v;
  }
  Object.assign(env, { LANG: "C", LC_ALL: "C", NO_COLOR: "1" }, OFFLINE_ENV);
  // Windows variables are case-insensitive; elsewhere curl and others read the lower-case spelling first
  if (!WIN) Object.assign(env, { https_proxy: DEAD_PROXY, http_proxy: DEAD_PROXY, all_proxy: DEAD_PROXY, no_proxy: "" });
  // the user's default toolchain, pinned so no toolchain file can switch it (only when known without running rustup)
  const tc = rustupDefaultToolchain();
  if (tc) env.RUSTUP_TOOLCHAIN = tc;
  return env;
}

/** Base for neutral folders: Czujka's run folder (CZUJKA_HOME or the per-user default), never the system temp folder. */
export function defaultNeutralBase(): string {
  return resolvePaths().run;
}

/** Makes sure the base exists, is a real folder and (POSIX) is ours and not writable by others. Throws when not. */
function checkedBase(base: string): string {
  const abs = resolvePath(base);
  mkdirSync(abs, { recursive: true, mode: 0o700 });
  const st = lstatSync(abs);
  if (!st.isDirectory() || st.isSymbolicLink()) throw new Error("neutral_base_not_a_folder");
  if (!WIN) {
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new Error("neutral_base_owner");
    if ((st.mode & 0o077) !== 0) {
      chmodSync(abs, 0o700);
      if ((lstatSync(abs).mode & 0o022) !== 0) throw new Error("neutral_base_mode");
    }
  }
  return abs;
}

/**
 * Creates a fresh, empty folder "neutral-*" under `base` (default: Czujka's run folder, mode 0700) and checks it
 * really is an empty folder and not a link. Throws when it cannot.
 */
export function makeNeutralDir(base: string = defaultNeutralBase()): string {
  const dir = mkdtempSync(join(checkedBase(base), "neutral-"), {});
  try {
    const st = lstatSync(dir);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error("neutral_dir_not_a_folder");
    if (!WIN && (st.mode & 0o077) !== 0) throw new Error("neutral_dir_mode");
    if (readdirSync(dir).length !== 0) throw new Error("neutral_dir_not_empty");
  } catch (e) {
    removeNeutralDir(dir);
    throw e;
  }
  return dir;
}

export function removeNeutralDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // best effort: an empty folder in temp
  }
}

/** Neutral folder in use; still empty right before a spawn, else a new one is made. */
function checkedNeutral(dir: string): boolean {
  try {
    const st = lstatSync(dir);
    return st.isDirectory() && !st.isSymbolicLink() && readdirSync(dir).length === 0;
  } catch {
    return false;
  }
}

/**
 * Finds a program by our own PATH search. Skips empty and relative entries, the current folder and network
 * paths; on Windows only .exe and .com are accepted (scripts would need a shell). Null when not found.
 */
export function resolveProgram(exe: string, pathValue: string | undefined = envGet("PATH"), cwd: string = process.cwd()): string | null {
  if (!exe || /[\\/]/.test(exe) || exe.includes("\0")) return null;
  const here = resolvePath(cwd);
  const same = (a: string, b: string) => (WIN ? a.toLowerCase() === b.toLowerCase() : a === b);
  const exts = WIN ? (/\.(exe|com)$/i.test(exe) ? [""] : [".exe", ".com"]) : [""];
  for (const raw of (pathValue ?? "").split(delimiter)) {
    const entry = raw.trim().replace(/^"(.*)"$/, "$1");
    if (!entry || !isAbsolute(entry) || /^[\\/]{2}/.test(entry)) continue;
    if (WIN && !/^[A-Za-z]:[\\/]/.test(entry)) continue;
    const dir = resolvePath(entry);
    if (same(dir.replace(/[\\/]+$/, ""), here.replace(/[\\/]+$/, ""))) continue;
    for (const ext of exts) {
      const full = join(dir, exe + ext);
      try {
        const st = statSync(full);
        if (!st.isFile()) continue;
        if (!WIN && (st.mode & 0o111) === 0) continue;
        return full;
      } catch {
        // not here
      }
    }
  }
  return null;
}

/**
 * Runs a program (absolute path) without a shell, in a neutral folder with a minimal environment. Never throws.
 * Without a usable `cwd` it makes its own neutral folder under `neutralDirBase` (default: defaultNeutralBase()).
 */
export async function runFixed(
  cmd: string[],
  opts: { timeoutMs: number; maxBytes: number; signal?: AbortSignal; decode?: (b: Buffer) => string; cwd?: string; spawn?: Spawner; neutralDirBase?: string },
): Promise<RunResult> {
  let own: string | null = null;
  let cwd = opts.cwd;
  if (!cwd || !checkedNeutral(cwd)) {
    try {
      cwd = own = makeNeutralDir(opts.neutralDirBase);
    } catch {
      return { code: null, out: "", timedOut: false };
    }
  }
  try {
    return await runIn(cmd, cwd, opts);
  } finally {
    if (own) removeNeutralDir(own);
  }
}

async function runIn(
  cmd: string[],
  cwd: string,
  opts: { timeoutMs: number; maxBytes: number; signal?: AbortSignal; decode?: (b: Buffer) => string; spawn?: Spawner },
): Promise<RunResult> {
  let proc: ReturnType<typeof Bun.spawn>;
  try {
    proc = (opts.spawn ?? defaultSpawner)(cmd, { cwd, env: neutralEnv(), stdin: "ignore", stdout: "pipe", stderr: "pipe", windowsHide: true });
  } catch {
    return { code: null, out: "", timedOut: false };
  }
  let timedOut = false;
  const kill = () => {
    try {
      proc.kill();
    } catch {
      // already gone
    }
  };
  const timer = setTimeout(() => {
    timedOut = true;
    kill();
  }, opts.timeoutMs);
  const onAbort = () => kill();
  opts.signal?.addEventListener("abort", onAbort, { once: true });
  const collect = async (stream: unknown): Promise<string> => {
    if (!stream || typeof stream === "number") return "";
    const reader = (stream as ReadableStream<Uint8Array>).getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (size < opts.maxBytes) {
          chunks.push(value.subarray(0, opts.maxBytes - size));
          size += Math.min(value.length, opts.maxBytes - size);
        } else {
          kill();
          break;
        }
      }
    } catch {
      // stream closed by kill
    }
    const buf = Buffer.concat(chunks);
    return opts.decode ? opts.decode(buf) : buf.toString("utf8");
  };
  const [o, e] = await Promise.all([collect(proc.stdout), collect(proc.stderr)]);
  let code: number | null = null;
  try {
    code = await proc.exited;
  } catch {
    code = null;
  }
  clearTimeout(timer);
  opts.signal?.removeEventListener("abort", onAbort);
  return { code, out: o + (o && e ? "\n" : "") + e, timedOut };
}

// ---------------------------------------------------------------- toolchain files above the neutral folder (N-05)

/**
 * Files that make a toolchain manager pick or run another program, looked up in the working folder and every
 * folder above it, with the probes they affect. "shims": every probe whose program is a manager's shim (a folder
 * named "shims", or the asdf, mise or Volta home), since those managers serve any tool.
 */
export const TOOLCHAIN_FILES: Readonly<Record<string, readonly string[] | "shims">> = {
  "rust-toolchain": ["rustc", "cargo"],
  "rust-toolchain.toml": ["rustc", "cargo"],
  "global.json": ["dotnet"],
  "go.work": ["go"],
  "go.mod": ["go"],
  ".python-version": ["python", "python3"],
  ".node-version": ["node"],
  ".nvmrc": ["node"],
  ".ruby-version": ["ruby"],
  ".tool-versions": "shims",
  "mise.toml": "shims",
  ".mise.toml": "shims",
  "mise.local.toml": "shims",
  ".mise.local.toml": "shims",
  ".config/mise.toml": "shims",
  ".config/mise/config.toml": "shims",
  ".mise/config.toml": "shims",
  "mise/config.toml": "shims",
  // package.json counts only with a "volta" field (Volta pins node, npm, yarn there)
  "package.json": ["node"],
};

export interface ToolchainOverride {
  /** Absolute path of the file found. */
  file: string;
  tools: readonly string[] | "shims";
}

function hasVoltaField(file: string): boolean {
  try {
    const st = statSync(file);
    if (!st.isFile() || st.size > 1024 * 1024) return true; // too big to check: assume the worst
    const j = JSON.parse(readFileSync(file, "utf8")) as unknown;
    return !!j && typeof j === "object" && "volta" in (j as Record<string, unknown>);
  } catch {
    return true; // unreadable: assume the worst
  }
}

/** Toolchain files in `dir` and every folder above it, up to the root. Only names are checked (package.json: its "volta" field). */
export function toolchainOverrides(dir: string): ToolchainOverride[] {
  const out: ToolchainOverride[] = [];
  let cur = resolvePath(dir);
  for (let i = 0; i < 128; i++) {
    for (const [name, tools] of Object.entries(TOOLCHAIN_FILES)) {
      const file = join(cur, ...name.split("/"));
      let found = false;
      try {
        lstatSync(file);
        found = true;
      } catch {
        // not here
      }
      if (found && (name !== "package.json" || hasVoltaField(file))) out.push({ file, tools });
    }
    const up = dirname(cur);
    if (up === cur || cur === parsePath(cur).root) break;
    cur = up;
  }
  return out;
}

/** Manager folders whose programs read the multi-tool files (.tool-versions, mise.toml). */
function isShim(programPath: string): boolean {
  const p = programPath.toLowerCase().split(/[\\/]+/);
  if (p.includes("shims")) return true;
  const homes = [envGet("ASDF_DATA_DIR"), envGet("ASDF_DIR"), envGet("MISE_DATA_DIR"), envGet("VOLTA_HOME"), join(homedir(), ".volta"), join(homedir(), ".asdf")]
    .filter((h): h is string => typeof h === "string" && isAbsolute(h))
    .map((h) => resolvePath(h).toLowerCase().replace(/[\\/]+$/, "") + sep);
  const low = resolvePath(programPath).toLowerCase();
  return homes.some((h) => low.startsWith(h.toLowerCase()));
}

/** The first override that affects running `exe` (found at `programPath`), or null. */
export function overrideFor(exe: string, programPath: string, overrides: readonly ToolchainOverride[]): ToolchainOverride | null {
  for (const o of overrides) {
    if (o.tools === "shims" ? isShim(programPath) : o.tools.includes(exe)) return o;
  }
  return null;
}

// ---------------------------------------------------------------- runtimes on PATH

export interface Probe {
  exe: string;
  args: string[];
  product: string;
  /** Extracts the version from the output. */
  parse?: (out: string) => { version: string | null; product?: string } | null;
}

const firstVersion = (s: string) => /(\d+\.\d+(?:\.\d+)?(?:\.\d+)?)/.exec(s)?.[1] ?? null;

function javaParse(out: string): { version: string | null; product: string } | null {
  const m = /version "([^"]+)"/.exec(out) ?? /^(?:openjdk|java) (\S+)/m.exec(out);
  if (!m) return null;
  let v = m[1]!;
  // legacy "1.8.0_392" -> "8.0.392"
  const legacy = /^1\.(\d+)\.(\d+)(?:_(\d+))?/.exec(v);
  if (legacy) v = `${legacy[1]}.${legacy[2]}.${legacy[3] ?? "0"}`;
  v = v.replace(/[+-].*$/, "");
  const low = out.toLowerCase();
  const product = low.includes("temurin") || low.includes("adoptium")
    ? "eclipse-temurin"
    : low.includes("corretto")
      ? "amazon-corretto"
      : low.includes("zulu")
        ? "azul-zulu"
        : low.includes("microsoft")
          ? "microsoft-build-of-openjdk"
          : low.includes("red hat") || low.includes("redhat")
            ? "redhat-build-of-openjdk"
            : low.includes("java(tm)") || low.includes("java hotspot")
              ? "oracle-jdk"
              : "openjdk-builds-from-oracle";
  return { version: v, product };
}

export const PROBES: readonly Probe[] = [
  { exe: "node", args: ["--version"], product: "nodejs" },
  { exe: "bun", args: ["--version"], product: "bun" },
  { exe: "deno", args: ["--version"], product: "deno" },
  { exe: "python", args: ["--version"], product: "python" },
  { exe: "python3", args: ["--version"], product: "python" },
  { exe: "java", args: ["-version"], product: "java", parse: javaParse },
  { exe: "dotnet", args: ["--version"], product: "dotnet" },
  { exe: "go", args: ["version"], product: "go", parse: (o) => ({ version: /go(\d+\.\d+(?:\.\d+)?)/.exec(o)?.[1] ?? null }) },
  { exe: "rustc", args: ["--version"], product: "rust" },
  { exe: "cargo", args: ["--version"], product: "cargo" },
  { exe: "php", args: ["--version"], product: "php" },
  { exe: "ruby", args: ["--version"], product: "ruby" },
  { exe: "docker", args: ["--version"], product: "docker-engine" },
  { exe: "git", args: ["--version"], product: "git" },
  { exe: "openssl", args: ["version"], product: "openssl", parse: (o) => ({ version: /OpenSSL (\d+\.\d+\.\d+[a-z]?)/i.exec(o)?.[1] ?? null, product: /LibreSSL/i.test(o) ? "libressl" : "openssl" }) },
  { exe: "nginx", args: ["-v"], product: "nginx", parse: (o) => ({ version: /nginx\/(\d+\.\d+\.\d+)/.exec(o)?.[1] ?? null }) },
  { exe: "psql", args: ["--version"], product: "postgresql" },
  { exe: "mysql", args: ["--version"], product: "mysql", parse: (o) => {
    const maria = /(\d+\.\d+\.\d+)-MariaDB/i.exec(o);
    if (maria) return { version: maria[1]!, product: "mariadb" };
    return { version: /Ver (\d+\.\d+\.\d+)/.exec(o)?.[1] ?? firstVersion(o) };
  } },
  { exe: "redis-server", args: ["--version"], product: "redis", parse: (o) => ({ version: /v=(\d+\.\d+\.\d+)/.exec(o)?.[1] ?? null }) },
  { exe: "kubectl", args: ["version", "--client"], product: "kubernetes", parse: (o) => ({ version: /v(\d+\.\d+\.\d+)/.exec(o)?.[1] ?? null }) },
  { exe: "terraform", args: ["--version"], product: "terraform" },
  { exe: "pwsh", args: ["--version"], product: "powershell" },
  { exe: "gcc", args: ["--version"], product: "gcc", parse: (o) => ({ version: /(\d+\.\d+\.\d+)\s*$/m.exec(o.split(/\r?\n/)[0] ?? "")?.[1] ?? firstVersion(o) }) },
];

/** Resolves a program on PATH (own search, see resolveProgram). On Windows, script shims (.cmd/.bat/.ps1) are refused. */
/** Folders of the operating system's own programs on Linux and macOS (U-29: never PATH for those). */
export const SYSTEM_PROGRAM_DIRS: readonly string[] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/**
 * U-29: dpkg-query, rpm and sw_vers come from the system folders only, never from PATH (a folder in PATH may be the
 * user's or a project's). The first executable regular file in dirs wins; none found is null (not run).
 */
export function systemProgram(exe: string, dirs: readonly string[] = SYSTEM_PROGRAM_DIRS, stat: (p: string) => { isFile(): boolean; mode: number } = statSync): string | null {
  if (!/^[A-Za-z0-9_.-]+$/.test(exe)) return null;
  for (const dir of dirs) {
    const full = `${dir}/${exe}`;
    try {
      const st = stat(full);
      if (st.isFile() && (st.mode & 0o111) !== 0) return full;
    } catch {
      // not here
    }
  }
  return null;
}

function which(exe: string): string | null {
  try {
    return resolveProgram(exe);
  } catch {
    return null;
  }
}

/**
 * Where and how inventory programs run: one neutral folder per inventory, the base for folders made on the fly, the
 * toolchain files found above the neutral folder, and the spawner (tests replace it).
 */
export interface RunCtx {
  signal?: AbortSignal;
  cwd?: string;
  spawn?: Spawner;
  neutralDirBase?: string;
  /** Toolchain files above the working folder (toolchainOverrides); a probe they affect is not run. */
  overrides?: readonly ToolchainOverride[];
  /** Receives inventory.toolchain_override. */
  warnings?: ScanWarning[];
}

/** True when `exe` must not run because a toolchain file above the working folder affects it (warning added). */
function blockedByOverride(exe: string, path: string, ctx: RunCtx): boolean {
  const o = ctx.overrides?.length ? overrideFor(exe, path, ctx.overrides) : null;
  if (!o) return false;
  ctx.warnings?.push({ code: "inventory.toolchain_override", file: o.file, detail: exe });
  return true;
}

/** Go version from $GOROOT/VERSION next to the binary ("go1.22.1"), read instead of running go when present. */
export function goVersionFromFile(goPath: string): string | null {
  const bin = dirname(goPath);
  if (basename(bin).toLowerCase() !== "bin") return null;
  try {
    const file = join(dirname(bin), "VERSION");
    const st = statSync(file);
    if (!st.isFile() || st.size > 4096) return null;
    return /^go(\d+\.\d+(?:\.\d+)?)/.exec(readFileSync(file, "utf8"))?.[1] ?? null;
  } catch {
    return null;
  }
}

/** Version of one fixed probe (PROBES) found on PATH, or null. `seen` avoids running the same file twice. */
export async function probeRuntime(p: Probe, ctx: RunCtx = {}, seen: Set<string> = new Set()): Promise<InventoryItem | null> {
  const path = which(p.exe);
  if (!path) return null;
  const key = path.toLowerCase();
  if (seen.has(key)) return null;
  seen.add(key);
  if (p.exe === "go") {
    // a file read runs nothing and needs no network (N-14)
    const v = goVersionFromFile(path);
    if (v) return { product: p.product, name: p.exe, version: v, kind: "runtime", via: "file:GOROOT/VERSION" };
  }
  if (blockedByOverride(p.exe, path, ctx)) return null;
  const r = await runFixed([path, ...p.args], { timeoutMs: RUNTIME_TIMEOUT_MS, maxBytes: MAX_OUTPUT, signal: ctx.signal, cwd: ctx.cwd, spawn: ctx.spawn, neutralDirBase: ctx.neutralDirBase });
  if (!r.out.trim()) return null;
  const parsed = p.parse ? p.parse(r.out) : { version: firstVersion(r.out) };
  if (!parsed?.version) return null;
  return { product: parsed.product ?? p.product, name: p.exe, version: parsed.version, kind: "runtime", via: `command:${p.exe} ${p.args.join(" ")}` };
}

async function dotnetRuntimes(ctx: RunCtx): Promise<InventoryItem[]> {
  const path = which("dotnet");
  if (!path) return [];
  // the warning was already given by the dotnet probe
  if (ctx.overrides?.length && overrideFor("dotnet", path, ctx.overrides)) return [];
  const r = await runFixed([path, "--list-runtimes"], { timeoutMs: RUNTIME_TIMEOUT_MS, maxBytes: MAX_OUTPUT, ...ctx });
  const items: InventoryItem[] = [];
  for (const m of r.out.matchAll(/^(Microsoft\.[A-Za-z.]+) (\d+\.\d+\.\d+(?:-[\w.]+)?)/gm)) {
    items.push({ product: "dotnet", name: m[1]!, version: m[2]!, kind: "runtime", via: "command:dotnet --list-runtimes" });
  }
  return items;
}

// ---------------------------------------------------------------- operating system

const LINUX_PRODUCTS: Record<string, string> = {
  ubuntu: "ubuntu", debian: "debian", alpine: "alpine-linux", rhel: "rhel", centos: "centos", fedora: "fedora", rocky: "rocky-linux",
  almalinux: "almalinux", amzn: "amazon-linux", "opensuse-leap": "opensuse", sles: "sles", ol: "oracle-linux", linuxmint: "linuxmint",
};

export function parseOsRelease(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (m) out[m[1]!] = m[2]!.replace(/^["']|["']$/g, "");
  }
  return out;
}

/** "reg query" value lines: "    Name    REG_SZ    value". */
export function parseRegValues(text: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const v = /^\s{2,}(\S(?:.*?\S)?)\s{2,}(REG_\w+)\s{2,}(.*)$/.exec(line) ?? /^\s{2,}(\S(?:.*?\S)?)\s{2,}(REG_\w+)\s*$/.exec(line);
    if (v) m.set(v[1]!, (v[3] ?? "").trim());
  }
  return m;
}

// reg.exe writes in the console OEM code page when its output is a pipe. Upper halves (0x80-0xFF) of the
// common OEM pages, from the Unicode mapping tables (https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/PC/).
const OEM_TABLES: Record<number, string> = {
  437: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ",
  850: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´­±‗¾¶§÷¸°¨·¹³²■ ",
  852: "ÇüéâäůćçłëŐőîŹÄĆÉĹĺôöĽľŚśÖÜŤťŁ×čáíóúĄąŽžĘę¬źČş«»░▒▓│┤ÁÂĚŞ╣║╗╝Żż┐└┴┬├─┼Ăă╚╔╩╦╠═╬¤đĐĎËďŇÍÎě┘┌█▄ŢŮ▀ÓßÔŃńňŠšŔÚŕŰýÝţ´­˝˛ˇ˘§÷¸°¨˙űŘř■ ",
};

/** Decoder for an OEM code page number; UTF-8 for 65001 and unknown pages. */
export function oemDecoder(cp: number): (b: Buffer) => string {
  const table = OEM_TABLES[cp];
  if (table) {
    return (b) => {
      let s = "";
      for (const byte of b) s += byte < 0x80 ? String.fromCharCode(byte) : table[byte - 0x80]!;
      return s;
    };
  }
  if (cp === 866) return (b) => new TextDecoder("ibm866" as ConstructorParameters<typeof TextDecoder>[0]).decode(b);
  return (b) => b.toString("utf8");
}

async function oemCodePage(reg: string, ctx: RunCtx): Promise<number> {
  const r = await runFixed([reg, "query", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", "/v", "OEMCP"], { timeoutMs: RUNTIME_TIMEOUT_MS, maxBytes: MAX_OUTPUT, ...ctx });
  return Number(/OEMCP\s+REG_SZ\s+(\d+)/.exec(r.out)?.[1] ?? 65001);
}

/** "reg query … /s /v Name" output: key path -> value. */
export function regValuesByKey(text: string): Map<string, string> {
  const out = new Map<string, string>();
  let key = "";
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("HKEY_")) {
      key = line.trim();
      continue;
    }
    if (!key) continue;
    const v = parseRegValues(line);
    for (const val of v.values()) out.set(key, val);
  }
  return out;
}

/** %SystemRoot%\System32\reg.exe, never found through PATH. A SystemRoot that is not a local drive path is ignored. */
export function regExe(): string {
  const root = [envGet("SystemRoot"), envGet("windir")].find((v) => typeof v === "string" && /^[A-Za-z]:[\\/][^:*?"<>|]*$/.test(v)) ?? "C:\\Windows";
  return join(root, "System32", "reg.exe");
}

/** Windows client builds to their feature update (endoflife.date cycles "10-22h2", "11-24h2-w"). */
const WINDOWS_CLIENT_BUILDS: Readonly<Record<number, string>> = {
  10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709", 17134: "1803", 17763: "1809",
  18362: "1903", 18363: "1909", 19041: "2004", 19042: "20h2", 19043: "21h1", 19044: "21h2", 19045: "22h2",
  22000: "21h2", 22621: "22h2", 22631: "23h2", 26100: "24h2", 26200: "25h2", 26300: "26h2", 28000: "26h1",
};
/** Windows Server builds to endoflife.date windows-server cycles (LTSC by year, SAC and AC by version). */
const WINDOWS_SERVER_BUILDS: Readonly<Record<number, string>> = {
  9200: "2012", 9600: "2012-r2", 14393: "2016", 16299: "1709-sac", 17134: "1803-sac", 17763: "2019", 18362: "1903-sac",
  18363: "1909-sac", 19041: "2004-sac", 19042: "20h2-sac", 20348: "2022", 25398: "23h2-ac", 26100: "2025",
};
/** Windows 10 feature updates that endoflife.date lists as one cycle for every edition (no -w or -e). */
const WINDOWS_10_SINGLE = new Set(["1507", "1511", "1903", "2004", "21h1", "22h2"]);
/** Feature updates with an IoT LTSC cycle of their own ("10-21h2-iot-lts", "11-24h2-iot-lts"). */
const WINDOWS_IOT_LTSC = new Set(["10-21h2", "11-24h2"]);

export interface WindowsFacts {
  /** Build from the kernel version ("10.0.26100" -> 26100). */
  build: number;
  /** HKLM\...\CurrentVersion values: DisplayVersion (or ReleaseId), EditionID, ProductName, InstallationType. */
  displayVersion?: string;
  editionId?: string;
  productName?: string;
  installationType?: string;
}

/**
 * The endoflife.date product and cycle of a Windows installation: "windows" with "11-24h2-w" (Home, Pro),
 * "11-24h2-e" (Enterprise, Education, IoT Enterprise), "11-24h2-e-lts" or "11-24h2-iot-lts" (LTSC),
 * "10-22h2" (Windows 10 updates listed once for all editions); "windows-server" with "2022", "2025", "23h2-ac".
 * The build number decides the feature update (DisplayVersion only when the build is not in the table, e.g. a
 * newer release); without either the cycle is the major version only ("11"), which matches no cycle.
 */
export function windowsCycle(f: WindowsFacts): { product: "windows" | "windows-server"; cycle: string; major: string } {
  const edition = (f.editionId ?? "").trim();
  const server = /^server/i.test(edition) || /^server/i.test((f.installationType ?? "").trim()) || /windows server/i.test(f.productName ?? "");
  const display = (f.displayVersion ?? "").trim().toLowerCase();
  const displayOk = /^(?:\d{4}|\d{2}h\d)$/.test(display) ? display : "";
  if (server) {
    const cycle = WINDOWS_SERVER_BUILDS[f.build] ?? (/windows server (\d{4}(?: r2)?)/i.exec(f.productName ?? "")?.[1]?.toLowerCase().replace(" ", "-") ?? (displayOk ? `${displayOk}-sac` : "server"));
    return { product: "windows-server", cycle, major: "server" };
  }
  const major = f.build >= 22000 ? "11" : "10";
  const version = WINDOWS_CLIENT_BUILDS[f.build] ?? displayOk;
  if (!version) return { product: "windows", cycle: major, major };
  const base = `${major}-${version}`;
  // LTSC: EnterpriseS, EnterpriseSN, IoTEnterpriseS, IoTEnterpriseSK
  if (/^(?:iot)?enterprises/i.test(edition)) {
    const iot = /^iot/i.test(edition) && WINDOWS_IOT_LTSC.has(base);
    return { product: "windows", cycle: `${base}-${iot ? "iot" : "e"}-lts`, major };
  }
  if (major === "10" && WINDOWS_10_SINGLE.has(version)) return { product: "windows", cycle: base, major };
  const enterprise = /^(?:enterprise|education|iotenterprise)/i.test(edition);
  return { product: "windows", cycle: `${base}-${enterprise ? "e" : "w"}`, major };
}

/** Windows edition, version and end-of-life cycle id as used by endoflife.date ("11-24h2-w"), see windowsCycle. */
async function windowsOs(ctx: RunCtx, warnings: ScanWarning[], runReg = true): Promise<{ osName: string; osVersion: string; item: InventoryItem }> {
  const rel = release(); // "10.0.26100"
  const build = Number(rel.split(".")[2] ?? 0);
  let product = "";
  let display = "";
  let edition = "";
  let installation = "";
  let ubr = "";
  const reg = regExe();
  if (runReg && existsSync(reg)) {
    const r = await runFixed([reg, "query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"], { timeoutMs: RUNTIME_TIMEOUT_MS, maxBytes: MAX_OUTPUT, ...ctx });
    const v = parseRegValues(r.out);
    product = v.get("ProductName") ?? "";
    display = v.get("DisplayVersion") ?? v.get("ReleaseId") ?? "";
    edition = v.get("EditionID") ?? "";
    installation = v.get("InstallationType") ?? "";
    const u = v.get("UBR");
    if (u) ubr = String(Number.parseInt(u, 16) || u);
  } else if (runReg) warnings.push({ code: "inventory.registry_missing" });
  const w = windowsCycle({ build, displayVersion: display, editionId: edition, productName: product, installationType: installation });
  // ProductName still says "Windows 10" on Windows 11
  const osName = w.product === "windows-server" ? product || "Windows Server" : (product || `Windows ${w.major}`).replace(/^Windows 10/, `Windows ${w.major}`);
  const osVersion = `${rel}${ubr ? "." + ubr : ""}${display ? ` (${display})` : ""}`;
  return { osName, osVersion, item: { product: w.product, name: osName, version: w.cycle, kind: "os", via: "registry" } };
}

async function installedApps(ctx: RunCtx, warnings: ScanWarning[]): Promise<InventoryItem[]> {
  const reg = regExe();
  if (!existsSync(reg)) return [];
  const keys = [
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
  ];
  // one query per value name: printing whole keys is very slow in reg.exe, single values are fast
  const values = ["DisplayName", "DisplayVersion", "SystemComponent", "ParentKeyName", "ReleaseType"] as const;
  const jobs = keys.flatMap((key) => values.map((v) => ({ key, v })));
  let timedOut = false;
  const decode = oemDecoder(await oemCodePage(reg, ctx));
  const results = await pool(jobs, 4, async (j) => {
    const r = await runFixed([reg, "query", j.key, "/s", "/v", j.v], { timeoutMs: REGISTRY_TIMEOUT_MS, maxBytes: MAX_BIG_OUTPUT, ...ctx, decode });
    if (r.timedOut) timedOut = true;
    return { ...j, map: regValuesByKey(r.out) };
  });
  if (timedOut) warnings.push({ code: "inventory.timeout", detail: "registry" });
  const get = (key: string, v: string) => results.find((r) => r.key === key && r.v === v)?.map ?? new Map<string, string>();
  const items = new Map<string, InventoryItem>();
  for (const key of keys) {
    const names = get(key, "DisplayName");
    const versions = get(key, "DisplayVersion");
    const system = get(key, "SystemComponent");
    const parent = get(key, "ParentKeyName");
    const relType = get(key, "ReleaseType");
    for (const [path, rawName] of names) {
      // control characters appear where the code page had no glyph
      const name = rawName.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
      if (!name || system.get(path) === "0x1" || parent.has(path) || /^(Update|Hotfix|Security Update)$/i.test(relType.get(path) ?? "")) continue;
      const version = versions.get(path) || null;
      const k = `${name}\u0000${version ?? ""}`;
      if (!items.has(k)) items.set(k, { product: name.slice(0, 200), name: name.slice(0, 200), version: version?.slice(0, 100) ?? null, kind: "application", via: "registry" });
      if (items.size >= MAX_APPS) {
        warnings.push({ code: "inventory.apps_capped", detail: String(MAX_APPS) });
        return [...items.values()];
      }
    }
  }
  return [...items.values()];
}

async function linuxPackages(ctx: RunCtx & { noPrograms?: boolean }, warnings: ScanWarning[]): Promise<InventoryItem[]> {
  const items: InventoryItem[] = [];
  const dpkg = ctx.noPrograms ? null : systemProgram("dpkg-query");
  if (dpkg) {
    const r = await runFixed([dpkg, "-W", "-f=${Package}\t${Version}\t${Status}\n"], { timeoutMs: PACKAGES_TIMEOUT_MS, maxBytes: MAX_BIG_OUTPUT, ...ctx });
    for (const line of r.out.split("\n")) {
      const [name, version, status] = line.split("\t");
      if (!name || !version || (status && !status.includes("installed"))) continue;
      items.push({ product: name, name, version, kind: "os-package", via: "dpkg" });
      if (items.length >= MAX_OS_PACKAGES) break;
    }
    return items;
  }
  const rpm = ctx.noPrograms ? null : systemProgram("rpm");
  if (rpm) {
    const r = await runFixed([rpm, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"], { timeoutMs: PACKAGES_TIMEOUT_MS, maxBytes: MAX_BIG_OUTPUT, ...ctx });
    for (const line of r.out.split("\n")) {
      const [name, ver] = line.split("\t");
      if (!name || !ver || name === "gpg-pubkey") continue;
      items.push({ product: name, name, version: ver.replace(/^0:/, ""), kind: "os-package", via: "rpm" });
      if (items.length >= MAX_OS_PACKAGES) break;
    }
    return items;
  }
  // Alpine: read the apk database directly (no program needed)
  const apkDb = "/lib/apk/db/installed";
  if (existsSync(apkDb)) {
    try {
      let name = "";
      for (const line of readFileSync(apkDb, "utf8").split("\n")) {
        if (line.startsWith("P:")) name = line.slice(2);
        else if (line.startsWith("V:") && name) {
          items.push({ product: name, name, version: line.slice(2), kind: "os-package", via: "apk" });
          name = "";
        }
        if (items.length >= MAX_OS_PACKAGES) break;
      }
    } catch {
      warnings.push({ code: "inventory.apk_unreadable" });
    }
  }
  return items;
}

async function pool<T, R>(list: readonly T[], n: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(list.length);
  let i = 0;
  const worker = async () => {
    while (i < list.length) {
      const k = i++;
      out[k] = await fn(list[k]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(n, list.length) }, worker));
  return out;
}

export interface InventoryOptions {
  signal?: AbortSignal;
  /** Replaces Bun.spawn (tests). */
  spawn?: Spawner;
  /**
   * Folder under which the neutral working folder is made: Czujka's run folder (createScanner passes core.paths.run).
   * Default: defaultNeutralBase() (CZUJKA_HOME or the per-user default). Never the system temp folder (N-05).
   */
  neutralDirBase?: string;
}

export async function inventory(opts: InventoryOptions = {}): Promise<InventoryResult> {
  const warnings: ScanWarning[] = [];
  let neutral: string | undefined;
  try {
    neutral = makeNeutralDir(opts.neutralDirBase ?? defaultNeutralBase());
  } catch {
    neutral = undefined;
  }
  if (!neutral) {
    // no safe place to run programs: only what can be read from files and the registry-free paths
    warnings.push({ code: "inventory.neutral_dir_failed" });
    return inventoryIn({ signal: opts.signal, spawn: opts.spawn, warnings, noPrograms: true });
  }
  try {
    // N-05: toolchain files in any folder above the working folder (the folder itself is checked empty before each run)
    const overrides = toolchainOverrides(dirname(neutral));
    return await inventoryIn({ signal: opts.signal, spawn: opts.spawn, cwd: neutral, neutralDirBase: opts.neutralDirBase, overrides, warnings });
  } finally {
    removeNeutralDir(neutral);
  }
}

async function inventoryIn(ctx: RunCtx & { warnings: ScanWarning[]; noPrograms?: boolean }): Promise<InventoryResult> {
  const t0 = performance.now();
  const warnings = ctx.warnings;
  const items: InventoryItem[] = [];
  const platform = process.platform;
  let osName = platform as string;
  let osVersion = release();

  try {
    if (platform === "win32") {
      const w = await windowsOs(ctx, warnings, !ctx.noPrograms);
      osName = w.osName;
      osVersion = w.osVersion;
      items.push(w.item);
    } else if (platform === "linux") {
      let rel: Record<string, string> = {};
      for (const f of ["/etc/os-release", "/usr/lib/os-release"]) {
        try {
          rel = parseOsRelease(readFileSync(f, "utf8"));
          break;
        } catch {
          // try the next one
        }
      }
      osName = rel.NAME ?? "Linux";
      osVersion = rel.VERSION_ID ?? "";
      const product = LINUX_PRODUCTS[rel.ID ?? ""] ?? rel.ID ?? "linux";
      items.push({ product, name: rel.PRETTY_NAME ?? osName, version: osVersion || null, kind: "os", via: "os-release" });
      items.push({ product: "linux", name: "Linux kernel", version: release().split("-")[0] ?? null, kind: "os", via: "uname" });
    } else if (platform === "darwin" && !ctx.noPrograms) {
      const sw = systemProgram("sw_vers");
      const r = sw ? await runFixed([sw, "-productVersion"], { timeoutMs: RUNTIME_TIMEOUT_MS, maxBytes: MAX_OUTPUT, ...ctx }) : { out: "" };
      osName = "macOS";
      osVersion = r.out.trim().split(/\s+/)[0] ?? "";
      items.push({ product: "macos", name: "macOS", version: osVersion || null, kind: "os", via: "sw_vers" });
    }
  } catch {
    warnings.push({ code: "inventory.os_failed" });
  }

  const seen = new Set<string>();
  const runtimes = ctx.noPrograms ? [] : await pool(PROBES, CONCURRENCY, (p) => probeRuntime(p, ctx, seen).catch(() => null));
  const dedupe = new Set<string>();
  for (const r of runtimes) {
    if (!r) continue;
    const k = `${r.product}\u0000${r.version}`;
    if (dedupe.has(k)) continue;
    dedupe.add(k);
    items.push(r);
  }
  for (const r of ctx.noPrograms ? [] : await dotnetRuntimes(ctx).catch(() => [])) {
    const k = `${r.name}\u0000${r.version}`;
    if (!dedupe.has(k)) {
      dedupe.add(k);
      items.push(r);
    }
  }
  if (platform === "win32" && !ctx.noPrograms) items.push(...(await installedApps(ctx, warnings).catch(() => [])));
  if (platform === "linux") items.push(...(await linuxPackages(ctx, warnings).catch(() => [])));
  return { platform, osName, osVersion, items, warnings, durationMs: Math.round(performance.now() - t0) };
}
