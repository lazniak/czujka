// Every external program the platform layer starts goes through Runner: no shell, arguments as an array,
// timeout, hidden window on Windows. Tests inject a fake Runner and inspect the recorded calls.

import { spawn } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";

export interface RunOptions {
  env?: Record<string, string>;
  /** Replace the environment instead of extending process.env. */
  cleanEnv?: boolean;
  cwd?: string;
  timeoutMs?: number;
  input?: string;
}

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

export interface Runner {
  run(cmd: string, args: string[], opts?: RunOptions): Promise<RunResult>;
  /**
   * Starts a program that outlives us, with no visible window and none of our handles. Returns a pid or null.
   * Windows: goes through `Start-Process -WindowStyle Hidden` (see WINDOWS_HIDDEN_START below); the pid is then
   * the launcher's, not the program's.
   */
  spawnDetached(cmd: string, args: string[], opts?: { env?: Record<string, string>; cwd?: string }): number | null;
  /** Full path of a program found in PATH, or null. */
  which(name: string): string | null;
}

const MAX_OUTPUT = 1_000_000;

/**
 * How a background program is started on Windows. Three ways failed on a real install before this one:
 *  - spawn(detached) of the program itself: the child inherits every inheritable handle of ours, so a caller
 *    that pipes `czujka start` (an installer, a script) hangs until the daemon exits;
 *  - spawn of `conhost --headless <program>` with stdio ignored: conhost exits with code 0 and starts nothing;
 *  - spawn(detached) of powershell.exe: created without any console, Windows PowerShell exits at once.
 * Start-Process goes through ShellExecute: a new hidden console, no inherited handles. File, arguments and folder
 * travel in environment variables, never inside the command text (no quoting of our own to get wrong).
 */
const WINDOWS_HIDDEN_START =
  "$a = @{ FilePath = $env:CZUJKA_START_FILE; WindowStyle = 'Hidden' }; " +
  "if ($env:CZUJKA_START_ARGS) { $a.ArgumentList = $env:CZUJKA_START_ARGS }; " +
  "if ($env:CZUJKA_START_CWD) { $a.WorkingDirectory = $env:CZUJKA_START_CWD }; " +
  "$env:CZUJKA_START_FILE = $null; $env:CZUJKA_START_ARGS = $null; $env:CZUJKA_START_CWD = $null; " +
  "Start-Process @a";

/**
 * Environment for a child. Windows PowerShell 5.1 started from PowerShell 7 inherits a PSModulePath that points at
 * version 7 modules and then cannot load its own (Start-Process, ConvertFrom-Json: "not recognized"). Without the
 * variable it computes its default, so we drop it whenever the program is powershell.exe.
 */
function envFor(cmd: string, env: Record<string, string | undefined>): Record<string, string | undefined> {
  if (process.platform !== "win32" || !/[\\/]powershell\.exe$/i.test(cmd)) return env;
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) if (k.toLowerCase() !== "psmodulepath") out[k] = v;
  return out;
}

/** One Windows command-line argument (CommandLineToArgvW rules). */
function winArg(arg: string): string {
  if (arg !== "" && !/[\s"]/.test(arg)) return arg;
  let out = '"';
  let bs = 0;
  for (const ch of arg) {
    if (ch === "\\") bs++;
    else if (ch === '"') {
      out += "\\".repeat(bs * 2 + 1) + '"';
      bs = 0;
    } else {
      out += "\\".repeat(bs) + ch;
      bs = 0;
    }
  }
  return out + "\\".repeat(bs * 2) + '"';
}

export function createRunner(): Runner {
  return {
    run(cmd, args, opts = {}) {
      return new Promise<RunResult>((resolve) => {
        let stdout = "";
        let stderr = "";
        let timedOut = false;
        let settled = false;
        const finish = (code: number) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ code, stdout, stderr, timedOut });
        };
        let child: ReturnType<typeof spawn>;
        try {
          child = spawn(cmd, args, {
            shell: false,
            windowsHide: true,
            cwd: opts.cwd,
            env: opts.cleanEnv ? opts.env : envFor(cmd, { ...process.env, ...(opts.env ?? {}) }),
            stdio: ["pipe", "pipe", "pipe"],
          });
        } catch (e) {
          resolve({ code: 127, stdout: "", stderr: String((e as Error).message ?? e), timedOut: false });
          return;
        }
        const timer = setTimeout(() => {
          timedOut = true;
          try {
            child.kill();
          } catch {
            // already gone
          }
          finish(124);
        }, opts.timeoutMs ?? 30_000);
        child.stdout?.on("data", (d: Buffer) => {
          if (stdout.length < MAX_OUTPUT) stdout += d.toString("utf8");
        });
        child.stderr?.on("data", (d: Buffer) => {
          if (stderr.length < MAX_OUTPUT) stderr += d.toString("utf8");
        });
        child.on("error", (e) => {
          stderr += String(e.message);
          finish(127);
        });
        child.on("close", (code) => finish(code ?? 1));
        if (opts.input !== undefined) child.stdin?.end(opts.input);
        else child.stdin?.end();
      });
    },
    spawnDetached(cmd, args, opts = {}) {
      if (process.platform === "win32") {
        try {
          const ps = join(process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
          const child = spawn(ps, ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_HIDDEN_START], {
            shell: false,
            windowsHide: true,
            stdio: ["ignore", "pipe", "pipe"],
            env: envFor(ps, { ...process.env, ...(opts.env ?? {}), CZUJKA_START_FILE: cmd, CZUJKA_START_ARGS: args.map(winArg).join(" "), CZUJKA_START_CWD: opts.cwd ?? "" }),
          });
          child.on("error", () => {});
          child.stdout?.resume();
          child.stderr?.resume();
          child.unref();
          return child.pid ?? null;
        } catch {
          return null;
        }
      }
      try {
        const child = spawn(cmd, args, {
          shell: false,
          detached: true,
          windowsHide: true,
          stdio: "ignore",
          cwd: opts.cwd,
          env: { ...process.env, ...(opts.env ?? {}) },
        });
        child.on("error", () => {});
        child.unref();
        return child.pid ?? null;
      } catch {
        return null;
      }
    },
    which(name) {
      // S-12: fixed system folders first; PATH entries count only when absolute (a relative entry would resolve
      // against whatever folder we were started from).
      if (process.platform !== "win32") {
        for (const dir of POSIX_SYSTEM_DIRS) {
          const p = join(dir, name);
          try {
            if (existsSync(p) && statSync(p).isFile()) return p;
          } catch {
            // unreadable
          }
        }
      }
      const pathVar = (process.env.PATH ?? process.env.Path ?? "").split(delimiter).filter((d) => d && isAbsolute(d)).join(delimiter);
      return whichIn(name, pathVar, process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""]);
    },
  };
}

const POSIX_SYSTEM_DIRS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/** Full path of a POSIX system program (runner.which), else its usual place in /usr/bin. Never a bare name. */
export function systemProgram(runner: Pick<Runner, "which">, name: string): string {
  const found = runner.which(name);
  return found && isAbsolute(found) ? found : `/usr/bin/${name}`;
}

export function whichIn(name: string, pathVar: string, exts: string[]): string | null {
  for (const dir of pathVar.split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    for (const ext of exts) {
      const p = join(dir, name + (name.toLowerCase().endsWith(ext.toLowerCase()) ? "" : ext));
      try {
        if (existsSync(p) && statSync(p).isFile()) return p;
      } catch {
        // unreadable entry in PATH
      }
    }
  }
  return null;
}

/** Fake runner for tests: records calls, answers from a handler. */
export interface RecordedCall {
  cmd: string;
  args: string[];
  opts: RunOptions;
  detached: boolean;
}

export function createFakeRunner(handler: (call: RecordedCall) => Partial<RunResult> | void = () => {}, found: Record<string, string> = {}): Runner & { calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  return {
    calls,
    async run(cmd, args, opts = {}) {
      const call = { cmd, args: [...args], opts, detached: false };
      calls.push(call);
      const r = handler(call) ?? {};
      return { code: r.code ?? 0, stdout: r.stdout ?? "", stderr: r.stderr ?? "", timedOut: r.timedOut ?? false };
    },
    spawnDetached(cmd, args, opts = {}) {
      const call = { cmd, args: [...args], opts, detached: true };
      calls.push(call);
      handler(call);
      return 4242;
    },
    which(name) {
      return found[name] ?? null;
    },
  };
}
