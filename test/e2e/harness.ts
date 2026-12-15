// A real daemon (real HTTP server, panel assets, database) on a free port in a temp data folder, and the real
// `czujka open` command run against it with the program that would open the browser replaced by a recorder.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { run, defaultDeps, type CliDeps } from "../../src/cli/main.ts";
import { resolvePaths, type Paths } from "../../src/core/paths.ts";
import { startDaemon, type RunningDaemon } from "../../src/daemon.ts";
import { fakeEnv, defaultEnv, type PlatformEnv } from "../../src/platform/env.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

export interface E2eDaemon {
  root: string;
  paths: Paths;
  port: number;
  token: string;
  daemon: RunningDaemon;
  stop(): Promise<void>;
}

/** Starts the real daemon in-process. Feed updates, the self-check and autostart stay off: nothing leaves the machine. */
export async function startE2eDaemon(): Promise<E2eDaemon> {
  const root = mkdtempSync(join(tmpdir(), "czujka-e2e-"));
  const home = join(root, "home");
  const daemon = await startDaemon({
    home,
    port: 0,
    handleSignals: false,
    initialUpdate: false,
    logToStderr: false,
    stopPollMs: 1000,
    platform: { env: fakeEnv(root, "linux"), runner: createFakeRunner() },
    selfcheck: { firstDelayMs: 3_600_000 },
  });
  const paths = resolvePaths(home);
  const token = readFileSync(paths.tokenFile, "utf8").trim();
  return {
    root,
    paths,
    port: daemon.server.port,
    token,
    daemon,
    async stop() {
      await daemon.stop();
      for (let i = 0; i < 10; i++) {
        try {
          rmSync(root, { recursive: true, force: true });
          return;
        } catch {
          await Bun.sleep(200);
        }
      }
    },
  };
}

export interface OpenRun {
  /** The target the OS would hand to the default browser (a file: URL of the redirect file). */
  target: string;
  /** The command the platform layer chose to open it. */
  command: { cmd: string; args: string[] };
  /** Lets `czujka open` finish its wait (it removes the redirect file then) and returns the exit code and output. */
  finish(): Promise<{ code: number; out: string; err: string }>;
}

/**
 * Runs the real `czujka open` (src/cli/main.ts) against the daemon. Only the final step is replaced: instead of
 * rundll32 / open / xdg-open starting the user's browser, the call is recorded and the test loads the same file: URL
 * in a headless browser. The command waits (CLI_OPEN_WAIT_MS in production) until finish() is called.
 */
export async function runOpen(d: E2eDaemon, platformEnv: PlatformEnv = defaultEnv()): Promise<OpenRun> {
  let opened!: (c: { cmd: string; args: string[] }) => void;
  const openedP = new Promise<{ cmd: string; args: string[] }>((r) => (opened = r));
  const runner = createFakeRunner((call) => {
    if (call.detached) opened({ cmd: call.cmd, args: call.args });
  });
  let release!: () => void;
  const released = new Promise<void>((r) => (release = r));
  let out = "";
  let err = "";
  const base = defaultDeps();
  const deps: CliDeps = {
    ...base,
    paths: d.paths,
    platformEnv,
    runner,
    stdout: { write: (s) => void (out += s), isTTY: false },
    stderr: { write: (s) => void (err += s), isTTY: false },
    // Only the 5 s wait for the browser is held; everything else keeps its real timing.
    sleep: (ms) => (ms >= 5_000 ? released : Bun.sleep(ms)),
  };
  const done = run(["open"], deps);
  const command = await Promise.race([openedP, done.then(() => Promise.reject(new Error(`czujka open ended before it opened a browser: ${err || out}`)))]);
  return {
    target: command.args[command.args.length - 1]!,
    command,
    async finish() {
      release();
      return { code: await done, out, err };
    },
  };
}

/** The login URL inside a redirect file (the only thing the file carries). */
export function loginUrlOf(redirectHtml: string): string {
  const m = /<meta http-equiv="refresh" content="0;url=([^"]+)">/.exec(redirectHtml);
  if (!m) throw new Error("no meta refresh in the redirect file");
  return m[1]!.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">");
}
