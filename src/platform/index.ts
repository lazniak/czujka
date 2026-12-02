// Platform module: autostart, OS notifications, opening the panel, connecting MCP clients.
// Every external program goes through Runner; every path comes from PlatformEnv (both injectable for tests).

import { readTokenFile } from "./fsutil.ts";
import type { Core, PlatformModule } from "../core/contracts.ts";
import type { NotificationRow } from "../core/types.ts";
import { appFiles } from "./app-files.ts";
import { createAutostart, type Autostart } from "./autostart.ts";
import { createClients, type Clients } from "./clients/index.ts";
import { daemonPort, daemonRunning } from "./daemon-info.ts";
import { defaultEnv, type PlatformEnv } from "./env.ts";
import { createNotifier } from "./notify.ts";
import { openPanelFile } from "./open.ts";
import { createRunner, type Runner } from "./runner.ts";

export interface PlatformOptions {
  env?: PlatformEnv;
  runner?: Runner;
  /** Port of the running daemon (for HTTP client entries). */
  port?: () => number;
  /** Access token (for HTTP client entries). Never logged. */
  token?: () => string | null;
  isRunning?: () => Promise<boolean>;
  notifyGapMs?: number;
}

export interface Platform extends PlatformModule {
  env: PlatformEnv;
  runner: Runner;
  service: Autostart;
  connectors: Clients;
  /** Stops pending timers (notification summary). */
  dispose(): void;
}

export { readTokenFile } from "./fsutil.ts";

export function createPlatform(core: Core, opts: PlatformOptions = {}): Platform {
  const env = opts.env ?? defaultEnv();
  const runner = opts.runner ?? createRunner();
  const paths = core.paths;
  const isRunning = opts.isRunning ?? (async () => (await daemonRunning(paths)).running);
  const service = createAutostart({ env, runner, paths, isRunning });
  const connectors = createClients({
    env,
    runner,
    port: opts.port ?? (() => daemonPort(paths)),
    token: opts.token ?? (() => readTokenFile(paths.tokenFile)),
  });
  const files = appFiles(paths);
  const notifier = createNotifier({
    env,
    runner,
    iconPng: () => files.iconPng,
    iconIco: () => files.iconIco,
    minGapMs: opts.notifyGapMs,
  });

  return {
    env,
    runner,
    service,
    connectors,
    async notify(n: NotificationRow) {
      try {
        if (!core.setting("notify.os")) return;
        await notifier.notify(n);
      } catch {
        // never throws
      }
    },
    // S-11: the login code travels in an owner-only file in run/, never in a command line.
    openPanel: async (url) => void openPanelFile(url, env, runner, paths.run),
    autostart: {
      status: () => service.status(),
      install: () => service.install(),
      uninstall: () => service.uninstall(),
    },
    clients: {
      list: () => connectors.list(),
      connect: (id, o) => connectors.connect(id, o),
      disconnect: (id) => connectors.disconnect(id),
    },
    dispose: () => notifier.dispose(),
  };
}

export type { PlatformEnv } from "./env.ts";
export type { Runner } from "./runner.ts";
