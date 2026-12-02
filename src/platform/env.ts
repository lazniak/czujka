// What the platform layer needs to know about the machine. Everything is injectable so tests run against
// temporary folders and never touch the real user profile.

import { homedir, platform as osPlatform, userInfo } from "node:os";
import { dirname, join, resolve } from "node:path";
import { detectLang, type Lang } from "./lang.ts";

export type OsId = "win32" | "linux" | "darwin";

export interface PlatformEnv {
  os: OsId;
  /** User home (~, %USERPROFILE%). */
  home: string;
  /** Windows %APPDATA% (Roaming). On other systems the same as configHome. */
  appData: string;
  /** Windows %LOCALAPPDATA%. */
  localAppData: string;
  /** XDG_CONFIG_HOME or ~/.config. */
  configHome: string;
  /** XDG_DATA_HOME or ~/.local/share. */
  dataHome: string;
  /** Command that starts this program: compiled binary, or bun + entry script in development. */
  self: { command: string; args: string[]; compiled: boolean };
  uid: number;
  /** "DOMAIN\\user" on Windows, user name elsewhere. */
  user: string;
  lang: Lang;
  /** Variables passed through to children (CODEX_HOME, COPILOT_HOME, CLINE_MCP_SETTINGS_PATH, CZUJKA_HOME …). */
  vars: Record<string, string | undefined>;
}

/** True when running from a `bun build --compile` binary. */
export function isCompiled(): boolean {
  const main = typeof Bun !== "undefined" ? Bun.main : "";
  return main.includes("$bunfs") || main.includes("~BUN") || /^B:[\\/]~BUN/i.test(main);
}

export function selfCommand(): PlatformEnv["self"] {
  if (isCompiled()) return { command: process.execPath, args: [], compiled: true };
  // Development: bun + the CLI entry point next to this file.
  const entry = resolve(dirname(import.meta.dir), "cli", "main.ts");
  return { command: process.execPath, args: [entry], compiled: false };
}

export function defaultEnv(): PlatformEnv {
  const os = (["win32", "darwin"].includes(osPlatform()) ? osPlatform() : "linux") as OsId;
  const home = homedir();
  const configHome = process.env.XDG_CONFIG_HOME || join(home, ".config");
  let uid = -1;
  let user = "";
  try {
    const u = userInfo();
    uid = u.uid;
    user = u.username;
  } catch {
    user = process.env.USERNAME ?? process.env.USER ?? "";
  }
  if (os === "win32" && process.env.USERDOMAIN && process.env.USERNAME) user = `${process.env.USERDOMAIN}\\${process.env.USERNAME}`;
  return {
    os,
    home,
    appData: os === "win32" ? (process.env.APPDATA ?? join(home, "AppData", "Roaming")) : os === "darwin" ? join(home, "Library", "Application Support") : configHome,
    localAppData: os === "win32" ? (process.env.LOCALAPPDATA ?? join(home, "AppData", "Local")) : join(home, ".local", "share"),
    configHome,
    dataHome: process.env.XDG_DATA_HOME || join(home, ".local", "share"),
    self: selfCommand(),
    uid,
    user,
    lang: detectLang(),
    vars: {
      CODEX_HOME: process.env.CODEX_HOME,
      COPILOT_HOME: process.env.COPILOT_HOME,
      CLINE_MCP_SETTINGS_PATH: process.env.CLINE_MCP_SETTINGS_PATH,
      CZUJKA_HOME: process.env.CZUJKA_HOME,
      CZUJKA_CACHE: process.env.CZUJKA_CACHE,
      SystemRoot: process.env.SystemRoot ?? process.env.SYSTEMROOT,
      PATH: process.env.PATH ?? process.env.Path,
    },
  };
}

/** Test helper: an environment rooted in one temporary folder. */
export function fakeEnv(root: string, os: OsId, extra: Partial<PlatformEnv> = {}): PlatformEnv {
  const home = join(root, "home");
  return {
    os,
    home,
    appData: os === "win32" ? join(home, "AppData", "Roaming") : os === "darwin" ? join(home, "Library", "Application Support") : join(home, ".config"),
    localAppData: os === "win32" ? join(home, "AppData", "Local") : join(home, ".local", "share"),
    configHome: join(home, ".config"),
    dataHome: join(home, ".local", "share"),
    self: { command: os === "win32" ? "C:\\Users\\Test User\\AppData\\Local\\Programs\\Czujka\\czujka.exe" : "/home/test/.local/bin/czujka", args: [], compiled: true },
    uid: 1000,
    user: os === "win32" ? "PC\\test" : "test",
    lang: "en",
    vars: { SystemRoot: "C:\\Windows" },
    ...extra,
  };
}

export function systemRoot(env: PlatformEnv): string {
  return env.vars.SystemRoot ?? "C:\\Windows";
}

/** Windows PowerShell 5.1 (WinRT toasts do not load in pwsh 7). */
export function windowsPowerShell(env: PlatformEnv): string {
  return `${systemRoot(env)}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
}

/** Runs a fixed PowerShell script. Data never goes into the script text, only through environment variables. */
export function psArgs(script: string): string[] {
  return ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")];
}
