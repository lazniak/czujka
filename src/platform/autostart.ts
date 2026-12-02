// Autostart per OS, without administrator rights.
//   Windows: Task Scheduler task "Czujka" at logon (LeastPrivilege, hidden, restart on failure, no time limit),
//            tray helper from HKCU Run, toast AppUserModelID in HKCU, Start menu shortcut.
//   Linux:   systemd --user unit with hardening, .desktop launcher and icon; XDG autostart when systemd is absent.
//   macOS:   LaunchAgent io.hexart.czujka in gui/<uid>.
// Everything install() creates is recorded in <home>/service.json; uninstall() removes exactly that.

import { existsSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Paths } from "../core/paths.ts";
import { CzujkaError } from "../core/types.ts";
import { appFileList, appFiles, installAppFiles, type AppFiles } from "./app-files.ts";
import type { PlatformEnv } from "./env.ts";
import { psArgs, systemRoot, windowsPowerShell } from "./env.ts";
import { writeAtomic } from "./fsutil.ts";
import { systemProgram, type Runner } from "./runner.ts";
import { APP_ID } from "./notify.ts";

export const TASK_NAME = "Czujka";
export const RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
export const RUN_VALUE_DAEMON = "Czujka";
export const RUN_VALUE_TRAY = "Czujka Tray";
export const AUMID_KEY = `HKCU\\Software\\Classes\\AppUserModelId\\${APP_ID}`;
export const LAUNCH_LABEL = "io.hexart.czujka";
export const UNIT_NAME = "czujka.service";

export type AutostartMethod = "task-scheduler" | "run-key" | "systemd-user" | "xdg-autostart" | "launchagent" | "none";

export interface ServiceManifest {
  os: PlatformEnv["os"];
  method: AutostartMethod;
  installedAt: string;
  /** Files we wrote (removed on uninstall). */
  files: string[];
  /** Windows registry values under HKCU Run we added. */
  runValues: string[];
  task: string | null;
  aumid: boolean;
}

export interface AutostartDeps {
  env: PlatformEnv;
  runner: Runner;
  paths: Paths;
  isRunning(): Promise<boolean>;
  now?: () => Date;
}

// ---------------------------------------------------------------- quoting helpers

export function xmlEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

/** One Windows command-line argument (CommandLineToArgvW rules). */
export function winQuote(arg: string): string {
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

/** systemd unit-file word: always quoted; \ " escaped, % and $ doubled. */
export function systemdQuote(s: string): string {
  return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/%/g, "%%").replace(/\$/g, "$$$$") + '"';
}

/** Desktop Entry Exec argument: quoting rules, then string escaping. */
export function desktopExecArg(s: string): string {
  const quoted = /^[A-Za-z0-9_\/.\-+:=@,]+$/.test(s) ? s : '"' + s.replace(/(["`$\\])/g, "\\$1") + '"';
  return quoted.replace(/\\/g, "\\\\").replace(/%/g, "%%");
}

/** Plain value in a .desktop file (Name, Icon). */
function desktopValue(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t");
}

// ---------------------------------------------------------------- Windows

export function conhost(env: PlatformEnv): string {
  return `${systemRoot(env)}\\System32\\conhost.exe`;
}

/** The daemon runs under "conhost --headless" so no console window appears at logon. */
export function daemonCommandWindows(env: PlatformEnv): { command: string; args: string[] } {
  return { command: conhost(env), args: ["--headless", env.self.command, ...env.self.args, "daemon"] };
}

export function taskXml(env: PlatformEnv, now: Date): string {
  const c = daemonCommandWindows(env);
  const args = c.args.map(winQuote).join(" ");
  const user = xmlEscape(env.user);
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>${now.toISOString().slice(0, 19)}</Date>
    <Author>${user}</Author>
    <Description>Czujka: local vulnerability sentinel (HEXART Sp. z o.o.)</Description>
    <URI>\\${TASK_NAME}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>${user}</UserId>
      <Delay>PT10S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>${user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>${xmlEscape(c.command)}</Command>
      <Arguments>${xmlEscape(args)}</Arguments>
    </Exec>
  </Actions>
</Task>
`;
}

/**
 * What starts the tray at logon (HKCU Run) and after install: `czujka tray --home <home>` in a headless console.
 * The binary checks the SHA-256 of tray.ps1 against the copy built into it, restores the file when it differs,
 * and only then starts PowerShell (trayProcessCommand). S-12.
 */
export function trayCommand(env: PlatformEnv, paths: Paths, _files?: AppFiles): { command: string; args: string[] } {
  return { command: conhost(env), args: ["--headless", env.self.command, ...env.self.args, "tray", "--home", paths.home] };
}

/**
 * The PowerShell process of the tray. Execution policy RemoteSigned, not Bypass: it is the narrowest policy that
 * runs a local, unsigned script written by us (no Zone.Identifier mark), while a downloaded copy would still be
 * refused. Bypass would run anything. A Group Policy setting still wins over this command-line value.
 */
export function trayProcessCommand(env: PlatformEnv, paths: Paths, files: AppFiles): { command: string; args: string[] } {
  return {
    command: windowsPowerShell(env),
    args: [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "RemoteSigned",
      "-WindowStyle",
      "Hidden",
      "-File",
      files.trayScript,
      "-CzujkaHome",
      paths.home,
      "-Exe",
      env.self.command,
      ...(env.self.args[0] ? ["-ExeArg", env.self.args[0]] : []),
      "-Lang",
      env.lang,
    ],
  };
}

export function startMenuShortcut(env: PlatformEnv): string {
  return join(env.appData, "Microsoft", "Windows", "Start Menu", "Programs", "Czujka.lnk");
}

/** Fixed script; paths arrive in environment variables. */
const SHORTCUT_PS = `$ErrorActionPreference = 'Stop'
$sh = New-Object -ComObject WScript.Shell
$lnk = $sh.CreateShortcut($env:CZUJKA_LNK)
$lnk.TargetPath = $env:CZUJKA_TARGET
$lnk.Arguments = $env:CZUJKA_ARGS
$lnk.IconLocation = $env:CZUJKA_ICON + ',0'
$lnk.Description = $env:CZUJKA_DESC
$lnk.WindowStyle = 7
$lnk.Save()`;

export function shortcutCommand(env: PlatformEnv, files: AppFiles): { cmd: string; args: string[]; env: Record<string, string> } {
  return {
    cmd: windowsPowerShell(env),
    args: psArgs(SHORTCUT_PS),
    env: {
      CZUJKA_LNK: startMenuShortcut(env),
      CZUJKA_TARGET: env.self.command,
      CZUJKA_ARGS: [...env.self.args, "open"].map(winQuote).join(" "),
      CZUJKA_ICON: files.iconIco,
      CZUJKA_DESC: env.lang === "pl" ? "Czujka: panel podatności" : "Czujka: vulnerability panel",
    },
  };
}

// ---------------------------------------------------------------- Linux

export function unitPath(env: PlatformEnv): string {
  return join(env.configHome, "systemd", "user", UNIT_NAME);
}
export function desktopPath(env: PlatformEnv): string {
  return join(env.dataHome, "applications", "czujka.desktop");
}
export function autostartDesktopPath(env: PlatformEnv): string {
  return join(env.configHome, "autostart", "czujka.desktop");
}
export function linuxIconPath(env: PlatformEnv): string {
  return join(env.dataHome, "icons", "hicolor", "256x256", "apps", "czujka.png");
}

/**
 * Hardening note: ProtectHome=read-only keeps the daemon from writing anywhere in /home, but scanning only reads,
 * so registered projects stay visible. Write access is granted back only to the data folder (and the cache folder
 * when it is overridden). ProtectSystem=strict makes /usr, /etc and /boot read-only.
 */
export function unitFile(env: PlatformEnv, paths: Paths): string {
  const exec = [env.self.command, ...env.self.args, "daemon"].map(systemdQuote).join(" ");
  const rw = [paths.home, ...(paths.cache.startsWith(paths.home) ? [] : [paths.cache])].map(systemdQuote).join(" ");
  const envLines = (["CZUJKA_HOME", "CZUJKA_CACHE"] as const)
    .filter((k) => env.vars[k])
    .map((k) => `Environment=${systemdQuote(`${k}=${env.vars[k]}`)}`);
  return [
    "[Unit]",
    "Description=Czujka: local vulnerability sentinel",
    "Documentation=https://github.com/lazniak/czujka",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${exec}`,
    ...envLines,
    "Restart=on-failure",
    "RestartSec=10",
    "TimeoutStopSec=20",
    "NoNewPrivileges=yes",
    "PrivateTmp=yes",
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    `ReadWritePaths=${rw}`,
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "SystemCallArchitectures=native",
    "UMask=0077",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n");
}

export function desktopFile(env: PlatformEnv, opts: { autostart: boolean }): string {
  const cmd = [env.self.command, ...env.self.args, opts.autostart ? "daemon" : "open"].map(desktopExecArg).join(" ");
  const pl = env.lang === "pl";
  return [
    "[Desktop Entry]",
    "Type=Application",
    "Version=1.5",
    "Name=Czujka",
    `Comment=${pl ? "Lokalna baza podatności i panel" : "Local vulnerability database and panel"}`,
    "Comment[pl]=Lokalna baza podatności i panel",
    `Exec=${cmd}`,
    `Icon=${desktopValue(linuxIconPath(env))}`,
    "Terminal=false",
    "Categories=Development;Security;",
    ...(opts.autostart ? ["NoDisplay=true", "X-GNOME-Autostart-enabled=true"] : ["StartupNotify=false"]),
    "",
  ].join("\n");
}

// ---------------------------------------------------------------- macOS

export function plistPath(env: PlatformEnv): string {
  return join(env.home, "Library", "LaunchAgents", `${LAUNCH_LABEL}.plist`);
}

export function plistFile(env: PlatformEnv, paths: Paths): string {
  const s = (v: string) => `<string>${xmlEscape(v)}</string>`;
  const envVars = (["CZUJKA_HOME", "CZUJKA_CACHE"] as const).filter((k) => env.vars[k]);
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  ${s(LAUNCH_LABEL)}
  <key>ProgramArguments</key>
  <array>
    ${[env.self.command, ...env.self.args, "daemon"].map(s).join("\n    ")}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>30</integer>
  <key>ProcessType</key>
  ${s("Background")}
  <key>StandardOutPath</key>
  ${s("/dev/null")}
  <key>StandardErrorPath</key>
  ${s(join(paths.logs, "launchd-stderr.log"))}${
    envVars.length
      ? `
  <key>EnvironmentVariables</key>
  <dict>
${envVars.map((k) => `    <key>${k}</key>\n    ${s(env.vars[k]!)}`).join("\n")}
  </dict>`
      : ""
  }
</dict>
</plist>
`;
}

// ---------------------------------------------------------------- module

function manifestPath(paths: Paths): string {
  return join(paths.home, "service.json");
}

export function readManifest(paths: Paths): ServiceManifest | null {
  try {
    return JSON.parse(readFileSync(manifestPath(paths), "utf8")) as ServiceManifest;
  } catch {
    return null;
  }
}

function removeFile(f: string): void {
  try {
    if (existsSync(f)) unlinkSync(f);
  } catch {
    // keep going; status will show leftovers
  }
}

export function createAutostart(deps: AutostartDeps) {
  const { env, runner, paths } = deps;
  const now = deps.now ?? (() => new Date());
  const sys32 = (exe: string) => `${systemRoot(env)}\\System32\\${exe}`;
  const reg = (args: string[]) => runner.run(sys32("reg.exe"), args, { timeoutMs: 15_000 });
  // S-12: POSIX programs by full path, never a bare name looked up in a PATH we do not control.
  const systemctl = () => systemProgram(runner, "systemctl");
  const must = async (p: Promise<{ code: number; stderr: string }>, code: string) => {
    const r = await p;
    if (r.code !== 0) throw new CzujkaError(code, 500, { exit: r.code, stderr: r.stderr.slice(0, 300) });
    return r;
  };

  async function installWindows(m: ServiceManifest): Promise<void> {
    const files = await installAppFiles(paths, { windows: true });
    m.files.push(...appFileList(files, true));
    // 1. Daemon at logon: Task Scheduler, else the Run key.
    const xmlFile = join(paths.run, "czujka-task.xml");
    writeFileSync(xmlFile, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(taskXml(env, now()), "utf16le")]));
    try {
      const r = await runner.run(sys32("schtasks.exe"), ["/Create", "/TN", TASK_NAME, "/XML", xmlFile, "/F"], { timeoutMs: 20_000 });
      if (r.code === 0) {
        m.method = "task-scheduler";
        m.task = TASK_NAME;
      } else {
        const d = daemonCommandWindows(env);
        await must(reg(["add", RUN_KEY, "/v", RUN_VALUE_DAEMON, "/t", "REG_SZ", "/d", [d.command, ...d.args].map(winQuote).join(" "), "/f"]), "service.install_failed");
        m.method = "run-key";
        m.runValues.push(RUN_VALUE_DAEMON);
      }
    } finally {
      removeFile(xmlFile);
    }
    // 2. Tray helper at logon.
    const tray = trayCommand(env, paths, files);
    await must(reg(["add", RUN_KEY, "/v", RUN_VALUE_TRAY, "/t", "REG_SZ", "/d", [tray.command, ...tray.args].map(winQuote).join(" "), "/f"]), "service.install_failed");
    m.runValues.push(RUN_VALUE_TRAY);
    // 3. Toast identity (unpackaged app AUMID).
    const a1 = await reg(["add", AUMID_KEY, "/v", "DisplayName", "/t", "REG_SZ", "/d", "Czujka", "/f"]);
    const a2 = await reg(["add", AUMID_KEY, "/v", "IconUri", "/t", "REG_SZ", "/d", files.iconPng, "/f"]);
    m.aumid = a1.code === 0 || a2.code === 0;
    // 4. Start menu shortcut.
    const sc = shortcutCommand(env, files);
    const r = await runner.run(sc.cmd, sc.args, { env: sc.env, timeoutMs: 20_000 });
    if (r.code === 0) m.files.push(startMenuShortcut(env));
    // 5. Tray now (it exits at once when another copy runs). The files were written a moment ago, so PowerShell
    // starts directly; at logon the Run key goes through `czujka tray`, which checks the script first.
    const trayNow = trayProcessCommand(env, paths, files);
    runner.spawnDetached(trayNow.command, trayNow.args, { cwd: paths.home });
  }

  async function installLinux(m: ServiceManifest): Promise<void> {
    const files = await installAppFiles(paths, { windows: false });
    m.files.push(...appFileList(files, false));
    const icon = linuxIconPath(env);
    writeAtomic(icon, readFileSync(files.iconPng));
    m.files.push(icon);
    writeAtomic(desktopPath(env), desktopFile(env, { autostart: false }));
    m.files.push(desktopPath(env));
    const systemd = runner.which("systemctl") !== null && (await runner.run(systemctl(), ["--user", "show-environment"], { timeoutMs: 10_000 })).code === 0;
    if (systemd) {
      writeAtomic(unitPath(env), unitFile(env, paths));
      m.files.push(unitPath(env));
      await must(runner.run(systemctl(), ["--user", "daemon-reload"], { timeoutMs: 20_000 }), "service.install_failed");
      await must(runner.run(systemctl(), ["--user", "enable", "--now", UNIT_NAME], { timeoutMs: 30_000 }), "service.install_failed");
      m.method = "systemd-user";
    } else {
      writeAtomic(autostartDesktopPath(env), desktopFile(env, { autostart: true }));
      m.files.push(autostartDesktopPath(env));
      m.method = "xdg-autostart";
    }
  }

  async function installMac(m: ServiceManifest): Promise<void> {
    const files = await installAppFiles(paths, { windows: false });
    m.files.push(...appFileList(files, false));
    writeAtomic(plistPath(env), plistFile(env, paths), { mode: 0o644 });
    m.files.push(plistPath(env));
    const domain = `gui/${env.uid}`;
    await runner.run("/bin/launchctl", ["bootout", `${domain}/${LAUNCH_LABEL}`], { timeoutMs: 15_000 });
    await must(runner.run("/bin/launchctl", ["bootstrap", domain, plistPath(env)], { timeoutMs: 15_000 }), "service.install_failed");
    m.method = "launchagent";
  }

  async function uninstallWith(m: ServiceManifest): Promise<void> {
    if (m.os === "win32") {
      if (m.task) await runner.run(sys32("schtasks.exe"), ["/Delete", "/TN", m.task, "/F"], { timeoutMs: 20_000 });
      for (const v of m.runValues) await reg(["delete", RUN_KEY, "/v", v, "/f"]);
      if (m.aumid) await reg(["delete", AUMID_KEY, "/f"]);
      // Ask the tray to quit (it polls for this file).
      try {
        writeFileSync(join(paths.run, "tray.stop"), String(Date.now()));
      } catch {
        // run folder missing: nothing is running
      }
    } else if (m.os === "linux") {
      if (m.method === "systemd-user") await runner.run(systemctl(), ["--user", "disable", "--now", UNIT_NAME], { timeoutMs: 30_000 });
    } else if (m.os === "darwin") {
      await runner.run("/bin/launchctl", ["bootout", `gui/${env.uid}/${LAUNCH_LABEL}`], { timeoutMs: 15_000 });
    }
    for (const f of m.files) removeFile(f);
    if (m.os === "linux" && m.method === "systemd-user") await runner.run(systemctl(), ["--user", "daemon-reload"], { timeoutMs: 20_000 });
    const dir = appFiles(paths).dir;
    try {
      rmdirSync(dir);
    } catch {
      // not empty or missing: leave it
    }
    removeFile(manifestPath(paths));
  }

  return {
    async install(): Promise<void> {
      // Idempotent: a previous install is removed first, so nothing is left twice.
      const prev = readManifest(paths);
      if (prev) await uninstallWith(prev);
      const m: ServiceManifest = { os: env.os, method: "none", installedAt: now().toISOString(), files: [], runValues: [], task: null, aumid: false };
      try {
        if (env.os === "win32") await installWindows(m);
        else if (env.os === "darwin") await installMac(m);
        else await installLinux(m);
      } finally {
        // Record even a partial install, so uninstall can clean it.
        writeAtomic(manifestPath(paths), JSON.stringify(m, null, 2) + "\n", { mode: 0o600 });
      }
    },
    async uninstall(): Promise<void> {
      const m = readManifest(paths);
      if (m) await uninstallWith(m);
    },
    async status(): Promise<{ installed: boolean; running: boolean; method: string }> {
      const m = readManifest(paths);
      const running = await deps.isRunning().catch(() => false);
      if (!m || m.method === "none") return { installed: false, running, method: "none" };
      let installed = true;
      if (m.method === "task-scheduler") installed = (await runner.run(sys32("schtasks.exe"), ["/Query", "/TN", m.task ?? TASK_NAME], { timeoutMs: 15_000 })).code === 0;
      else if (m.method === "run-key") installed = (await reg(["query", RUN_KEY, "/v", RUN_VALUE_DAEMON])).code === 0;
      else if (m.method === "systemd-user") installed = (await runner.run(systemctl(), ["--user", "is-enabled", UNIT_NAME], { timeoutMs: 10_000 })).code === 0;
      else if (m.method === "launchagent") installed = existsSync(plistPath(env));
      else if (m.method === "xdg-autostart") installed = existsSync(autostartDesktopPath(env));
      return { installed, running, method: m.method };
    },
    /** Windows: refresh tray script and icons from the binary (after an upgrade). */
    async refreshAppFiles(): Promise<void> {
      if (readManifest(paths)) await installAppFiles(paths, { windows: env.os === "win32" });
    },
  };
}

export type Autostart = ReturnType<typeof createAutostart>;
