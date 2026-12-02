import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolvePaths, ensureDirs } from "../../src/core/paths.ts";
import {
  AUMID_KEY,
  RUN_KEY,
  createAutostart,
  desktopExecArg,
  desktopFile,
  plistFile,
  plistPath,
  readManifest,
  systemdQuote,
  taskXml,
  trayCommand,
  trayProcessCommand,
  unitFile,
  unitPath,
  winQuote,
} from "../../src/platform/autostart.ts";
import { appFiles } from "../../src/platform/app-files.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-autostart-"));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function paths() {
  const p = resolvePaths(join(root, "data"));
  ensureDirs(p);
  return p;
}

describe("Windows", () => {
  test("task XML: logon trigger, least privilege, hidden, restart, no time limit, headless console", () => {
    const env = fakeEnv(root, "win32", { user: "PC\\Ann & <Bob>" });
    const xml = taskXml(env, new Date("2026-12-02T10:00:00Z"));
    expect(xml).toContain('<?xml version="1.0" encoding="UTF-16"?>');
    expect(xml).toContain("<LogonTrigger>");
    expect(xml).toContain("<UserId>PC\\Ann &amp; &lt;Bob&gt;</UserId>");
    expect(xml).toContain("<RunLevel>LeastPrivilege</RunLevel>");
    expect(xml).toContain("<LogonType>InteractiveToken</LogonType>");
    expect(xml).toContain("<Hidden>true</Hidden>");
    expect(xml).toContain("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
    expect(xml).toContain("<RestartOnFailure>");
    expect(xml).toContain("<Command>C:\\Windows\\System32\\conhost.exe</Command>");
    expect(xml).toContain("<Arguments>--headless &quot;C:\\Users\\Test User\\AppData\\Local\\Programs\\Czujka\\czujka.exe&quot; daemon</Arguments>");
  });

  test("winQuote follows CommandLineToArgvW", () => {
    expect(winQuote("plain")).toBe("plain");
    expect(winQuote("a b")).toBe('"a b"');
    expect(winQuote('a"b')).toBe('"a\\"b"');
    expect(winQuote("C:\\dir with space\\")).toBe('"C:\\dir with space\\\\"');
    expect(winQuote("")).toBe('""');
  });

  test("install and uninstall: exact commands, manifest, symmetric cleanup", async () => {
    const env = fakeEnv(root, "win32");
    const p = paths();
    const runner = createFakeRunner();
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => false, now: () => new Date("2026-12-02T10:00:00Z") });
    await a.install();
    const sys = "C:\\Windows\\System32\\";
    const cmds = runner.calls.map((c) => [c.cmd, ...c.args.slice(0, 4)].join(" "));
    expect(cmds[0]).toBe(`${sys}schtasks.exe /Create /TN Czujka /XML`);
    expect(runner.calls[0]!.args).toContain("/F");
    // The XML file is temporary.
    expect(runner.calls[0]!.args[4]!).toBe(join(p.run, "czujka-task.xml"));
    expect(existsSync(runner.calls[0]!.args[4]!)).toBe(false);
    const regAdds = runner.calls.filter((c) => c.cmd.endsWith("reg.exe") && c.args[0] === "add");
    expect(regAdds.map((c) => [c.args[1], c.args[3]])).toEqual([
      [RUN_KEY, "Czujka Tray"],
      [AUMID_KEY, "DisplayName"],
      [AUMID_KEY, "IconUri"],
    ]);
    const trayValue = regAdds[0]!.args[regAdds[0]!.args.indexOf("/d") + 1]!;
    // S-12: the Run key starts the binary, which checks tray.ps1 before PowerShell runs it.
    expect(trayValue).toStartWith("C:\\Windows\\System32\\conhost.exe --headless ");
    expect(trayValue).toEndWith(` tray --home ${p.home}`);
    expect(trayValue).not.toContain("powershell");
    // Shortcut: fixed script, paths in environment variables.
    const sc = runner.calls.find((c) => c.args.includes("-EncodedCommand"))!;
    expect(sc.opts.env!.CZUJKA_LNK).toBe(join(env.appData, "Microsoft", "Windows", "Start Menu", "Programs", "Czujka.lnk"));
    expect(sc.opts.env!.CZUJKA_ARGS).toBe("open");
    // Tray started now, detached.
    expect(runner.calls.filter((c) => c.detached).length).toBe(1);
    // App files written; tray script has a UTF-8 BOM and CRLF.
    const f = appFiles(p);
    const tray = readFileSync(f.trayScript);
    expect([...tray.subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    expect(tray.toString("utf8")).toContain("\r\n");
    for (const ico of [f.iconIco, f.trayOk, f.trayWarn, f.trayAlert, f.iconPng]) expect(existsSync(ico)).toBe(true);
    const m = readManifest(p)!;
    expect(m.method).toBe("task-scheduler");
    expect(m.runValues).toEqual(["Czujka Tray"]);
    expect(m.aumid).toBe(true);
    expect(m.files).toContain(join(env.appData, "Microsoft", "Windows", "Start Menu", "Programs", "Czujka.lnk"));

    runner.calls.length = 0;
    await a.uninstall();
    const un = runner.calls.map((c) => [c.cmd.split("\\").pop(), ...c.args].join(" "));
    expect(un).toEqual(["schtasks.exe /Delete /TN Czujka /F", `reg.exe delete ${RUN_KEY} /v Czujka Tray /f`, `reg.exe delete ${AUMID_KEY} /f`]);
    for (const file of m.files) expect(existsSync(file)).toBe(false);
    expect(readManifest(p)).toBeNull();
    expect(existsSync(join(p.run, "tray.stop"))).toBe(true);
  });

  test("falls back to the Run key when Task Scheduler refuses", async () => {
    const env = fakeEnv(root, "win32");
    const p = paths();
    const runner = createFakeRunner((c) => (c.cmd.endsWith("schtasks.exe") ? { code: 1, stderr: "Access is denied." } : {}));
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => true });
    await a.install();
    const m = readManifest(p)!;
    expect(m.method).toBe("run-key");
    expect(m.task).toBeNull();
    expect(m.runValues).toEqual(["Czujka", "Czujka Tray"]);
    const st = await a.status();
    expect(st).toEqual({ installed: true, running: true, method: "run-key" });
  });

  test("install twice leaves one set of entries (idempotent)", async () => {
    const env = fakeEnv(root, "win32");
    const p = paths();
    const runner = createFakeRunner();
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => false });
    await a.install();
    await a.install();
    expect(readManifest(p)!.runValues).toEqual(["Czujka Tray"]);
    expect(runner.calls.filter((c) => c.args[0] === "/Delete").length).toBe(1);
  });

  test("tray command passes paths as parameters, never as script text", () => {
    const env = fakeEnv(root, "win32", { self: { command: "C:\\bun\\bun.exe", args: ["D:\\code\\czujka\\src\\cli\\main.ts"], compiled: false }, lang: "pl" });
    const p = paths();
    const c = trayProcessCommand(env, p, appFiles(p));
    expect(c.command).toBe("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    // S-12: no Bypass; the narrowest policy that runs a local unsigned script.
    expect(c.args).not.toContain("Bypass");
    expect(c.args[c.args.indexOf("-ExecutionPolicy") + 1]).toBe("RemoteSigned");
    expect(c.args).toContain(appFiles(p).trayScript);
    expect(trayCommand(env, p).args).toEqual(["--headless", "C:\\bun\\bun.exe", "D:\\code\\czujka\\src\\cli\\main.ts", "tray", "--home", p.home]);
    expect(c.args.slice(c.args.indexOf("-CzujkaHome"))).toEqual(["-CzujkaHome", p.home, "-Exe", "C:\\bun\\bun.exe", "-ExeArg", "D:\\code\\czujka\\src\\cli\\main.ts", "-Lang", "pl"]);
  });
});

describe("Linux", () => {
  test("unit file: restart, hardening, write access only to the data folder", () => {
    const env = fakeEnv(root, "linux", { self: { command: "/home/a b/.local/bin/czujka", args: [], compiled: true }, vars: { CZUJKA_HOME: "/srv/czujka 100%" } });
    const p = resolvePaths("/srv/czujka 100%");
    const unit = unitFile(env, p);
    expect(unit).toContain('ExecStart="/home/a b/.local/bin/czujka" "daemon"');
    expect(unit).toContain('Environment="CZUJKA_HOME=/srv/czujka 100%%"');
    expect(unit).toContain("Restart=on-failure");
    for (const k of ["NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=read-only", "UMask=0077"]) expect(unit).toContain(k);
    expect(unit).toContain('ReadWritePaths="/srv/czujka 100%%"');
    expect(unit).toContain("WantedBy=default.target");
    expect(systemdQuote('a"b\\c$d')).toBe('"a\\"b\\\\c$$d"');
  });

  test("desktop entry quoting", () => {
    expect(desktopExecArg("/usr/bin/czujka")).toBe("/usr/bin/czujka");
    expect(desktopExecArg("/opt/my app/czujka")).toBe('"/opt/my app/czujka"');
    expect(desktopExecArg('/x/"$y`\\')).toBe('"/x/\\\\"\\\\$y\\\\`\\\\\\\\"');
    const env = fakeEnv(root, "linux");
    const d = desktopFile(env, { autostart: false });
    expect(d).toContain("Exec=/home/test/.local/bin/czujka open");
    expect(d).toContain("Name=Czujka");
    expect(desktopFile(env, { autostart: true })).toContain("Exec=/home/test/.local/bin/czujka daemon");
  });

  test("systemd install: files and systemctl calls; uninstall reverses", async () => {
    const env = fakeEnv(root, "linux");
    const p = paths();
    const runner = createFakeRunner(() => ({}), { systemctl: "/usr/bin/systemctl" });
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => false });
    await a.install();
    expect(runner.calls.map((c) => [c.cmd, ...c.args].join(" "))).toEqual(["/usr/bin/systemctl --user show-environment", "/usr/bin/systemctl --user daemon-reload", "/usr/bin/systemctl --user enable --now czujka.service"]);
    expect(readFileSync(unitPath(env), "utf8")).toContain("ExecStart=");
    const m = readManifest(p)!;
    expect(m.method).toBe("systemd-user");
    runner.calls.length = 0;
    await a.uninstall();
    expect(runner.calls.map((c) => [c.cmd, ...c.args].join(" "))).toEqual(["/usr/bin/systemctl --user disable --now czujka.service", "/usr/bin/systemctl --user daemon-reload"]);
    for (const f of m.files) expect(existsSync(f)).toBe(false);
  });

  test("without systemd: XDG autostart entry", async () => {
    const env = fakeEnv(root, "linux");
    const p = paths();
    const runner = createFakeRunner();
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => false });
    await a.install();
    expect(readManifest(p)!.method).toBe("xdg-autostart");
    expect(readFileSync(join(env.configHome, "autostart", "czujka.desktop"), "utf8")).toContain("daemon");
    expect((await a.status()).installed).toBe(true);
  });
});

describe("macOS", () => {
  test("plist and launchctl", async () => {
    const env = fakeEnv(root, "darwin", { uid: 501, self: { command: "/Users/a/.local/bin/czujka", args: [], compiled: true } });
    const p = paths();
    const plist = plistFile(env, p);
    expect(plist).toContain("<string>io.hexart.czujka</string>");
    expect(plist).toContain("<string>/Users/a/.local/bin/czujka</string>\n    <string>daemon</string>");
    expect(plist).toContain("<key>RunAtLoad</key>\n  <true/>");
    expect(plist).toContain("<key>KeepAlive</key>");
    const runner = createFakeRunner();
    const a = createAutostart({ env, runner, paths: p, isRunning: async () => false });
    await a.install();
    expect(runner.calls.map((c) => [c.cmd, ...c.args].join(" "))).toEqual(["/bin/launchctl bootout gui/501/io.hexart.czujka", `/bin/launchctl bootstrap gui/501 ${plistPath(env)}`]);
    expect(existsSync(plistPath(env))).toBe(true);
    await a.uninstall();
    expect(existsSync(plistPath(env))).toBe(false);
  });
});
