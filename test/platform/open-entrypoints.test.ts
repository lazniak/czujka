// Every way a person opens the panel (tray menu, tray double click, Start menu entry, Linux desktop entry) must end in
// `czujka open` without `--print`: the command that writes the redirect file and hands the browser its file: URL.
// The tray is PowerShell and cannot run here, so its wiring is checked on the script and on the command that starts
// it; the command itself is exercised against a real daemon and a real browser by test/e2e/browser-login.test.ts.
import { describe, expect, test } from "bun:test";
import { parseArgs } from "../../src/cli/args.ts";
import { resolvePaths } from "../../src/core/paths.ts";
import { appFiles, trayScriptBytes } from "../../src/platform/app-files.ts";
import { desktopFile, shortcutCommand, trayProcessCommand } from "../../src/platform/autostart.ts";
import { fakeEnv } from "../../src/platform/env.ts";

const script = Buffer.from(trayScriptBytes()).toString("utf8");

describe("the tray menu opens the panel through `czujka open`", () => {
  test("Open panel and the double click both start `open` (never `--print`)", () => {
    const calls = [...script.matchAll(/Start-Czujka @\(([^)]*)\)/g)].map((m) => m[1]);
    expect(calls).toContain("'open'");
    expect(script).toMatch(/\$miOpen\.add_Click\(\{[^}]*Start-Czujka @\('open'\)/);
    expect(script).toMatch(/\$ni\.add_DoubleClick\(\{[^}]*Start-Czujka @\('open'\)/);
    expect(script).not.toMatch(/--print/);
  });

  test("Start-Czujka runs the program the tray was started with, its first argument, then the command", () => {
    const body = /function Start-Czujka[\s\S]*?\n}/.exec(script)![0];
    expect(body).toContain("$psi.FileName = $Exe");
    expect(body).toMatch(/if \(\$ExeArg\) \{ \$all \+= \$ExeArg \}\s+\$all \+= \$CmdArgs/);
  });

  for (const compiled of [true, false]) {
    test(`the tray process gets the exact program and argument that run \`czujka open\` (${compiled ? "binary" : "bun + script"})`, () => {
      const env = fakeEnv("C:\\t", "win32", { self: compiled ? { command: "C:\\P\\czujka.exe", args: [], compiled: true } : { command: "C:\\bun\\bun.exe", args: ["C:\\src\\cli\\main.ts"], compiled: false } });
      const paths = resolvePaths("C:\\t\\home");
      const { args } = trayProcessCommand(env, paths, appFiles(paths));
      const exe = args[args.indexOf("-Exe") + 1];
      const exeArg = args.includes("-ExeArg") ? args[args.indexOf("-ExeArg") + 1] : undefined;
      expect(exe).toBe(env.self.command);
      expect(exeArg).toBe(env.self.args[0]);
      // Start-Czujka runs `<exe> [<exeArg>] open`: the extra argument is only the entry script of a development run.
      if (compiled) expect(exeArg).toBeUndefined();
      else expect(exeArg).toMatch(/main\.ts$/);
      const parsed = parseArgs(["open"], { open: { flags: { print: "bool" }, min: 0, max: 0 } });
      expect(parsed.command).toBe("open");
      expect(parsed.flags.print).toBeFalsy();
    });
  }
});

describe("the other entries open the panel the same way", () => {
  test("Start menu shortcut: program + `open`", () => {
    const env = fakeEnv("C:\\t", "win32");
    const paths = resolvePaths("C:\\t\\home");
    const c = shortcutCommand(env, appFiles(paths));
    expect(c.env.CZUJKA_TARGET).toBe(env.self.command);
    expect(c.env.CZUJKA_ARGS!.trim().split(/\s+/).at(-1)).toBe("open");
    expect(c.env.CZUJKA_ARGS).not.toContain("--print");
  });

  test("Linux desktop entry (not autostart) executes `open`", () => {
    const env = fakeEnv("/t", "linux");
    const exec = /^Exec=(.*)$/m.exec(desktopFile(env, { autostart: false }))![1]!;
    expect(exec.trim().split(/\s+/).at(-1)).toBe("open");
    expect(exec).not.toContain("--print");
  });
});
