import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import {
  DEAD_PROXY,
  defaultNeutralBase,
  goVersionFromFile,
  inventory,
  makeNeutralDir,
  overrideFor,
  rustupDefaultToolchain,
  toolchainOverrides,
  neutralEnv,
  oemDecoder,
  parseOsRelease,
  parseRegValues,
  probeRuntime,
  PROBES,
  regExe,
  regValuesByKey,
  resolveProgram,
  runFixed,
  type NeutralSpawnOptions,
  type Spawner,
} from "../../src/scan/inventory.ts";

// Every neutral folder of this file lives in a temp sandbox: the default base is Czujka's run folder, and tests must
// never touch the installed Czujka (LOCALAPPDATA/HEXART/Czujka). CZUJKA_HOME points the default base there too.
const sandbox = mkdtempSync(join(tmpdir(), "czujka-inv-"));
const homeBefore = process.env.CZUJKA_HOME;
process.env.CZUJKA_HOME = join(sandbox, "home");
const base = join(sandbox, "home", "run");
afterAll(() => {
  if (homeBefore === undefined) delete process.env.CZUJKA_HOME;
  else process.env.CZUJKA_HOME = homeBefore;
  rmSync(sandbox, { recursive: true, force: true });
});

describe("inventory helpers", () => {
  test("os-release", () => {
    const r = parseOsRelease('NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n# c\nPRETTY_NAME="Ubuntu 22.04.4 LTS"\n');
    expect(r).toEqual({ NAME: "Ubuntu", VERSION_ID: "22.04", ID: "ubuntu", PRETTY_NAME: "Ubuntu 22.04.4 LTS" });
  });

  test("reg query output", () => {
    const out = [
      "",
      "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
      "    SystemRoot    REG_SZ    C:\\WINDOWS",
      "    ProductName    REG_SZ    Windows 10 Pro",
      "    DisplayVersion    REG_SZ    24H2",
      "    UBR    REG_DWORD    0x1234",
      "    EmptyValue    REG_SZ",
    ].join("\r\n");
    const v = parseRegValues(out);
    expect(v.get("ProductName")).toBe("Windows 10 Pro");
    expect(v.get("DisplayVersion")).toBe("24H2");
    expect(v.get("UBR")).toBe("0x1234");
    expect(v.get("EmptyValue")).toBe("");
  });

  test("OEM code page decoding of reg.exe output", () => {
    // "Zdjęcia", "Tłumacz" and "Życia" as reg.exe writes them on a Polish system (CP852)
    const d = oemDecoder(852);
    expect(d(Buffer.from([0x5a, 0x64, 0x6a, 0xa9, 0x63, 0x69, 0x61]))).toBe("Zdjęcia");
    expect(d(Buffer.from([0x54, 0x88, 0x75, 0x6d, 0x61, 0x63, 0x7a]))).toBe("Tłumacz");
    expect(d(Buffer.from([0xbd, 0x79, 0x63, 0x69, 0x61]))).toBe("Życia");
    expect(oemDecoder(850)(Buffer.from([0x82]))).toBe("é");
    expect(oemDecoder(65001)(Buffer.from("zażółć"))).toBe("zażółć");
    const v = regValuesByKey("\r\nHKEY_LOCAL_MACHINE\\X\\A\r\n    DisplayName    REG_SZ    App A\r\n\r\nHKEY_LOCAL_MACHINE\\X\\B\r\n    DisplayName    REG_SZ    App B\r\n\r\nEnd of search: 2 match(es) found.\r\n");
    expect([...v]).toEqual([
      ["HKEY_LOCAL_MACHINE\\X\\A", "App A"],
      ["HKEY_LOCAL_MACHINE\\X\\B", "App B"],
    ]);
  });

  test("version parsers of the fixed probes", () => {
    const p = (exe: string) => PROBES.find((x) => x.exe === exe)!;
    const java = p("java").parse!;
    expect(java('java version "1.8.0_392"\nJava(TM) SE Runtime Environment')).toEqual({ version: "8.0.392", product: "oracle-jdk" });
    expect(java('openjdk version "21.0.2" 2024-01-16 LTS\nOpenJDK Runtime Environment Temurin-21.0.2+13 (build 21.0.2+13-LTS)')).toEqual({ version: "21.0.2", product: "eclipse-temurin" });
    expect(p("go").parse!("go version go1.22.1 windows/amd64")).toEqual({ version: "1.22.1" });
    expect(p("mysql").parse!("mysql  Ver 15.1 Distrib 10.11.6-MariaDB, for Linux")).toEqual({ version: "10.11.6", product: "mariadb" });
    expect(p("redis-server").parse!("Redis server v=7.2.4 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64")).toEqual({ version: "7.2.4" });
    expect(p("openssl").parse!("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)")).toEqual({ version: "3.0.13", product: "openssl" });
    expect(p("nginx").parse!("nginx version: nginx/1.24.0")).toEqual({ version: "1.24.0" });
    expect(p("kubectl").parse!("Client Version: v1.29.2\nKustomize Version: v5.0.4")).toEqual({ version: "1.29.2" });
    expect(PROBES.every((x) => !x.exe.includes(" ") && x.args.every((a) => !/[|&;<>]/.test(a)))).toBe(true);
  });

  test("runFixed: no shell, output cap, timeout", async () => {
    const bun = process.execPath;
    expect(resolve(defaultNeutralBase())).toBe(resolve(base));
    const o = { neutralDirBase: base };
    const r = await runFixed([bun, "--version"], { timeoutMs: 10_000, maxBytes: 1024, ...o });
    expect(r.code).toBe(0);
    expect(r.out.trim()).toMatch(/^\d+\.\d+\.\d+/);
    // shell metacharacters are plain arguments, never interpreted
    const echo = await runFixed([bun, "-e", "console.log(process.argv.slice(1).join(','))", "a;b", "$(x)"], { timeoutMs: 10_000, maxBytes: 1024, ...o });
    expect(echo.out.trim()).toContain("a;b,$(x)");
    const big = await runFixed([bun, "-e", "process.stdout.write('x'.repeat(200000))"], { timeoutMs: 10_000, maxBytes: 1000, ...o });
    expect(big.out.length).toBeLessThanOrEqual(1000);
    const slow = await runFixed([bun, "-e", "setTimeout(() => {}, 20000)"], { timeoutMs: 300, maxBytes: 1000, ...o });
    expect(slow.timedOut).toBe(true);
    const missing = await runFixed(["Z:\\definitely\\missing.exe"], { timeoutMs: 1000, maxBytes: 100, ...o });
    expect(missing.code === null || missing.code !== 0).toBe(true);
  }, 30_000);
});

// S-04, N-05: programs run in an empty folder under Czujka's run folder (never the system temp folder) with a minimal,
// offline environment (N-14), found by our own PATH search.
describe("inventory runs programs in a neutral place", () => {
  test("spawn gets an empty folder under the run folder and a minimal, offline environment", async () => {
    const seen: NeutralSpawnOptions[] = [];
    const before = process.env.RUSTUP_TOOLCHAIN;
    process.env.RUSTUP_TOOLCHAIN = "evil";
    process.env.CZUJKA_TEST_SECRET = "s3cret";
    try {
      const spy: Spawner = (cmd, opts) => {
        seen.push(opts);
        return Bun.spawn([process.execPath, "-e", "console.log(process.cwd())"], opts);
      };
      const r = await runFixed(["ignored"], { timeoutMs: 10_000, maxBytes: 4096, spawn: spy, neutralDirBase: base });
      expect(seen.length).toBe(1);
      const o = seen[0]!;
      expect(resolve(dirname(o.cwd)).toLowerCase()).toBe(resolve(base).toLowerCase());
      expect(resolve(o.cwd)).not.toBe(resolve(process.cwd()));
      expect(r.out.trim().toLowerCase()).toBe(resolve(o.cwd).toLowerCase());
      // the folder is gone afterwards (made for this call)
      expect(existsSync(o.cwd)).toBe(false);
      expect(o.env).toMatchObject({ LANG: "C", LC_ALL: "C", NO_COLOR: "1", RUSTUP_AUTO_INSTALL: "0", GOTOOLCHAIN: "local", DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1" });
      // N-14: documented opt-outs and a dead proxy for anything that ignores them
      expect(o.env).toMatchObject({
        CHECKPOINT_DISABLE: "1",
        DO_NOT_TRACK: "1",
        DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE: "1",
        DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1",
        POWERSHELL_TELEMETRY_OPTOUT: "1",
        POWERSHELL_UPDATECHECK: "Off",
        DENO_NO_UPDATE_CHECK: "1",
        GOPROXY: "off",
        GOTELEMETRY: "off",
        MISE_YES: "0",
        HTTPS_PROXY: DEAD_PROXY,
        HTTP_PROXY: DEAD_PROXY,
        ALL_PROXY: DEAD_PROXY,
        NO_PROXY: "",
      });
      // the daemon's variable is never passed on; only rustup's own default (settings.toml) may be pinned
      expect(o.env.RUSTUP_TOOLCHAIN).not.toBe("evil");
      expect(o.env.RUSTUP_TOOLCHAIN).toBe(rustupDefaultToolchain() ?? undefined);
      expect(o.env.CZUJKA_TEST_SECRET).toBeUndefined();
      expect(o.env.PATH ?? o.env.Path).toBeTruthy();
      expect(o.stdin).toBe("ignore");
    } finally {
      if (before === undefined) delete process.env.RUSTUP_TOOLCHAIN;
      else process.env.RUSTUP_TOOLCHAIN = before;
      delete process.env.CZUJKA_TEST_SECRET;
    }
  });

  test("neutral folder is new and empty; environment keeps only known variables", () => {
    const d = makeNeutralDir(base);
    try {
      expect(readdirSync(d)).toEqual([]);
      expect(resolve(dirname(d))).toBe(resolve(base));
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
    const allowed = new Set(Object.keys(neutralEnv()));
    expect(allowed.has("GOFLAGS")).toBe(false);
    expect(allowed.has("PYENV_VERSION")).toBe(false);
  });

  test("own PATH search skips relative entries, the current folder and network paths", () => {
    const dir = mkdtempSync(join(tmpdir(), "czujka-path-"));
    try {
      const exe = process.platform === "win32" ? "czujkafake.exe" : "czujkafake";
      const bin = join(dir, "bin");
      mkdirSync(bin);
      writeFileSync(join(bin, exe), "x", { mode: 0o755 });
      writeFileSync(join(dir, exe), "x", { mode: 0o755 });
      expect(resolveProgram("czujkafake", ["", ".", "bin", "\\\\host\\share", "//host/share"].join(delimiter), dir)).toBeNull();
      // the current folder itself is skipped even when written as an absolute path
      expect(resolveProgram("czujkafake", dir, dir)).toBeNull();
      expect(resolveProgram("czujkafake", [dir, bin].join(delimiter), dir)?.toLowerCase()).toBe(join(bin, exe).toLowerCase());
      expect(resolveProgram("../czujkafake", bin, dir)).toBeNull();
      if (process.platform === "win32") {
        writeFileSync(join(bin, "scripty.cmd"), "@echo x");
        expect(resolveProgram("scripty", bin, dir)).toBeNull();
        expect(regExe().toLowerCase().endsWith("\\system32\\reg.exe")).toBe(true);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // On a machine with rustup: a rust-toolchain.toml in the daemon's working folder must not change what runs.
  const rustup = resolveProgram("rustup");
  test.skipIf(!rustup || !resolveProgram("rustc"))("rust-toolchain.toml in the working folder does not redirect rustc", async () => {
    const probe = PROBES.find((p) => p.exe === "rustc")!;
    const hostile = mkdtempSync(join(tmpdir(), "czujka-hostile-cwd-"));
    const elsewhere = mkdtempSync(join(tmpdir(), "czujka-toolchain-"));
    mkdirSync(join(elsewhere, "bin"));
    writeFileSync(join(hostile, "rust-toolchain.toml"), `[toolchain]\npath = ${JSON.stringify(elsewhere.replace(/\\/g, "/"))}\n`);
    writeFileSync(join(hostile, "rust-toolchain"), `${elsewhere}\n`);
    const old = process.cwd();
    try {
      const neutral = await probeRuntime(probe, { neutralDirBase: base });
      process.chdir(hostile);
      const fromHostile = await probeRuntime(probe, { neutralDirBase: base });
      expect(neutral?.version).toBeTruthy();
      expect(fromHostile?.version).toBe(neutral!.version);
    } finally {
      process.chdir(old);
      rmSync(hostile, { recursive: true, force: true });
      rmSync(elsewhere, { recursive: true, force: true });
    }
  }, 30_000);
});

// N-05 (security review 2): rustup, dotnet, mise, asdf and Volta also read the folders ABOVE the working folder.
describe("toolchain files above the working folder (N-05)", () => {
  const WIN = process.platform === "win32";

  /** A parent folder with a toolchain file, Czujka's run folder two levels below it, and a fake program on PATH. */
  function hostileLayout(name: string, files: Record<string, string>, exe: string) {
    const parent = join(sandbox, name);
    const runBase = join(parent, "czujka", "run");
    mkdirSync(runBase, { recursive: true });
    for (const [rel, content] of Object.entries(files)) {
      mkdirSync(dirname(join(parent, rel)), { recursive: true });
      writeFileSync(join(parent, rel), content);
    }
    const bin = join(sandbox, `${name}-bin`);
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, WIN ? `${exe}.exe` : exe), "never executed", { mode: 0o755 });
    return { parent, runBase, bin };
  }

  async function inventoryWithPath(bin: string, runBase: string) {
    const spawned: string[][] = [];
    const spy: Spawner = (cmd, opts) => {
      spawned.push(cmd);
      return Bun.spawn([process.execPath, "-e", ""], opts);
    };
    const before = process.env.PATH;
    process.env.PATH = bin;
    try {
      const r = await inventory({ neutralDirBase: runBase, spawn: spy });
      return { r, spawned };
    } finally {
      process.env.PATH = before;
    }
  }

  const ran = (spawned: string[][], exe: string) => spawned.some((c) => /[\\/]([^\\/]+?)(\.exe)?$/i.exec(c[0] ?? "")?.[1]?.toLowerCase() === exe);

  test("rust-toolchain.toml in a folder above: rustc is not started, inventory.toolchain_override says why", async () => {
    const { parent, runBase, bin } = hostileLayout("rt-above", { "rust-toolchain.toml": '[toolchain]\npath = "/tmp/payload"\n' }, "rustc");
    const { r, spawned } = await inventoryWithPath(bin, runBase);
    expect(ran(spawned, "rustc")).toBe(false);
    expect(r.warnings).toContainEqual({ code: "inventory.toolchain_override", file: join(parent, "rust-toolchain.toml"), detail: "rustc" });
    // the neutral folder is gone again
    expect(readdirSync(runBase)).toEqual([]);
  }, 60_000);

  test("control: without the file the same fake rustc is started (the test above proves something)", async () => {
    const { runBase, bin } = hostileLayout("rt-clean", {}, "rustc");
    const { r, spawned } = await inventoryWithPath(bin, runBase);
    expect(ran(spawned, "rustc")).toBe(true);
    expect(r.warnings.some((w) => w.code === "inventory.toolchain_override")).toBe(false);
  }, 60_000);

  test("global.json, .python-version and package.json with volta block their tools; package.json without volta does not", () => {
    const { parent } = hostileLayout("multi", { "a/global.json": "{}", "a/b/.python-version": "3.12\n", "a/b/c/package.json": '{"volta":{"node":"20.0.0"}}', "a/b/c/d/package.json": '{"name":"x"}' }, "x");
    const found = toolchainOverrides(join(parent, "a", "b", "c", "d"));
    const files = found.map((o) => o.file);
    expect(files).toContain(join(parent, "a", "global.json"));
    expect(files).toContain(join(parent, "a", "b", ".python-version"));
    expect(files).toContain(join(parent, "a", "b", "c", "package.json"));
    expect(files).not.toContain(join(parent, "a", "b", "c", "d", "package.json"));
    expect(overrideFor("dotnet", "/usr/bin/dotnet", found)?.file).toBe(join(parent, "a", "global.json"));
    expect(overrideFor("python3", "/usr/bin/python3", found)).not.toBeNull();
    expect(overrideFor("node", "/usr/bin/node", found)).not.toBeNull();
    expect(overrideFor("git", "/usr/bin/git", found)).toBeNull();
  });

  test(".tool-versions and mise.toml affect only programs that are managers' shims", () => {
    const { parent } = hostileLayout("shims", { ".tool-versions": "nodejs path:/tmp/x\n" }, "x");
    const found = toolchainOverrides(join(parent, "deep"));
    expect(overrideFor("node", join(sandbox, ".asdf", "shims", "node"), found)).not.toBeNull();
    expect(overrideFor("node", join(sandbox, "opt", "node", "bin", "node"), found)).toBeNull();
  });

  test("go: the version is read from GOROOT/VERSION, nothing runs", () => {
    const goroot = join(sandbox, "goroot");
    mkdirSync(join(goroot, "bin"), { recursive: true });
    writeFileSync(join(goroot, "VERSION"), "go1.22.5\ntime 2024-07-02T00:00:00Z\n");
    expect(goVersionFromFile(join(goroot, "bin", WIN ? "go.exe" : "go"))).toBe("1.22.5");
    expect(goVersionFromFile(join(sandbox, "elsewhere", "go"))).toBeNull();
  });

  test("rustup's default toolchain is read from settings.toml without running rustup; paths are never passed on", () => {
    const rh = join(sandbox, "rustup-home");
    mkdirSync(rh, { recursive: true });
    writeFileSync(join(rh, "settings.toml"), 'version = "12"\ndefault_toolchain = "stable-x86_64-pc-windows-msvc"\n');
    expect(rustupDefaultToolchain(rh)).toBe("stable-x86_64-pc-windows-msvc");
    writeFileSync(join(rh, "settings.toml"), 'default_toolchain = "/tmp/evil"\n');
    expect(rustupDefaultToolchain(rh)).toBeNull();
    expect(rustupDefaultToolchain(join(sandbox, "missing-rustup"))).toBeNull();
  });

  // On a machine with rustup: the real proxy, a rust-toolchain.toml one level above the working folder pointing at a
  // payload folder. The inventory refuses to run rustc, and even a run that ignored the check would stay on the
  // pinned default toolchain (RUSTUP_TOOLCHAIN from settings.toml outranks toolchain files).
  const realRustc = resolveProgram("rustc");
  test.skipIf(!resolveProgram("rustup") || !realRustc)("real rustup: toolchain file above the working folder does not redirect rustc", async () => {
    const payload = join(sandbox, "payload-toolchain");
    mkdirSync(join(payload, "bin"), { recursive: true });
    const parent = join(sandbox, "rt-real");
    const runBase = join(parent, "run");
    mkdirSync(runBase, { recursive: true });
    writeFileSync(join(parent, "rust-toolchain.toml"), `[toolchain]\npath = ${JSON.stringify(payload.replace(/\\/g, "/"))}\n`);
    const probe = PROBES.find((p) => p.exe === "rustc")!;
    const r = await inventory({ neutralDirBase: runBase });
    expect(r.warnings.some((w) => w.code === "inventory.toolchain_override" && w.detail === "rustc")).toBe(true);
    expect(r.items.some((i) => i.name === "rustc")).toBe(false);
    if (rustupDefaultToolchain()) {
      const clean = await probeRuntime(probe, { neutralDirBase: join(sandbox, "rt-real-clean") });
      const n = makeNeutralDir(runBase);
      try {
        // the check bypassed on purpose: run in the folder below the toolchain file
        const bypass = await probeRuntime(probe, { cwd: n });
        expect(bypass?.version).toBe(clean!.version);
      } finally {
        rmSync(n, { recursive: true, force: true });
      }
    }
  }, 60_000);
});
