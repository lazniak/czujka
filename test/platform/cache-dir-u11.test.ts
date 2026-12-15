// U-11, round 5: what counts in a cache folder (item 3) and hardening that does not depend on the system language
// (item 4).
// Item 3: only Czujka's own entries (feeds/ and the files it writes there) are inspected and count against the limit;
// anything else is foreign: listed in a warning, never opened or descended into. On Windows a foreign folder in a
// folder about to be tightened is refused (tightening the root would reach into it).
// Item 4: accounts are SIDs, rule types and rights are numbers, and paths travel as Base64 of UTF-8, so neither a
// German or English system nor a folder named "Jürgen" or "zażółć" changes the verdict. Fixtures emulate the output
// of such systems; on Windows the real PowerShell and icacls run on folders with such names.

import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureDirs, resolvePaths } from "../../src/core/paths.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { CACHE_FOREIGN_LISTED, CACHE_MAX_ENTRIES, decodeListedPath, hardenHome, parseAclListing, parseWhoamiSid, prepareCacheDir, verifyCacheDir } from "../../src/platform/harden.ts";
import { createFakeRunner, createRunner, type RecordedCall } from "../../src/platform/runner.ts";

const WIN = process.platform === "win32";
const USER = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const OTHER = "S-1-5-21-9999999999-8888888888-7777777777-1002";
const EVERYONE = "S-1-1-0";
const b64 = (p: string) => `b64:${Buffer.from(p, "utf8").toString("base64")}`;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
function scratch(prefix = "czujka-u11-"): string {
  const d = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(d);
  return d;
}

/**
 * A Windows system in another language, as the programs really print it: whoami in the console code page (the
 * account name comes out garbled, the SID does not), icacls in that language, PowerShell with SIDs, numeric rule
 * types and Base64 paths. extra(root) adds lines for a root.
 */
function foreignLanguageRunner(lang: "de" | "en", extra: (root: string) => string[] = () => []) {
  const who = lang === "de" ? `"desktop-7\\j\uFFFDrgen","${USER}"` : `"DESKTOP-7\\john","${USER}"`;
  const icaclsOut = lang === "de" ? "Erfolgreich verarbeitet: 1 Dateien; Fehler bei 0 Dateien" : "Successfully processed 1 files; Failed processing 0 files";
  return createFakeRunner((c: RecordedCall) => {
    if (c.cmd.endsWith("whoami.exe")) return { stdout: who };
    if (c.cmd.endsWith("icacls.exe")) return { stdout: icaclsOut };
    if (c.cmd.endsWith("powershell.exe")) {
      const roots = c.opts.env!.CZUJKA_ACL_PATHS!.split("|").filter(Boolean);
      return { stdout: roots.flatMap((r) => [`O|${b64(r)}|${USER}`, `A|${b64(r)}|${USER}|0|2032127`, `A|${b64(r)}|${EVERYONE}|1|278`, ...extra(r)]).join("\r\n") };
    }
    return {};
  });
}

describe("U-11 item 4: no dependence on the system language", () => {
  test("listing fields: Base64 paths decode to the real name, plain fields pass, rule types are numbers", () => {
    const p = "C:\\Users\\Jürgen\\AppData\\Local\\Czujka\\cache\\feeds";
    expect(decodeListedPath(b64(p))).toBe(p);
    expect(decodeListedPath("C:\\x")).toBe("C:\\x");
    const l = parseAclListing([`O|${b64(p)}|${USER}`, `A|${b64(p)}|${EVERYONE}|0|278`, `A|${b64(p)}|${OTHER}|1|2032127`, `A|C:\\old|${USER}|Allow|1`].join("\r\n"));
    expect(l.owners.get(p)).toBe(USER);
    expect(l.entries).toEqual([
      { path: p, sid: EVERYONE, allow: true, rights: 278 },
      { path: p, sid: OTHER, allow: false, rights: 2032127 },
      { path: "C:\\old", sid: USER, allow: true, rights: 1 },
    ]);
  });

  test("whoami in German, English and Polish code pages: the SID is read, the garbled name is ignored", () => {
    expect(parseWhoamiSid(`"desktop-7\\j\uFFFDrgen","${USER}"`)).toBe(USER);
    expect(parseWhoamiSid(`"DESKTOP-7\\john","${USER}"\r\n`)).toBe(USER);
    expect(parseWhoamiSid(`"pc\\pawe\uFFFD","${USER}"`)).toBe(USER);
  });

  for (const lang of ["de", "en"] as const) {
    test(`a cache folder on a ${lang === "de" ? "German" : "English"} system: tightened with SIDs only, a writer found by SID`, async () => {
      const root = scratch();
      const dir = join(root, "Jürgen-cache");
      const run = foreignLanguageRunner(lang);
      const res = await prepareCacheDir(dir, run, fakeEnv(root, "win32"), { markerFile: join(root, "marks.json") });
      expect(res.ok).toBe(true);
      const icacls = run.calls.find((c) => c.cmd.endsWith("icacls.exe"))!;
      expect(icacls.args.filter((a) => a.startsWith("*"))).toEqual(["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", `*${USER}:(OI)(CI)F`]);
      // no account name in any argument or script: names are what differs between languages
      const NAMES = /Administrat|SYSTEM\b|Jeder|Everyone|Benutzer|Users\b|Wszyscy|Użytkownicy/;
      for (const c of run.calls) {
        const scripts = c.args.flatMap((a, i) => (c.args[i - 1] === "-EncodedCommand" ? [Buffer.from(a, "base64").toString("utf16le")] : []));
        expect(scripts.length).toBe(c.cmd.endsWith("powershell.exe") ? 1 : 0);
        const words = [...c.args.filter((a, i) => !/^[A-Za-z]:\\/.test(a) && c.args[i - 1] !== "-EncodedCommand"), ...scripts, ...Object.entries(c.opts.env ?? {}).filter(([k]) => k !== "CZUJKA_ACL_PATHS").map(([, v]) => v)];
        for (const w of words) expect(w).not.toMatch(NAMES);
      }
      // a writer that survives the tightening is reported by SID, on the decoded (real) path
      mkdirSync(join(res.ok ? res.real : dir, "feeds"));
      const feeds = join(res.ok ? res.real : dir, "feeds");
      const bad = await verifyCacheDir(res.ok ? res.real : dir, foreignLanguageRunner(lang, () => [`O|${b64(feeds)}|${USER}`, `A|${b64(feeds)}|${EVERYONE}|0|2032127`]), fakeEnv(root, "win32"));
      expect(bad.ok).toBe(false);
      expect(bad.insecure).toEqual([`${feeds} (writable by ${EVERYONE})`]);
    });
  }

  test("the data folder of a user called Jürgen: a token owned by another account is recognised by its real path", async () => {
    const h = join(scratch(), "Jürgen");
    const p = resolvePaths(h);
    ensureDirs(p);
    writeFileSync(p.tokenFile, "known-to-someone-else");
    const run = createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return { stdout: `"desktop-7\\j\uFFFDrgen","${USER}"` };
      if (c.cmd.endsWith("powershell.exe")) {
        const paths = c.opts.env!.CZUJKA_ACL_PATHS!.split("|");
        return { stdout: paths.flatMap((x) => [`O|${b64(x)}|${x === p.tokenFile ? OTHER : USER}`, `A|${b64(x)}|${USER}|0|2032127`]).join("\r\n") };
      }
      return {};
    });
    const r = await hardenHome(p, run, fakeEnv(h, "win32"));
    expect(r.tokenReset).toBe(true);
    expect(r.insecure).toEqual([]);
  });

  test("real PowerShell and icacls (Windows): folders named zażółć, Jürgen and Ωμέγα are tightened and pass", async () => {
    if (!WIN) return;
    const root = scratch();
    const env = fakeEnv(root, "win32", { vars: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } });
    const runner = createRunner();
    for (const name of ["zażółć gęślą", "Jürgen-Größe", "Ωμέγα"]) {
      const res = await prepareCacheDir(join(root, name), runner, env, { markerFile: join(root, "marks.json") });
      // before round 5 the listing came back in the console code page and the folder looked like another one
      expect(res).toMatchObject({ ok: true });
      if (!res.ok) continue;
      mkdirSync(join(res.real, "feeds"));
      writeFileSync(join(res.real, "feeds", "osv-npm.zip"), "x");
      const v = await verifyCacheDir(res.real, runner, env);
      expect(v.ok).toBe(true);
      expect(v.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    }
  }, 120_000);
});

describe("U-11 item 3: only Czujka's own entries count", () => {
  const mine = (r: string) => [`O|${r}|${USER}`, `A|${r}|${USER}|Allow|2032127`];
  const winRunner = (lines: (root: string) => string[] = mine) =>
    createFakeRunner((c) => {
      if (c.cmd.endsWith("whoami.exe")) return { stdout: `"pc\\user","${USER}"` };
      if (c.cmd.endsWith("powershell.exe")) return { stdout: c.opts.env!.CZUJKA_ACL_PATHS!.split("|").flatMap(lines).join("\r\n") };
      return {};
    });

  test("2500 foreign files: not refused any more, listed as a warning (first 20, with the count)", async () => {
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "cache");
    expect((await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks })).ok).toBe(true);
    mkdirSync(join(dir, "feeds"));
    writeFileSync(join(dir, "feeds", "osv-npm.zip"), "x");
    for (let i = 0; i < 2500; i++) writeFileSync(join(dir, `photo-${i}.jpg`), "");
    const v = await verifyCacheDir(dir, winRunner(), fakeEnv(root, "win32"));
    expect(v.ok).toBe(true);
    expect(v.foreignCount).toBe(2500);
    expect(v.foreign).toHaveLength(CACHE_FOREIGN_LISTED);
    // accepted again at the next start, with the same warning
    const again = await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks });
    expect(again.ok && again.foreignCount).toBe(2500);
  }, 60_000);

  test("more than 2000 own files is still refused (fail closed); own-looking folders and other names are foreign", async () => {
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "cache");
    expect((await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks })).ok).toBe(true);
    const feeds = join(dir, "feeds");
    mkdirSync(feeds);
    mkdirSync(join(feeds, "folder.zip")); // own name, wrong type
    writeFileSync(join(feeds, "Upper.ZIP"), ""); // Czujka writes lowercase only
    writeFileSync(join(feeds, "kev.json"), "");
    const ok = await verifyCacheDir(dir, winRunner(), fakeEnv(root, "win32"));
    expect(ok.ok).toBe(true);
    expect(new Set(ok.foreign)).toEqual(new Set([join(feeds, "folder.zip"), join(feeds, "Upper.ZIP")]));
    for (let i = 0; i < CACHE_MAX_ENTRIES; i++) writeFileSync(join(feeds, `f-${i}.json`), "");
    const over = await verifyCacheDir(dir, winRunner(), fakeEnv(root, "win32"));
    expect(over.ok).toBe(false);
    expect(over.insecure).toContain(`more than ${CACHE_MAX_ENTRIES} own entries`);
  }, 60_000);

  test("the ACL read walks only own entries: the script gets the layout, a writer on a foreign file does not count", async () => {
    const root = scratch();
    const dir = join(root, "cache");
    mkdirSync(join(dir, "feeds"), { recursive: true });
    const run = winRunner();
    await verifyCacheDir(dir, run, fakeEnv(root, "win32"));
    const ps = run.calls.find((c) => c.cmd.endsWith("powershell.exe"))!;
    expect(ps.opts.env!.CZUJKA_ACL_SUBDIR).toBe("feeds");
    expect(new RegExp(ps.opts.env!.CZUJKA_ACL_OWN!).test("osv-npm.zip")).toBe(true);
    expect(new RegExp(ps.opts.env!.CZUJKA_ACL_OWN!).test("osv-npm.zip.tmp-12-0123abcd")).toBe(true);
    expect(new RegExp(ps.opts.env!.CZUJKA_ACL_OWN!).test("notes.txt")).toBe(false);
  });

  test("a foreign folder in a marked folder about to be tightened is refused on Windows; a foreign file is a warning", async () => {
    const root = scratch();
    const marks = join(root, "marks.json");
    const dir = join(root, "cache");
    expect((await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks })).ok).toBe(true);
    writeFileSync(join(dir, "notes.txt"), "x");
    const file = await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks });
    expect(file.ok && file.foreign).toEqual([join(dir, "notes.txt")]);
    mkdirSync(join(dir, "photos"));
    const folder = await prepareCacheDir(dir, winRunner(), fakeEnv(root, "win32"), { markerFile: marks });
    expect(!folder.ok && folder.insecure).toEqual([`${join(dir, "photos")} (foreign folder)`]);
    // an unmarked non-empty folder stays refused before anything else
    const other = join(root, "other");
    mkdirSync(other);
    writeFileSync(join(other, "notes.txt"), "x");
    const unmarked = await prepareCacheDir(other, winRunner(), fakeEnv(root, "win32"), { markerFile: marks });
    expect(!unmarked.ok && unmarked.reason).toBe("not_empty");
  });

  test("real PowerShell (Windows): a writer on a foreign file is ignored, the same writer on an own file is refused", async () => {
    if (!WIN) return;
    const root = scratch();
    const env = fakeEnv(root, "win32", { vars: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } });
    const runner = createRunner();
    const res = await prepareCacheDir(join(root, "cache"), runner, env, { markerFile: join(root, "marks.json") });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const feeds = join(res.real, "feeds");
    mkdirSync(feeds);
    writeFileSync(join(feeds, "osv-npm.zip"), "x");
    writeFileSync(join(feeds, "notes.txt"), "x");
    const icacls = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "icacls.exe");
    expect((await runner.run(icacls, [join(feeds, "notes.txt"), "/grant", `*${EVERYONE}:F`], { timeoutMs: 30_000 })).code).toBe(0);
    const v = await verifyCacheDir(res.real, runner, env);
    expect(v.ok).toBe(true);
    expect(v.foreign).toEqual([join(feeds, "notes.txt")]);
    expect((await runner.run(icacls, [join(feeds, "osv-npm.zip"), "/grant", `*${EVERYONE}:F`], { timeoutMs: 30_000 })).code).toBe(0);
    const bad = await verifyCacheDir(res.real, runner, env);
    expect(bad.ok).toBe(false);
    expect(bad.insecure).toEqual([`${join(feeds, "osv-npm.zip")} (writable by ${EVERYONE})`]);
    // the fingerprint follows the rights of own entries
    expect(v.fingerprint).not.toBe("");
  }, 120_000);
});
