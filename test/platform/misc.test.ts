import { afterAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { join } from "node:path";
import { crc32, encodeIco, encodePng, PNG_SIGNATURE } from "../../src/platform/icon-codec.ts";
import { cleanText, detectLang, makeT } from "../../src/platform/lang.ts";
import { loopbackRequest } from "../../src/platform/loopback.ts";
import { openCommand, validatePanelUrl } from "../../src/platform/open.ts";
import { fakeEnv } from "../../src/platform/env.ts";
import { createRunner, whichIn } from "../../src/platform/runner.ts";

const ICON_DIR = join(import.meta.dir, "..", "..", "assets", "icon");

/** Minimal PNG decoder: signature, chunk CRCs, IHDR, IDAT inflate, filters 0 and 1. */
function decodePng(buf: Uint8Array): { width: number; height: number; rgba: Uint8Array } {
  expect([...buf.subarray(0, 8)]).toEqual([...PNG_SIGNATURE]);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let off = 8;
  let width = 0;
  let height = 0;
  const idat: Uint8Array[] = [];
  let ended = false;
  while (off < buf.length) {
    const len = dv.getUint32(off);
    const type = String.fromCharCode(...buf.subarray(off + 4, off + 8));
    expect(dv.getUint32(off + 8 + len)).toBe(crc32(buf, off + 4, off + 8 + len));
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === "IHDR") {
      const h = new DataView(data.buffer, data.byteOffset, data.byteLength);
      width = h.getUint32(0);
      height = h.getUint32(4);
      expect([data[8], data[9], data[10], data[11], data[12]]).toEqual([8, 6, 0, 0, 0]);
    }
    if (type === "IDAT") idat.push(data);
    if (type === "IEND") ended = true;
    off += 12 + len;
  }
  expect(ended).toBe(true);
  const raw = inflateSync(Buffer.concat(idat));
  const stride = width * 4;
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)]!;
    expect([0, 1]).toContain(f);
    for (let x = 0; x < stride; x++) {
      const v = raw[y * (stride + 1) + 1 + x]!;
      rgba[y * stride + x] = f === 1 ? (v + (x >= 4 ? rgba[y * stride + x - 4]! : 0)) & 255 : v;
    }
  }
  return { width, height, rgba };
}

describe("PNG and ICO", () => {
  test("round trip through our encoder and a minimal decoder", () => {
    const px = new Uint8Array(3 * 2 * 4).map((_, i) => (i * 37) & 255);
    const d = decodePng(encodePng(3, 2, px));
    expect(d.width).toBe(3);
    expect(d.height).toBe(2);
    expect([...d.rgba]).toEqual([...px]);
    expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  });

  test("ICO header and directory", () => {
    const a = encodePng(16, 16, new Uint8Array(16 * 16 * 4));
    const b = encodePng(256, 256, new Uint8Array(256 * 256 * 4));
    const ico = encodeIco([{ size: 16, png: a }, { size: 256, png: b }]);
    const dv = new DataView(ico.buffer);
    expect([dv.getUint16(0, true), dv.getUint16(2, true), dv.getUint16(4, true)]).toEqual([0, 1, 2]);
    expect(ico[6]).toBe(16);
    expect(ico[6 + 16]).toBe(0); // 256 is written as 0
    expect(dv.getUint32(6 + 12, true)).toBe(6 + 32);
    expect(dv.getUint32(6 + 16 + 12, true)).toBe(6 + 32 + a.length);
  });

  test("generated icons are valid and complete", () => {
    for (const size of [16, 24, 32, 48, 64, 128, 180, 192, 256, 512]) {
      const d = decodePng(new Uint8Array(readFileSync(join(ICON_DIR, `icon-${size}.png`))));
      expect([d.width, d.height]).toEqual([size, size]);
    }
    const mask = decodePng(new Uint8Array(readFileSync(join(ICON_DIR, "icon-maskable-512.png"))));
    // Maskable: full Onyx square, no transparency in the corners.
    expect([...mask.rgba.subarray(0, 4)]).toEqual([0x0a, 0x0a, 0x0c, 255]);
    const master = decodePng(new Uint8Array(readFileSync(join(ICON_DIR, "icon-512.png"))));
    expect(master.rgba[3]).toBe(0); // transparent margin
    expect(master.rgba[(256 * 512 + 256) * 4 + 3]).toBe(255);
    const count = (f: string) => new DataView(readFileSync(join(ICON_DIR, f)).buffer).getUint16(4, true);
    expect(count("icon.ico")).toBe(6);
    for (const s of ["ok", "warn", "alert"]) expect(count(`tray-${s}.ico`)).toBe(4);
    const svg = readFileSync(join(ICON_DIR, "icon.svg"), "utf8");
    expect(svg).toContain("#D1AE53");
    expect(svg).toContain('d="M64 64L738.3 64L960 192L960 960L64 960Z"');
  });
});

describe("open panel", () => {
  test("only http://127.0.0.1:<port>/ is accepted", () => {
    expect(validatePanelUrl("http://127.0.0.1:47650/login?code=abc")).toBe("http://127.0.0.1:47650/login?code=abc");
    for (const bad of ["https://127.0.0.1:47650/", "http://localhost:47650/", "http://127.0.0.1/", "http://user:pw@127.0.0.1:1/", "http://127.0.0.1.evil.com:1/", "file:///etc/passwd", "javascript:alert(1)", "http://127.0.0.1:47650@evil.com/", "http://[::1]:47650/"]) {
      expect(() => validatePanelUrl(bad)).toThrow("panel.url_rejected");
    }
  });
  test("per-OS command without a shell", () => {
    const u = "http://127.0.0.1:47650/login?code=a&b=c";
    expect(openCommand(u, fakeEnv("/r", "win32"))).toEqual({ cmd: "C:\\Windows\\System32\\rundll32.exe", args: ["url.dll,FileProtocolHandler", u] });
    expect(openCommand(u, fakeEnv("/r", "linux"))).toEqual({ cmd: "/usr/bin/xdg-open", args: [u] });
    expect(openCommand(u, fakeEnv("/r", "darwin"))).toEqual({ cmd: "/usr/bin/open", args: [u] });
  });
});

describe("language and text", () => {
  test("detection order", () => {
    expect(detectLang({ CZUJKA_LANG: "pl", LANG: "en_US.UTF-8" })).toBe("pl");
    expect(detectLang({ LC_ALL: "pl_PL.UTF-8" })).toBe("pl");
    expect(detectLang({ LANG: "de_DE.UTF-8" })).toBe("en");
    expect(detectLang({ CZUJKA_LANG: "EN", LC_ALL: "pl_PL" })).toBe("en");
  });
  test("makeT falls back and fills placeholders", () => {
    const t = makeT({ pl: { a: "Ala {x}", b: "" }, en: { a: "A {x}", b: "B" } }, "pl");
    expect(t("a", { x: 1 })).toBe("Ala 1");
    expect(cleanText("a\u0000b\nc\u202ed", 100)).toBe("a b c d");
    expect(cleanText("abcdef", 4)).toBe("abc…");
  });
});

describe("loopback client", () => {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === "/stream") {
        const s = new ReadableStream({
          start(c) {
            c.enqueue(new TextEncoder().encode('{"a":'));
            c.enqueue(new TextEncoder().encode("1}"));
            c.close();
          },
        });
        return new Response(s, { headers: { "content-type": "application/json" } });
      }
      if (u.pathname === "/echo") return req.text().then((b) => Response.json({ method: req.method, host: req.headers.get("host"), x: req.headers.get("x-czujka"), body: b }));
      return new Response(null, { status: 204 });
    },
  });
  afterAll(() => server.stop(true));

  test("content-length, chunked and empty bodies", async () => {
    const r1 = await loopbackRequest({ port: server.port!, method: "POST", path: "/echo", headers: { "X-Czujka": "1" }, body: { z: "ż" } });
    expect(r1.json<unknown>()).toEqual({ method: "POST", host: `127.0.0.1:${server.port}`, x: "1", body: '{"z":"ż"}' });
    const r2 = await loopbackRequest({ port: server.port!, path: "/stream" });
    expect(r2.json<unknown>()).toEqual({ a: 1 });
    const r3 = await loopbackRequest({ port: server.port!, path: "/none" });
    expect(r3.status).toBe(204);
  });

  test("refuses anything but loopback and header injection", async () => {
    await expect(loopbackRequest({ port: 80, path: "/", address: "93.184.216.34" })).rejects.toThrow("address");
    await expect(loopbackRequest({ port: server.port!, path: "/", headers: { "X-A": "1\r\nX-B: 2" } })).rejects.toThrow("protocol");
    await expect(loopbackRequest({ port: server.port!, path: "/a b" })).rejects.toThrow("protocol");
  });

  test("connection refused", async () => {
    await expect(loopbackRequest({ port: 1, path: "/", timeoutMs: 2000 })).rejects.toThrow();
  });
});

describe("runner", () => {
  test("no shell: metacharacters reach the program as one argument", async () => {
    const r = await createRunner().run(process.execPath, ["-e", "console.log(JSON.stringify(process.argv.slice(1)))", "a; echo pwned", "$(x)"], { timeoutMs: 20_000 });
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout.trim()).slice(-2)).toEqual(["a; echo pwned", "$(x)"]);
  });
  test("which", () => {
    expect(whichIn("definitely-not-here", process.env.PATH ?? "", [""])).toBeNull();
  });
});

describe("S-11: the login code never goes on a command line", () => {
  test("redirect file: owner-only, meta refresh only, removed after its lifetime; stale files swept", async () => {
    const { mkdtempSync, readFileSync, existsSync, statSync, writeFileSync, utimesSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { openPanelFile, openUrl, sweepOpenFiles, redirectPage } = await import("../../src/platform/open.ts");
    const { createFakeRunner } = await import("../../src/platform/runner.ts");
    const run = mkdtempSync(join(tmpdir(), "czujka-open-"));
    try {
      const runner = createFakeRunner();
      const url = "http://127.0.0.1:47650/login?code=AbCdEfGhIjKlMnOpQrStUv";
      const file = openPanelFile(url, fakeEnv("/r", "win32"), runner, run, { ttlMs: 50 });
      const call = runner.calls[0]!;
      expect(call.cmd).toBe("C:\\Windows\\System32\\rundll32.exe");
      expect(call.args.join(" ")).not.toContain("code=");
      expect(call.args[1]).toStartWith("file:///");
      const html = readFileSync(file, "utf8");
      expect(html).toBe(redirectPage(url));
      expect(html).not.toContain("<script");
      if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
      await Bun.sleep(120);
      expect(existsSync(file)).toBe(false);
      // Sweep: only our own names, only old ones.
      const old = join(run, "open-" + "a".repeat(32) + ".html");
      const fresh = join(run, "open-" + "b".repeat(32) + ".html");
      const foreign = join(run, "notes.html");
      for (const f of [old, fresh, foreign]) writeFileSync(f, "x");
      utimesSync(old, new Date(Date.now() - 120_000), new Date(Date.now() - 120_000));
      expect(sweepOpenFiles(run)).toBe(1);
      expect([existsSync(old), existsSync(fresh), existsSync(foreign)]).toEqual([false, true, true]);
      // A URL with a code is refused on the plain path; foreign hosts are refused everywhere.
      await expect(openUrl(url, fakeEnv("/r", "linux"), runner)).rejects.toMatchObject({ code: "panel.url_rejected" });
      expect(() => openPanelFile("http://evil.example/login?code=x", fakeEnv("/r", "linux"), runner, run)).toThrow();
    } finally {
      rmSync(run, { recursive: true, force: true });
    }
  });
});
