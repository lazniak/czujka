import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createUi, contentTypeFor, etagFor, safeSegments } from "../../src/ui/index.ts";
import { collect } from "../../scripts/embed-ui.ts";

const ETAG = /^"[0-9a-f]{32}"$/;

describe("asset(): MIME and ETag", () => {
  const ui = createUi({ mode: "disk" });

  test.each([
    ["/", "text/html; charset=utf-8"],
    ["/index.html", "text/html; charset=utf-8"],
    ["/css/app.css", "text/css; charset=utf-8"],
    ["/css/hexart.css", "text/css; charset=utf-8"],
    ["/js/app.js", "text/javascript; charset=utf-8"],
    ["/i18n/pl.js", "text/javascript; charset=utf-8"],
    ["/manifest.webmanifest", "application/manifest+json; charset=utf-8"],
    ["/img/ui.svg", "image/svg+xml"],
    ["/fonts/outfit-latin-wght-normal.woff2", "font/woff2"],
    ["/fonts/licenses/OFL-Outfit.txt", "text/plain; charset=utf-8"],
  ])("%s -> %s", (path, type) => {
    const a = ui.asset(path);
    expect(a).not.toBeNull();
    expect(a!.contentType).toBe(type);
    expect(a!.etag).toMatch(ETAG);
    expect(a!.body.byteLength).toBeGreaterThan(0);
  });

  test("ETag is a content hash: stable, different per file", () => {
    const a = ui.asset("/css/app.css")!;
    const b = ui.asset("/css/app.css")!;
    const c = ui.asset("/js/app.js")!;
    expect(a.etag).toBe(b.etag);
    expect(a.etag).not.toBe(c.etag);
    expect(etagFor(a.body)).toBe(a.etag);
  });

  test("unknown extension is octet-stream", () => {
    expect(contentTypeFor("/x.bin")).toBe("application/octet-stream");
    expect(contentTypeFor("/X.SVG")).toBe("image/svg+xml");
  });
});

describe("asset(): traversal and odd paths", () => {
  const ui = createUi({ mode: "disk" });
  test.each([
    "/../package.json",
    "/%2e%2e/package.json",
    "/css/..%2f..%2fpackage.json",
    "/css/%2e%2e/%2e%2e/package.json",
    "/css\\..\\..\\package.json",
    "/css/%5c..%5cpackage.json",
    "/a%00.js",
    "/js/app.js%00.png",
    "/.env",
    "/.git/config",
    "/C:/Windows/win.ini",
    "/index.html::$DATA",
    "/%E0%A4%A",
    "relative/path.js",
    "",
  ])("refuses %p", (p) => {
    expect(ui.asset(p)).toBeNull();
  });

  test("safeSegments splits clean paths and drops the query", () => {
    expect(safeSegments("/css/app.css?v=1")).toEqual(["css", "app.css"]);
    expect(safeSegments("/")).toEqual([]);
    expect(safeSegments("/a/./b")).toBeNull();
  });
});

describe("asset(): routes fall back to index.html", () => {
  const ui = createUi({ mode: "disk" });
  const index = ui.asset("/index.html")!;
  test.each(["/explore", "/projects/prj_sklepweb0001", "/advisory/CVE-2021-44228", "/a/b/c"])("%s -> index.html", (p) => {
    expect(ui.asset(p)?.etag).toBe(index.etag);
  });
  test("missing files with an extension stay missing", () => {
    expect(ui.asset("/nope.js")).toBeNull();
    expect(ui.asset("/css/nope.css")).toBeNull();
  });
});

describe("asset(): /icons/* from assets/icon", () => {
  let dir = "";
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "czujka-icons-"));
    writeFileSync(join(dir, "icon.svg"), '<svg xmlns="http://www.w3.org/2000/svg"/>');
    writeFileSync(join(dir, "icon-32.png"), new Uint8Array([137, 80, 78, 71]));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  test("serves icons with their type", () => {
    const ui = createUi({ mode: "disk", iconDir: dir });
    expect(ui.asset("/icons/icon.svg")?.contentType).toBe("image/svg+xml");
    expect(ui.asset("/icons/icon-32.png")?.contentType).toBe("image/png");
  });
  test("missing icon is null, never index.html", () => {
    const ui = createUi({ mode: "disk", iconDir: dir });
    expect(ui.asset("/icons/icon-512.png")).toBeNull();
    expect(ui.asset("/icons/")).toBeNull();
    expect(ui.asset("/icons/icon")).toBeNull();
    expect(ui.asset("/icons/../index.html")).toBeNull();
  });
});

describe("asset(): embedded bundle", () => {
  const enc = new TextEncoder();
  const ui = createUi({ mode: "embedded", embedded: { "/index.html": enc.encode("<!doctype html>"), "/js/app.js": enc.encode("export {}"), "/icons/icon.svg": enc.encode("<svg/>") } });
  test("serves files and falls back to index.html", () => {
    expect(ui.asset("/js/app.js")?.contentType).toBe("text/javascript; charset=utf-8");
    expect(ui.asset("/explore")?.contentType).toBe("text/html; charset=utf-8");
    expect(ui.asset("/icons/icon.svg")?.contentType).toBe("image/svg+xml");
    expect(ui.asset("/icons/icon-32.png")).toBeNull();
    expect(ui.asset("/../index.html")).toBeNull();
  });
  test("embed-ui collects the panel and the icons", () => {
    const keys = collect().map((f) => f.key);
    expect(keys).toContain("/index.html");
    expect(keys).toContain("/js/app.js");
    expect(keys).toContain("/i18n/en.js");
    expect(keys.every((k) => k.startsWith("/") && !k.includes("\\"))).toBe(true);
  });
});
