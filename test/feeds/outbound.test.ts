import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { BIND_HOST, USER_AGENT } from "../../src/core/config.ts";
import { CzujkaError } from "../../src/core/types.ts";
import { createOutbound } from "../../src/feeds/outbound.ts";
import { CSP } from "../../src/http/respond.ts";
import { FakeNet, makeCore } from "./helpers.ts";
import { ALLOW, isAllowed, scanFile, scanText, shippedFiles, type FileKind } from "./network-scan.ts";

const hosts: Record<string, string[]> = { a: ["files.example.org", "cdn.example.org"], b: ["other.example.net"] };
let core: ReturnType<typeof makeCore>;
beforeEach(() => {
  core = makeCore();
});
afterEach(() => core.cleanup());

function setup(net = new FakeNet(), extra: Partial<Parameters<typeof createOutbound>[0]> = {}) {
  const ob = createOutbound({ db: core.db, hostsFor: (s) => hosts[s] ?? null, allHosts: () => Object.values(hosts).flat(), transport: net.transport, ...extra });
  return { ob, net };
}

async function errCode(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return e instanceof CzujkaError ? e.code : `other:${(e as Error).message}`;
  }
  return "no-error";
}

const events = () => core.db.query<{ code: string; data: string; level: string }, []>("SELECT code, data, level FROM event WHERE kind = 'outbound' ORDER BY id").all();

test("plain http, foreign host, unknown source, credentials and odd ports are refused without a request", async () => {
  const { ob, net } = setup();
  expect(await errCode(ob.fetch("http://files.example.org/x", { sourceId: "a" }))).toBe("outbound.https_only");
  expect(await errCode(ob.fetch("https://evil.example.com/x", { sourceId: "a" }))).toBe("outbound.host_refused");
  expect(await errCode(ob.fetch("https://other.example.net/x", { sourceId: "a" }))).toBe("outbound.host_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "zzz" }))).toBe("outbound.unknown_source");
  expect(await errCode(ob.fetch("https://u:p@files.example.org/x", { sourceId: "a" }))).toBe("outbound.credentials_in_url");
  expect(await errCode(ob.fetch("https://files.example.org:8443/x", { sourceId: "a" }))).toBe("outbound.port_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "a", method: "POST" as never }))).toBe("outbound.method_refused");
  expect(await errCode(ob.fetch("https://files.example.org/x", { sourceId: "a", headers: { cookie: "s=1" } }))).toBe("outbound.header_refused");
  expect(await errCode(ob.download("ftp://files.example.org/x", join(core.paths.cache, "x"), { sourceId: "a" }))).toBe("outbound.https_only");
  expect(net.calls.length).toBe(0);
  expect(events().filter((e) => e.code === "outbound.refused").length).toBeGreaterThanOrEqual(8);
});

test("fixed User-Agent, no cookies forwarded, every request logged", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/data.json", { body: '{"ok":true}', headers: { "set-cookie": "track=1" } });
  const { ob } = setup(net);
  const res = await ob.fetch("https://files.example.org/data.json", { sourceId: "a", headers: { "If-None-Match": '"x"' } });
  expect(res.status).toBe(200);
  expect(await res.json()).toEqual({ ok: true });
  expect(res.headers.get("set-cookie")).toBeNull();
  expect(net.calls[0]!.headers["user-agent"]).toBe(USER_AGENT);
  expect(net.calls[0]!.headers["if-none-match"]).toBe('"x"');
  expect(net.calls[0]!.headers["cookie"]).toBeUndefined();
  const ev = events();
  expect(ev.length).toBe(1);
  expect(JSON.parse(ev[0]!.data)).toMatchObject({ host: "files.example.org", path: "/data.json", status: 200, bytes: 11, sourceId: "a" });
});

test("redirects: same allowlist followed (relative too), foreign host refused, max 3 hops", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/current", () => new Response(null, { status: 302, headers: { location: "dated-2026.csv" } }));
  net.set("https://files.example.org/dated-2026.csv", { body: "a,b" });
  net.set("https://files.example.org/away", () => new Response(null, { status: 301, headers: { location: "https://other.example.net/x" } }));
  net.set("https://files.example.org/r0", () => new Response(null, { status: 302, headers: { location: "/r1" } }));
  net.set("https://files.example.org/r1", () => new Response(null, { status: 302, headers: { location: "/r2" } }));
  net.set("https://files.example.org/r2", () => new Response(null, { status: 302, headers: { location: "/r3" } }));
  net.set("https://files.example.org/r3", () => new Response(null, { status: 302, headers: { location: "/r4" } }));
  net.set("https://files.example.org/r4", { body: "end" });
  net.set("https://files.example.org/tohttp", () => new Response(null, { status: 302, headers: { location: "http://files.example.org/x" } }));
  const { ob } = setup(net);
  const ok = await ob.fetch("https://files.example.org/current", { sourceId: "a" });
  expect(await ok.text()).toBe("a,b");
  expect(await errCode(ob.fetch("https://files.example.org/away", { sourceId: "a" }))).toBe("outbound.redirect_refused");
  expect(net.calls.some((c) => c.url.startsWith("https://other.example.net"))).toBe(false);
  expect(await errCode(ob.fetch("https://files.example.org/r0", { sourceId: "a" }))).toBe("outbound.too_many_redirects");
  expect(await errCode(ob.fetch("https://files.example.org/tohttp", { sourceId: "a" }))).toBe("outbound.redirect_refused");
});

test("size cap is enforced on the stream, also without Content-Length", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/big", () => {
    const stream = new ReadableStream({
      pull(c) {
        c.enqueue(new Uint8Array(1000));
      },
    });
    return new Response(stream, { status: 200 });
  });
  const { ob } = setup(net);
  expect(await errCode(ob.fetch("https://files.example.org/big", { sourceId: "a", maxBytes: 5000 }))).toBe("outbound.too_large");
  expect(await errCode(ob.download("https://files.example.org/big", join(core.paths.cache, "big.zip"), { sourceId: "a", maxBytes: 5000 }))).toBe("outbound.too_large");
  expect(readdirSync(core.paths.cache).length).toBe(0); // no temp file left behind
});

test("download writes atomically, returns SHA-256, ETag and handles 304", async () => {
  const net = new FakeNet();
  net.set("https://cdn.example.org/all.zip", { body: "payload-bytes", etag: '"v1"', lastModified: "Wed, 02 Dec 2026 02:48:23 GMT" });
  const { ob } = setup(net);
  const dest = join(core.paths.cache, "all.zip");
  const r = await ob.download("https://cdn.example.org/all.zip", dest, { sourceId: "a" });
  expect(r.status).toBe(200);
  expect(r.bytes).toBe(13);
  expect(r.sha256).toBe(new Bun.CryptoHasher("sha256").update("payload-bytes").digest("hex"));
  expect(r.etag).toBe('"v1"');
  expect(readFileSync(dest, "utf8")).toBe("payload-bytes");
  expect(readdirSync(core.paths.cache)).toEqual(["all.zip"]);
  const again = await ob.download("https://cdn.example.org/all.zip", dest, { sourceId: "a", headers: { "if-none-match": '"v1"' } });
  expect(again.status).toBe(304);
  expect(again.bytes).toBe(0);
  net.set("https://cdn.example.org/missing", { status: 500, body: "x" });
  expect(await errCode(ob.download("https://cdn.example.org/missing", join(core.paths.cache, "m.zip"), { sourceId: "a" }))).toBe("outbound.http_status");
  expect(existsSync(join(core.paths.cache, "m.zip"))).toBe(false);
});

test("timeouts and network errors become codes", async () => {
  const net = new FakeNet();
  net.set("https://files.example.org/slow", () => new Response(new ReadableStream({ start() {} }), { status: 200 }));
  net.set("https://files.example.org/fail", () => {
    throw new TypeError("connection reset");
  });
  const { ob } = setup(net, { idleTimeoutMs: 50 });
  expect(await errCode(ob.fetch("https://files.example.org/slow", { sourceId: "a" }))).toBe("outbound.timeout");
  expect(await errCode(ob.fetch("https://files.example.org/fail", { sourceId: "a" }))).toBe("outbound.network");
  const ac = new AbortController();
  ac.abort();
  expect(await errCode(ob.fetch("https://files.example.org/slow", { sourceId: "a", signal: ac.signal }))).toMatch(/outbound\.(aborted|network)/);
});

test("allowedHosts lists the union", () => {
  const { ob } = setup();
  expect(ob.allowedHosts()).toEqual(["cdn.example.org", "files.example.org", "other.example.net"]);
});

// ---------------------------------------------------------------- Z2: nothing else reaches the network
// The scanner is test/feeds/network-scan.ts. The first tests prove that it sees each way around outbound.ts,
// the last ones run it over everything Czujka ships (src/** and the icons in assets/).

const ROOT = join(import.meta.dir, "../..");
const rulesOf = (file: string, kind: FileKind, src: string) => [...new Set(scanText(file, kind, src).map((v) => v.rule))].sort();

describe("the network scan sees every way around outbound.ts", () => {
  const cases: Array<[string, string, string[]]> = [
    ["a plain fetch call", 'const r = await fetch("https://x.example/a");', ["fetch"]],
    ["globalThis.fetch", 'const r = await globalThis.fetch("https://x.example/a");', ["global-member"]],
    ["an alias of fetch", "const f = fetch; f(u);", ["fetch"]],
    ["fetch taken from the global object", "const { fetch: f } = globalThis; f(u);", ["global-object"]],
    ["the global object in a variable", "const g = globalThis; g.fetch(u);", ["global-object"]],
    ["computed access to the global object", 'const n = "fe" + "tch"; return globalThis[n](u);', ["global-computed", "global-object"]],
    ["Bun.fetch", 'await Bun.fetch("https://x.example/a");', ["bun-api"]],
    ["Bun.connect, Bun.listen, Bun.udpSocket, Bun.dns", "Bun.connect(o); Bun.listen(o); Bun.udpSocket(o); Bun.dns.lookup(h);", ["bun-api"]],
    ["Bun.serve", "Bun.serve({ port: 1, fetch: handle });", ["bun-api"]],
    ["Bun.spawn and Bun.$ (curl in a child process)", 'Bun.spawn(["curl", u]); await Bun.$`curl ${u}`;', ["spawn"]],
    ["node:dns", 'import { lookup } from "node:dns";', ["net-module"]],
    ["dns without the node: prefix", 'import dns from "dns/promises";', ["net-module"]],
    ["node:http and node:https", 'import http from "node:http";\nimport { request } from "https";', ["net-module"]],
    ["node:net, node:tls, node:dgram, node:http2", 'import "node:net";\nimport * as t from "node:tls";\nexport { createSocket } from "dgram";\nimport h2 from "node:http2";', ["net-module"]],
    ["require of a network module", 'const http = require("node:http");', ["net-module"]],
    ["dynamic import of a network module", 'const { request } = await import("node:https");', ["net-module"]],
    ["dynamic import with a computed specifier", "const m = await import(name);", ["dynamic-import"]],
    ["dynamic import of a data: URL", 'await import("data:text/javascript,fetch(1)");', ["foreign-module"]],
    ["require with a computed specifier", "const m = require(name);", ["dynamic-import"]],
    ["createRequire / node:module / node:vm as a way to load by a computed name", 'import { createRequire } from "node:module";\nimport vm from "node:vm";', ["loader-module"]],
    ["a package (Czujka has none)", 'import got from "got";\nimport WebSocket2 from "ws";', ["foreign-module"]],
    ["a value import from bun", 'import { serve } from "bun";', ["bun-module"]],
    ["child_process", 'import { spawn } from "node:child_process";', ["spawn"]],
    ["bun:ffi", 'import { dlopen } from "bun:ffi";', ["ffi"]],
    ["XMLHttpRequest, WebSocket, EventSource, WebTransport, sendBeacon", "new XMLHttpRequest(); new WebSocket(u); new EventSource(u); new WebTransport(u); navigator.sendBeacon(u, d);", ["net-global"]],
    ["Worker, importScripts", 'new Worker("w.js"); importScripts("x.js");', ["net-global"]],
    ["eval and new Function", 'eval("fetch(1)"); new Function("return fetch")();', ["eval"]],
    ["fetch inside a template literal expression", "const s = `x ${await fetch(u)}`;", ["fetch"]],
    ["process.binding", 'process.binding("tcp_wrap");', ["native-binding"]],
  ];
  for (const [name, src, rules] of cases) {
    test(name, () => {
      expect(rulesOf("src/x.ts", "ts", src)).toEqual(rules);
    });
  }

  test("what is only text does not count: comments, strings, object keys, type-only imports, a member named fetch", () => {
    const quiet = [
      "// fetch(url) and import http from \"node:http\" in a comment",
      "/* globalThis.fetch(x); new WebSocket(u); */",
      'const doc = "fetch(url) globalThis.fetch import http from \\"node:http\\"";',
      "const tpl = `fetch(url) ${a} new WebSocket(u)`;",
      "const o = { fetch: handler, port: 1 };",
      'const h = req.headers.get("sec-fetch-site");',
      "outbound.fetch(url, { sourceId });",
      'import type { Server } from "bun";',
      'export type { X } from "node:net";',
      'import { join } from "node:path";\nimport { Database } from "bun:sqlite";\nimport { a } from "./a.ts";\nconst m = await import("../b.ts");',
      "const re = /fetch\\(/g;",
    ].join("\n");
    expect(scanText("src/x.ts", "ts", quiet)).toEqual([]);
  });

  test("a local function named require is not CommonJS", () => {
    expect(scanText("src/x.ts", "ts", "function require(id: number) { return id; }\nrequire(3);")).toEqual([]);
  });

  test("panel scripts: a fetch only to a same-origin path, no foreign modules, no resource from another origin", () => {
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'await fetch("/api/v1/x");')).toEqual(["fetch"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", "await fetch(`/api/v1${p}`);")).toEqual(["fetch"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'await fetch("https://evil.example/x");')).toEqual(["fetch", "fetch-target"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'await fetch("//evil.example/x");')).toEqual(["fetch", "fetch-target"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", "await fetch(u);")).toEqual(["fetch", "fetch-target"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'import { h } from "../lib/dom.js";\nconst m = await import(`./views/${v}.js`);')).toEqual([]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'import x from "https://cdn.example/x.js";')).toEqual(["foreign-module"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'import { x } from "node:fs";')).toEqual(["foreign-module"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'await import("https://cdn.example/x.js");')).toEqual(["foreign-module"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'h("img", { src: "https://track.example/p.gif" });')).toEqual(["external-resource"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'img.setAttribute("src", "//track.example/p.gif");')).toEqual(["external-resource"]);
    expect(rulesOf("src/ui/public/js/a.js", "panel-js", 'h("a", { href: "https://github.com/advisories/GHSA-1", text: t("a.b") });')).toEqual([]); // a link the user clicks is not a load
  });

  test("CSS: url(), @import, image-set and style attributes may not leave the origin; data: URIs and comments are fine", () => {
    const css = (s: string) => rulesOf("src/ui/public/css/x.css", "css", s);
    expect(css('@font-face { src: url("https://fonts.example/a.woff2"); }')).toEqual(["asset-external-url"]);
    expect(css("body { background: url(http://t.example/p.gif); }")).toEqual(["asset-external-url"]);
    expect(css("body { background: url( //t.example/p.gif ); }")).toEqual(["asset-external-url"]);
    expect(css('@import "https://fonts.example/css";')).toEqual(["asset-external-url"]);
    expect(css("@import url(https://fonts.example/css);")).toEqual(["asset-external-url"]);
    expect(css('a { background: image-set("https://t.example/a.png" 1x); }')).toEqual(["asset-external-url"]);
    expect(css('a { background: url("../img/a.svg"), url(/fonts/a.woff2), url(#frag); }')).toEqual([]);
    expect(css("a { background: url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'%3E%3C/svg%3E\"); }")).toEqual([]);
    expect(css("/* url(https://commented.example/a.png) */ a { color: red; }")).toEqual([]);
  });

  test("HTML and SVG: no external script, stylesheet, image, frame, form target, base, refresh or srcset", () => {
    const html = (s: string) => rulesOf("src/ui/public/index.html", "html", s);
    expect(html('<script src="https://cdn.example/x.js"></script>')).toEqual(["asset-external-url"]);
    expect(html('<script type="module" src="//cdn.example/x.js"></script>')).toEqual(["asset-external-url"]);
    expect(html('<link rel="stylesheet" href="https://fonts.example/c.css">')).toEqual(["asset-external-url"]);
    expect(html('<link rel=preload href=http://x.example/f.woff2 as=font>')).toEqual(["asset-external-url"]);
    expect(html('<img src="http://t.example/p.gif" alt="">')).toEqual(["asset-external-url"]);
    expect(html('<img srcset="/a.png 1x, https://t.example/b.png 2x" alt="">')).toEqual(["asset-external-url"]);
    expect(html('<iframe src="https://x.example/"></iframe>')).toEqual(["asset-external-url"]);
    expect(html('<form action="https://x.example/post"></form>')).toEqual(["asset-external-url"]);
    expect(html('<base href="/">')).toEqual(["asset-external-url"]);
    expect(html('<meta http-equiv="refresh" content="0; url=https://x.example/">')).toEqual(["asset-external-url"]);
    expect(html('<div style="background:url(https://t.example/p.gif)"></div>')).toEqual(["asset-external-url"]);
    expect(html("<style>a { background: url(https://t.example/p.gif) }</style>")).toEqual(["asset-external-url"]);
    expect(html("<script>fetch(1)</script>")).toEqual(["asset-inline-script"]);
    expect(html('<link rel="icon" href="/icons/icon.svg">\n<script type="module" src="/js/app.js"></script>\n<a href="#main">Skip</a>\n<!-- <script src="https://x.example/c.js"></script> -->')).toEqual([]);
    const svg = (s: string) => rulesOf("assets/icon/icon.svg", "svg", s);
    expect(svg('<svg xmlns="http://www.w3.org/2000/svg"><image href="https://t.example/p.png"/></svg>')).toEqual(["asset-external-url"]);
    expect(svg('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="//t.example/s.svg#a"/></svg>')).toEqual(["asset-external-url"]);
    expect(svg('<svg xmlns="http://www.w3.org/2000/svg"><use href="#a"/></svg>')).toEqual([]);
  });

  test("manifest: no URL outside the origin", () => {
    expect(rulesOf("src/ui/public/manifest.webmanifest", "json", '{ "start_url": "https://x.example/", "icons": [{ "src": "/icons/a.png" }] }')).toEqual(["asset-external-url"]);
    expect(rulesOf("src/ui/public/manifest.webmanifest", "json", '{ "start_url": "/", "scope": "/", "icons": [{ "src": "/icons/a.png" }] }')).toEqual([]);
  });

  test("PowerShell and shell scripts: no network cmdlets or tools, URLs only to the loopback", () => {
    const sh = (s: string) => rulesOf("src/platform/windows/x.ps1", "script", s);
    expect(sh("Invoke-WebRequest https://x.example/a")).toEqual(["script-external-url", "script-net"]);
    expect(sh("(New-Object Net.WebClient).DownloadString('http://127.0.0.1/a')")).toEqual(["script-net"]);
    expect(sh("curl -s http://localhost:47817/a")).toEqual(["script-net"]);
    expect(sh("Start-BitsTransfer -Source x")).toEqual(["script-net"]);
    expect(sh("$r = [System.Net.HttpWebRequest]::Create('https://x.example/')")).toEqual(["script-external-url", "script-net"]);
    expect(sh("$r = [System.Net.HttpWebRequest]::Create('http://127.0.0.1:' + $Port)")).toEqual(["script-net"]);
    expect(sh("# Invoke-WebRequest https://x.example/ in a comment\n<# curl https://x.example #>\nWrite-Host 'ok'")).toEqual([]);
  });
});

describe("what Czujka ships", () => {
  const files = shippedFiles(ROOT);
  const violations = files.flatMap((f) => scanFile(ROOT, f));

  test("the scan covers the whole source tree", () => {
    const rels = files.map((f) => relative(ROOT, f).split(sep).join("/"));
    expect(rels).toContain("src/feeds/outbound.ts");
    expect(rels).toContain("src/mcp/stdio.ts");
    expect(rels).toContain("src/ui/public/index.html");
    expect(rels).toContain("src/ui/public/css/hexart.css");
    expect(rels).toContain("src/ui/public/js/lib/api.js");
    expect(rels).toContain("src/ui/public/manifest.webmanifest");
    expect(rels).toContain("src/platform/windows/tray.ps1");
    expect(rels.some((r) => r.startsWith("assets/") && r.endsWith(".svg"))).toBe(true);
    expect(files.length).toBeGreaterThan(150);
  });

  test("only the listed places reach the network, call fetch, spawn processes or load foreign code", () => {
    const stray = violations.filter((v) => !isAllowed(v));
    expect(stray.map((v) => `${v.file}:${v.line} [${v.rule}] ${v.text}`)).toEqual([]);
  });

  test("every exception is still needed and has a reason (no stale entries)", () => {
    for (const a of ALLOW) {
      expect(a.reason.length, `${a.file} ${a.rule}`).toBeGreaterThan(20);
      expect(
        violations.some((v) => v.rule === a.rule && v.file === a.file),
        `${a.file} [${a.rule}] is allowed but nothing there needs it any more`,
      ).toBe(true);
    }
  });

  test("outside src/feeds/outbound.ts, src/mcp/stdio.ts and the panel there is no call of fetch at all", () => {
    const fetchers = [...new Set(violations.filter((v) => v.rule === "fetch").map((v) => v.file))];
    expect(fetchers).toEqual(
      [
        "src/core/contracts.ts",
        "src/feeds/outbound.ts",
        "src/mcp/stdio.ts",
        "src/ui/dev/mock-server.ts",
        "src/ui/public/js/lib/api.js",
        "src/ui/public/js/lib/session.js",
      ].sort(),
    );
  });

  test("the loopback-only code stays loopback-only", () => {
    const stdio = readFileSync(join(ROOT, "src/mcp/stdio.ts"), "utf8");
    expect(stdio).toContain("checkBridgeUrl(");
    expect(stdio).toMatch(/redirect:\s*"error"/);
    const loop = readFileSync(join(ROOT, "src/platform/loopback.ts"), "utf8");
    expect(loop).toContain('new Set(["127.0.0.1", "::1"])');
    const http = readFileSync(join(ROOT, "src/http/index.ts"), "utf8");
    expect(http).toContain("if (host !== BIND_HOST) throw");
    expect(BIND_HOST).toBe("127.0.0.1");
    for (const f of ["src/core/localpath.ts", "src/http/fsdirs.ts"]) {
      const libs = [...readFileSync(join(ROOT, f), "utf8").matchAll(/dlopen\(\s*"([^"]+)"/g)].map((m) => m[1]);
      expect(libs, f).toEqual(["kernel32.dll"]);
    }
  });

  test("the panel's Content-Security-Policy names no origin but its own", () => {
    expect(CSP).not.toMatch(/https?:|wss?:|\*/);
    expect(CSP).toContain("default-src 'none'");
    expect(CSP).toContain("connect-src 'self'");
    expect(CSP).toContain("form-action 'none'");
    expect(CSP).toContain("base-uri 'none'");
  });
});

