// S-16: "nothing about your projects leaves this machine" is enforced here, not only promised. Every way of opening
// a network connection is searched for in the whole of src/; each hit must be on the list below with a reason, and
// every listed exception must target a constant loopback address (or, for the feed downloader, the host allowlist;
// for the self-check, the addresses of this machine's own network interfaces, never another host).

import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = join(import.meta.dir, "..", "..");
const SRC = join(ROOT, "src");
const EXTS = [".ts", ".js", ".mjs", ".cjs", ".ps1", ".html"];

interface Pattern {
  id: string;
  re: RegExp;
}

// A comment line is skipped; everything else (also strings) counts.
const PATTERNS: Pattern[] = [
  // A call, not a typed declaration such as `fetch(url: string)` in an interface.
  { id: "fetch", re: /(?<![.\w$])fetch\s*\((?!\s*\w+\??\s*:)/ },
  { id: "Bun.connect", re: /\bBun\.connect\s*\(/ },
  { id: "Bun.listen", re: /\bBun\.listen\s*\(/ },
  { id: "Bun.serve", re: /\bBun\.serve\s*\(/ },
  { id: "Bun.udpSocket", re: /\bBun\.udpSocket\b/ },
  { id: "node-net-module", re: /(?:from\s+|require\(\s*|import\(\s*)["'](?:node:)?(?:net|http|https|http2|dgram|tls)["']/ },
  { id: "WebSocket", re: /\bWebSocket\b/ },
  { id: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
  { id: "EventSource", re: /\bnew\s+(?:EventSource|ES)\s*\(/ },
  { id: "sendBeacon", re: /\bsendBeacon\b/ },
  { id: "Invoke-WebRequest", re: /\bInvoke-WebRequest\b|\biwr\b/i },
  { id: "Invoke-RestMethod", re: /\bInvoke-RestMethod\b|\birm\b/i },
  { id: "HttpWebRequest", re: /\bHttpWebRequest\b|\bWebClient\b|\bHttpClient\b|Net\.Sockets/ },
  // curl or wget as a program name (a string that is just the program, maybe with a path)
  { id: "curl-wget", re: /["'`](?:[\w:.\\/ -]*[\\/])?(?:curl|wget)(?:\.exe)?["'`]/ },
];

/** file (relative to src, forward slashes) -> pattern ids allowed there, with the reason. */
const ALLOWED: Record<string, { ids: string[]; why: string }> = {
  "feeds/outbound.ts": { ids: ["fetch"], why: "the only path to the internet: public feeds from the host allowlist, logged" },
  "mcp/stdio.ts": { ids: ["fetch"], why: "stdio bridge to our own daemon, http://127.0.0.1:<port>/mcp only" },
  "platform/loopback.ts": { ids: ["node-net-module"], why: "HTTP/1.1 client of the CLI for 127.0.0.1" },
  "selfcheck/checks.ts": {
    ids: ["node-net-module"],
    why: "self-check: connections only to the addresses of this machine's own network interfaces (is the daemon reachable from the LAN?); the packets go to this machine, not to the internet or another host",
  },
  "http/index.ts": { ids: ["Bun.serve"], why: "the daemon itself, bound to 127.0.0.1 only" },
  "platform/windows/tray.ps1": { ids: ["HttpWebRequest"], why: "tray helper, http://127.0.0.1 only, token after proof" },
  "ui/public/js/lib/api.js": { ids: ["fetch"], why: "panel: same-origin /api/v1 only" },
  "ui/public/js/lib/sse.js": { ids: ["EventSource"], why: "panel: same-origin /api/v1/stream only" },
  "ui/public/js/lib/session.js": { ids: ["fetch"], why: "panel: same-origin GET /api/v1/session to check a new session secret before it replaces the old one (N-12)" },
  "ui/dev/mock-server.ts": { ids: ["Bun.serve"], why: "panel development server on 127.0.0.1, not part of the binary" },
  // Detection rules: the words appear in patterns that look for insecure downloads in the user's files; never run.
  "scan/rules/general.ts": { ids: ["Invoke-WebRequest", "Invoke-RestMethod", "curl-wget"], why: "config rules that detect curl -k / iwr -SkipCertificateCheck in scanned files" },
  "scan/rules/text.ts": { ids: ["Invoke-WebRequest", "Invoke-RestMethod"], why: "config rules that detect a download piped into a shell in scanned files" },
};

function files(dir: string): string[] {
  const out: string[] = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...files(p));
    else if (EXTS.some((e) => n.endsWith(e))) out.push(p);
  }
  return out;
}

function isComment(line: string, file: string): boolean {
  const t = line.trim();
  if (t.startsWith("//") || t.startsWith("*") || t.startsWith("/*")) return true;
  return file.endsWith(".ps1") && t.startsWith("#");
}

function hits(): Array<{ file: string; id: string; line: number; text: string }> {
  const out: Array<{ file: string; id: string; line: number; text: string }> = [];
  for (const f of files(SRC)) {
    const rel = relative(SRC, f).replace(/\\/g, "/");
    const lines = readFileSync(f, "utf8").split(/\r?\n/);
    lines.forEach((l, i) => {
      if (isComment(l, f)) return;
      for (const p of PATTERNS) if (p.re.test(l)) out.push({ file: rel, id: p.id, line: i + 1, text: l.trim().slice(0, 160) });
    });
  }
  return out;
}

const src = (rel: string) => readFileSync(join(SRC, rel), "utf8");

describe("S-16: network code only where it is allowed", () => {
  test("every network primitive in src/ is on the list, with a reason", () => {
    const found = hits();
    const unexpected = found.filter((h) => !ALLOWED[h.file]?.ids.includes(h.id));
    expect(unexpected).toEqual([]);
    // The list itself stays honest: every entry is still used.
    for (const [file, a] of Object.entries(ALLOWED)) {
      expect(a.why.length).toBeGreaterThan(10);
      for (const id of a.ids) expect(found.some((h) => h.file === file && h.id === id)).toBe(true);
    }
  });

  test("the scanner finds what it is meant to find (no silent pass)", () => {
    const samples: Array<[string, string]> = [
      ["fetch", 'await fetch("https://example.com")'],
      ["node-net-module", 'import { request } from "node:https";'],
      ["node-net-module", 'const net = require("net")'],
      ["Bun.connect", "Bun.connect({ hostname: h })"],
      ["Invoke-WebRequest", "Invoke-WebRequest -Uri $u"],
      ["curl-wget", 'runner.run("curl", ["-s", url])'],
      ["curl-wget", 'spawn("/usr/bin/wget", [u])'],
      ["WebSocket", "new WebSocket(u)"],
    ];
    for (const [id, s] of samples) expect(PATTERNS.find((p) => p.id === id)!.re.test(s)).toBe(true);
    // Not network: method calls on our own objects, feed names, rule links.
    for (const s of ['r.outbound.fetch(url, o)', '"osv-curl"', '"https://curl.se/docs/manpage.html#-k"']) {
      expect(PATTERNS.filter((p) => p.re.test(s)).map((p) => p.id)).toEqual([]);
    }
  });
});

describe("S-16: every exception targets a constant loopback address", () => {
  test("stdio bridge refuses any URL but http://127.0.0.1:<port>/mcp", () => {
    const s = src("mcp/stdio.ts");
    expect(s).toMatch(/u\.hostname !== BIND_HOST/);
    expect(s).toMatch(/u\.pathname !== "\/mcp"/);
    expect(s).toContain('redirect: "error"');
    expect(src("core/config.ts")).toMatch(/export const BIND_HOST = "127\.0\.0\.1"/);
  });

  test("loopback client connects only to 127.0.0.1 or ::1 unless a self-check asks for a local address", () => {
    const s = src("platform/loopback.ts");
    expect(s).toContain('const LOOPBACK = new Set(["127.0.0.1", "::1"]);');
    expect(s).toMatch(/if \(!req\.allowAnyLocalAddress && !LOOPBACK\.has\(address\)\)/);
    // Only the self-check may ask for another local address.
    for (const f of files(SRC)) {
      const rel = relative(SRC, f).replace(/\\/g, "/");
      if (rel.startsWith("selfcheck/") || rel === "platform/loopback.ts") continue;
      expect(`${rel}: ${readFileSync(f, "utf8").includes("allowAnyLocalAddress")}`).toBe(`${rel}: false`);
    }
  });

  test("self-check connects only to the addresses of this machine's own network interfaces", () => {
    const s = src("selfcheck/checks.ts");
    expect(s).toContain("networkInterfaces()");
    expect(s).toMatch(/if \(host !== "127\.0\.0\.1"\) return fail/);
  });

  test("the daemon binds 127.0.0.1 and refuses anything else", () => {
    const s = src("http/index.ts");
    expect(s).toContain("daemon.bind_refused");
    expect(src("daemon.ts")).toMatch(/if \(bound !== BIND_HOST\)/);
  });

  test("tray script talks to http://127.0.0.1 only", () => {
    const s = src("platform/windows/tray.ps1");
    const creates = s.match(/HttpWebRequest\]::Create\(([^)]*)\)/g) ?? [];
    expect(creates.length).toBeGreaterThan(0);
    for (const c of creates) expect(c).toContain("'http://127.0.0.1:'");
    expect(s).toContain("$req.Proxy = $null");
  });

  test("panel scripts use their own origin only", () => {
    const api = src("ui/public/js/lib/api.js");
    for (const m of api.match(/(?<![.\w$])fetch\s*\(([^,)]*)/g) ?? []) expect(m).toMatch(/fetch\s*\(\s*"\/api\/v1"/);
    const session = src("ui/public/js/lib/session.js");
    for (const m of session.match(/(?<![.\w$])fetch\s*\(([^,)]*)/g) ?? []) expect(m).toMatch(/fetch\s*\(\s*"\/api\/v1\//);
    const sse = src("ui/public/js/lib/sse.js");
    for (const m of sse.match(/new\s+ES\s*\(([^)]*)\)/g) ?? []) expect(m).toMatch(/new\s+ES\s*\(\s*"\/api\/v1\/stream/);
    expect(src("ui/dev/mock-server.ts")).toMatch(/Bun\.serve\(\{ hostname: "127\.0\.0\.1"/);
  });

  test("the feed downloader goes through the host allowlist", () => {
    const s = src("feeds/outbound.ts");
    expect(s).toMatch(/allowedHosts/);
    expect(s).toMatch(/https:/);
  });
});
