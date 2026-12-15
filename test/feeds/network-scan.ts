// Static scan of everything Czujka ships for ways to reach the network (Z2: the only outbound traffic is
// src/feeds/outbound.ts, to the hosts of the registered sources). Used by test/feeds/outbound.test.ts.
//
// What it looks at:
//   TypeScript / JavaScript outside the panel: fetch in every spelling, other network globals, Bun's socket APIs,
//     node:http(s)/net/tls/dgram/dns..., dynamic import() and require() (literal specifiers only), packages (there must
//     be none), child processes, ffi, eval.
//   The panel (src/ui/public): the same, with "same origin only" rules, plus CSS, HTML, SVG and the manifest:
//     no resource of any kind may be loaded from another origin.
//   PowerShell and shell scripts: network cmdlets, System.Net, and URLs that are not the loopback.
// Everything that is allowed is listed in ALLOW with the reason; the test fails when an entry is not needed any more.

import { builtinModules } from "node:module";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { scanSource } from "../../scripts/js-scan.ts";

export interface Violation {
  rule: string;
  /** Path relative to the repository root, with "/". */
  file: string;
  line: number;
  text: string;
}

export interface AllowEntry {
  rule: string;
  file: string;
  reason: string;
}

/** Whether a file is script code for the Bun side ("ts"), for the browser ("panel"), a shell script, or a static panel asset. */
export type FileKind = "ts" | "panel-js" | "script" | "css" | "html" | "svg" | "json";

const BUILTINS = new Set(builtinModules.map((m) => m.replace(/^node:/, "")));
/** Node core modules that open sockets or sockets' relatives. */
const NET_MODULES = new Set(["http", "https", "http2", "net", "tls", "dgram", "dns", "dns/promises", "cluster", "worker_threads", "inspector", "inspector/promises"]);
/** Modules that can load other modules by a computed name, so a ban on specifiers could be walked around. */
const LOADER_MODULES = new Set(["module", "vm", "v8", "repl"]);

const ALLOW_SPAWN = "runs local OS tools only; a spawned program can open sockets, so every file that may spawn is reviewed";

/**
 * Every exception, with the reason. A violation is allowed when rule and file match an entry.
 * Rules: see the checks below.
 */
export const ALLOW: AllowEntry[] = [
  // The one place that talks to the Internet.
  { rule: "fetch", file: "src/feeds/outbound.ts", reason: "the guarded transport: allowlisted hosts, HTTPS only, fixed User-Agent, audit log" },
  { rule: "global-member", file: "src/feeds/outbound.ts", reason: "defaults the transport to globalThis.fetch (tests inject their own)" },
  { rule: "global-object", file: "src/feeds/outbound.ts", reason: "defaults the transport to globalThis.fetch (tests inject their own)" },
  { rule: "fetch", file: "src/core/contracts.ts", reason: "the Outbound interface (a signature, no call)" },
  // Loopback only.
  { rule: "fetch", file: "src/mcp/stdio.ts", reason: "the stdio bridge posts to http://127.0.0.1:<port>/mcp only (checkBridgeUrl, tested in test/mcp/stdio.test.ts)" },
  { rule: "net-module", file: "src/platform/loopback.ts", reason: "tiny HTTP client that refuses every address but the loopback (LoopbackError address)" },
  { rule: "net-module", file: "src/selfcheck/checks.ts", reason: "self-check probes of the daemon's own port, on local addresses" },
  { rule: "bun-api", file: "src/http/index.ts", reason: "the daemon's server: refuses any host but BIND_HOST (daemon.bind_refused)" },
  { rule: "bun-api", file: "src/ui/dev/mock-server.ts", reason: "development mock of the API for the panel, binds 127.0.0.1, not part of the binary" },
  { rule: "fetch", file: "src/ui/dev/mock-server.ts", reason: "defines the mock server's request handler named fetch (Bun.serve shape), calls nothing" },
  // Child processes.
  { rule: "spawn", file: "src/platform/runner.ts", reason: ALLOW_SPAWN },
  { rule: "spawn", file: "src/scan/inventory.ts", reason: ALLOW_SPAWN },
  // Foreign function interface.
  { rule: "ffi", file: "src/core/localpath.ts", reason: "kernel32.dll only: GetDriveTypeW (is this drive a network share?), CreateFileW, GetFinalPathNameByHandleW, GetFileSizeEx, ReadFile, GetFileInformationByHandle and CloseHandle (open a checked local path, check where the handle points and which file it is, read from it; S-13, U-11)" },
  // Threads.
  { rule: "net-global", file: "src/scan/offthread.ts", reason: "new Worker for src/scan/worker.ts only (scans off the main thread, U-22): a fixed URL next to the module or inside the binary's embedded file system, never a computed or remote one" },
  { rule: "ffi", file: "src/http/fsdirs.ts", reason: "kernel32.dll GetLogicalDrives and GetDriveTypeW only (folder picker)" },
  // The panel.
  { rule: "fetch", file: "src/ui/public/js/lib/api.js", reason: "the panel API client: relative /api/v1 URL, same origin" },
  { rule: "fetch", file: "src/ui/public/js/lib/session.js", reason: "the panel login: relative /api/v1/session URL, same origin" },
  { rule: "global-member", file: "src/ui/public/js/lib/sse.js", reason: "EventSource for /api/v1/stream, same origin (the CSP connect-src is 'self'); looked up on globalThis so that tests can inject a fake" },
  // The tray script.
  { rule: "script-net", file: "src/platform/windows/tray.ps1", reason: "System.Net.HttpWebRequest to http://127.0.0.1:<port> only (every URL literal in the file is checked)" },
];

// ---------------------------------------------------------------- walking

const SKIP_DIRS = new Set(["node_modules", ".git", "dist"]);

/** Files the scan covers: src/** (without generated embeds) and the SVG icons in assets/. */
export function shippedFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, under: string) => {
    for (const name of readdirSync(dir)) {
      if (SKIP_DIRS.has(name)) continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p, under);
      else if (kindOf(rel(root, p)) && !/\.generated\.ts$/.test(name)) out.push(p);
    }
  };
  walk(join(root, "src"), "src");
  walk(join(root, "assets"), "assets");
  return out.sort();
}

const rel = (root: string, p: string) => relative(root, p).split(sep).join("/");

export function kindOf(file: string): FileKind | null {
  if (file.startsWith("assets/")) return file.endsWith(".svg") ? "svg" : null;
  if (/\.(ps1|sh|cmd|bat|vbs)$/.test(file)) return "script";
  if (file.startsWith("src/ui/public/")) {
    if (/\.(js|mjs)$/.test(file)) return "panel-js";
    if (file.endsWith(".css")) return "css";
    if (file.endsWith(".html")) return "html";
    if (file.endsWith(".svg")) return "svg";
    if (/\.(webmanifest|json)$/.test(file)) return "json";
    return null; // fonts, images, licence texts
  }
  return /\.(ts|tsx|js|mjs|cjs)$/.test(file) ? "ts" : null;
}

// ---------------------------------------------------------------- scanning

export function scanFile(root: string, path: string): Violation[] {
  const file = rel(root, path);
  const kind = kindOf(file);
  if (!kind) return [];
  return scanText(file, kind, readFileSync(path, "utf8"));
}

export function scanText(file: string, kind: FileKind, src: string): Violation[] {
  switch (kind) {
    case "ts":
    case "panel-js":
      return scanScript(file, kind, src);
    case "css":
      return scanCss(file, src);
    case "html":
      return scanMarkup(file, src);
    case "svg":
      return scanMarkup(file, src);
    case "json":
      return scanJsonUrls(file, src);
    case "script":
      return scanShell(file, src);
  }
}

class Collector {
  readonly list: Violation[] = [];
  constructor(
    private readonly file: string,
    private readonly text: string,
  ) {}
  add(rule: string, index: number, snippet?: string) {
    const line = this.text.slice(0, index).split("\n").length;
    const lineText = this.text.split("\n")[line - 1] ?? "";
    this.list.push({ rule, file: this.file, line, text: (snippet ?? lineText).trim().slice(0, 140) });
  }
}

const NET_GLOBALS = /(?<![.\w$])(XMLHttpRequest|WebSocket|WebSocketStream|WebTransport|EventSource|RTCPeerConnection|SharedWorker)\b|\bnavigator\s*\.\s*sendBeacon\b|(?<![.\w$])(sendBeacon|importScripts)\s*\(/g;
const GLOBAL_ROOTS = "globalThis|global|self|window|parent|top|frames";
const GLOBAL_MEMBER = new RegExp(`\\b(?:${GLOBAL_ROOTS})\\s*\\??\\.\\s*(fetch|XMLHttpRequest|WebSocket|WebSocketStream|WebTransport|EventSource|RTCPeerConnection|SharedWorker|Worker)\\b`, "g");
const BUN_API = /\bBun\s*\??\.\s*(serve|listen|connect|udpSocket|dns|fetch)\b/g;
const BUN_SPAWN = /\bBun\s*\??\.\s*(spawn|spawnSync|\$)(?![\w$])/g;

function scanScript(file: string, kind: "ts" | "panel-js", src: string): Violation[] {
  const { code, bare } = scanSource(src);
  const c = new Collector(file, src);
  const panel = kind === "panel-js";

  // 1. fetch: any bare identifier (a call, an alias, `typeof fetch`, a shorthand), except an object key `fetch: …`.
  for (const m of bare.matchAll(/(?<![.\w$])fetch\b(?!\s*:)/g)) {
    c.add("fetch", m.index!);
    // In the panel a fetch is acceptable only with a same-origin absolute path as its first argument.
    if (panel && !/^fetch\s*\(\s*(["'`])\/(?!\/)/.test(code.slice(m.index!, m.index! + 40))) c.add("fetch-target", m.index!);
  }
  // 2. other network globals
  for (const m of bare.matchAll(NET_GLOBALS)) c.add("net-global", m.index!);
  for (const m of bare.matchAll(/\bnew\s+Worker\b/g)) c.add("net-global", m.index!, "new Worker");
  // 3. reaching them through the global object (alias, member, computed access)
  for (const m of bare.matchAll(GLOBAL_MEMBER)) c.add("global-member", m.index!);
  // the global object in a variable, an argument or a computed access: anything but a plain `globalThis.member`
  for (const m of bare.matchAll(/(?<![.\w$])globalThis\b(?!\s*\??\.\s*[A-Za-z_$])/g)) c.add("global-object", m.index!);
  for (const m of code.matchAll(new RegExp(`(?<![.\\w$])(?:globalThis|global|Bun${panel ? "|window|self" : ""})\\s*\\??\\.?\\s*\\[`, "g"))) c.add("global-computed", m.index!);
  // 4. Bun's own socket and server APIs, child processes
  for (const m of bare.matchAll(BUN_API)) c.add("bun-api", m.index!);
  for (const m of bare.matchAll(BUN_SPAWN)) c.add("spawn", m.index!);
  for (const m of bare.matchAll(/\bprocess\s*\.\s*(binding|dlopen|_linkedBinding)\b/g)) c.add("native-binding", m.index!);
  // 5. code from strings
  for (const m of bare.matchAll(/(?<![.\w$])eval\s*\(|\bnew\s+Function\b|(?<![.\w$])Function\s*\(/g)) c.add("eval", m.index!);

  // 6. modules: static imports, side-effect imports, dynamic import(), require(). Statements are located in the bare
  // view (a string in a string cannot fake one) and the specifier is read from the same offsets of the code view.
  const specs: Array<{ spec: string; index: number }> = [];
  const specAt = (m: RegExpMatchArray, blank: string) => {
    const end = m.index! + m[0].length - 1; // the closing quote
    return code.slice(end - blank.length, end);
  };
  for (const m of bare.matchAll(/\b(import|export)(\s+type\b)?\b([^;"'`]*?)\bfrom\s*(["'])( *)\4/g)) {
    if (m[2]) continue; // `import type` / `export type`: erased at build time
    specs.push({ spec: specAt(m, m[5]!), index: m.index! });
  }
  for (const m of bare.matchAll(/(?<![.\w$])import\s*(["'])( *)\1/g)) specs.push({ spec: specAt(m, m[2]!), index: m.index! });
  const shadowsRequire = /\bfunction\s+require\b|\b(?:const|let|var)\s+require\b/.test(bare); // a local function named require is not CommonJS
  for (const m of bare.matchAll(/(?<![.\w$])(import|require)\s*\(/g)) {
    if (m[1] === "require" && shadowsRequire) continue;
    const rest = code.slice(m.index! + m[0].length);
    const lit = /^\s*(["'])([^"'\n]*)\1\s*[,)]/.exec(rest);
    const rel = /^\s*`(\.\.?\/[^$`]*)/.exec(rest); // import(`./views/${x}.js`): relative, so inside the panel
    if (lit) specs.push({ spec: lit[2]!, index: m.index! });
    else if (rel) specs.push({ spec: rel[1]!, index: m.index! });
    else c.add("dynamic-import", m.index!);
  }
  for (const { spec, index } of specs) {
    const name = spec.replace(/^node:/, "");
    if (spec.startsWith(".") || spec.startsWith("/")) continue;
    if (panel) {
      c.add("foreign-module", index, `import of ${spec} in the panel (only relative imports)`);
    } else if (NET_MODULES.has(name)) c.add("net-module", index, `import of ${spec}`);
    else if (name === "child_process") c.add("spawn", index, `import of ${spec}`);
    else if (LOADER_MODULES.has(name)) c.add("loader-module", index, `import of ${spec}`);
    else if (spec === "bun:ffi") c.add("ffi", index, `import of ${spec}`);
    else if (spec === "bun") c.add("bun-module", index, `value import from "bun" (use Bun.* so that the Bun rules see it)`);
    else if (spec.startsWith("bun:") || BUILTINS.has(name)) continue;
    else c.add("foreign-module", index, `import of ${spec}: Czujka has no runtime dependencies (Z3)`);
  }

  // 7. panel: a resource URL pointing to another origin
  if (panel) {
    const external = String.raw`["'\`]\s*(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//`;
    for (const m of code.matchAll(new RegExp(String.raw`\b(?:src|srcset|poster|action|formaction|data)\b\s*[:=]\s*${external}`, "g"))) c.add("external-resource", m.index!);
    for (const m of code.matchAll(new RegExp(String.raw`setAttribute\(\s*["'](?:src|srcset|poster|action|formaction|data)["']\s*,\s*${external}`, "g"))) c.add("external-resource", m.index!);
  }
  return c.list;
}

// ---------------------------------------------------------------- static panel assets

/** A URL that leaves the origin: another scheme than data:/blob: (blob is same-origin) or a protocol-relative one. */
export function isExternalUrl(raw: string): boolean {
  const v = raw.trim().replace(/^["']|["']$/g, "").trim();
  if (v === "" || v.startsWith("#")) return false;
  if (/^(?:data|blob|about):/i.test(v)) return false;
  return /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|\/\/|\\\\)/.test(v);
}

function scanCss(file: string, text: string): Violation[] {
  const c = new Collector(file, text);
  const src = text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")); // comments
  checkCss(src, c, 0);
  return c.list;
}

function checkCss(css: string, c: Collector, base: number): void {
  for (const m of css.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"'\s][^)]*?))\s*\)/gi)) {
    if (isExternalUrl(m[1] ?? m[2] ?? m[3] ?? "")) c.add("asset-external-url", base + m.index!, m[0].slice(0, 100));
  }
  for (const m of css.matchAll(/@import\s+(?:url\(\s*)?(?:"([^"]*)"|'([^']*)')/gi)) {
    if (isExternalUrl(m[1] ?? m[2] ?? "")) c.add("asset-external-url", base + m.index!, m[0].slice(0, 100));
  }
  // image-set("a.png" 1x), src: "x" inside @font-face written without url(), and legacy IE hooks
  for (const m of css.matchAll(/image-set\(([^)]*)\)/gi)) {
    for (const s of m[1]!.matchAll(/["']([^"']*)["']/g)) if (isExternalUrl(s[1]!)) c.add("asset-external-url", base + m.index!, m[0].slice(0, 100));
  }
  for (const m of css.matchAll(/(?:@namespace|-moz-binding|behavior)\s*:?\s*[^;]*?(?:https?:)?\/\/[^\s;]+/gi)) {
    if (!/^@namespace/i.test(m[0])) c.add("asset-external-url", base + m.index!, m[0].slice(0, 100));
  }
}

const URL_ATTRS = ["src", "href", "action", "formaction", "data", "poster", "srcset", "ping", "manifest", "background", "cite", "longdesc", "profile", "usemap", "codebase", "archive", "xlink:href"];

function scanMarkup(file: string, text: string): Violation[] {
  const c = new Collector(file, text);
  const src = text.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
  for (const tag of src.matchAll(/<([a-zA-Z][\w:-]*)((?:\s+[^<>"'=\s]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"']+))?)*)\s*\/?>/g)) {
    const name = tag[1]!.toLowerCase();
    const attrs = new Map<string, string>();
    for (const a of tag[2]!.matchAll(/([^<>"'=\s]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+)))?/g)) attrs.set(a[1]!.toLowerCase(), a[2] ?? a[3] ?? a[4] ?? "");
    if (name === "base") c.add("asset-external-url", tag.index!, "<base> changes where every relative URL points");
    if (name === "script" && !attrs.has("src") && /\S/.test(src.slice(tag.index! + tag[0].length).split("</script>")[0] ?? "")) c.add("asset-inline-script", tag.index!, "inline <script>");
    for (const attr of URL_ATTRS) {
      const v = attrs.get(attr);
      if (v === undefined) continue;
      const parts = attr === "srcset" ? v.split(",").map((p) => p.trim().split(/\s+/)[0]!) : [v];
      for (const p of parts) if (isExternalUrl(p)) c.add("asset-external-url", tag.index!, `<${name} ${attr}="${p.slice(0, 80)}">`);
    }
    if (name === "meta" && /^refresh$/i.test(attrs.get("http-equiv") ?? "")) {
      const u = /url\s*=\s*['"]?([^'";]+)/i.exec(attrs.get("content") ?? "");
      if (u && isExternalUrl(u[1]!)) c.add("asset-external-url", tag.index!, `<meta refresh ${u[1]!.slice(0, 80)}>`);
    }
    const style = attrs.get("style");
    if (style) checkCss(style, c, tag.index!);
  }
  for (const s of src.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) checkCss(s[1]!.replace(/\/\*[\s\S]*?\*\//g, ""), c, s.index!);
  return c.list;
}

function scanJsonUrls(file: string, text: string): Violation[] {
  const c = new Collector(file, text);
  for (const m of text.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
    if (/^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?\/\//.test(m[1]!) || /^(?:https?|ftp|wss?):/i.test(m[1]!)) c.add("asset-external-url", m.index!);
  }
  return c.list;
}

// ---------------------------------------------------------------- shell scripts

const SHELL_NET = /Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|WebClient|Start-BitsTransfer|bitsadmin|certutil|Test-NetConnection|Resolve-DnsName|nslookup|\bcurl\b|\bwget\b|\bnc\b|\bncat\b|TcpClient|UdpClient|System\.Net\b|Net\.Sockets/gi;

function scanShell(file: string, text: string): Violation[] {
  const c = new Collector(file, text);
  const src = text.replace(/<#[\s\S]*?#>/g, (m) => m.replace(/[^\n]/g, " ")).replace(/^[ \t]*#.*$/gm, (m) => " ".repeat(m.length));
  for (const m of src.matchAll(SHELL_NET)) c.add("script-net", m.index!);
  for (const m of src.matchAll(/\b((?:https?|ftp|wss?):\/\/)([^\s/'"`:)]*)/gi)) {
    if (!["127.0.0.1", "localhost", "[::1]"].includes(m[2]!.toLowerCase())) c.add("script-external-url", m.index!, m[0]);
  }
  return c.list;
}

// ---------------------------------------------------------------- allowlist

export function isAllowed(v: Violation): AllowEntry | undefined {
  return ALLOW.find((a) => a.rule === v.rule && a.file === v.file);
}
