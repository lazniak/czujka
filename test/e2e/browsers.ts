// Minimal browser drivers for the end-to-end tests, with no npm dependency (zero-runtime-dependency policy).
//   Chrome and Edge (both Chromium): Chrome DevTools Protocol over one WebSocket, port taken from DevToolsActivePort.
//   Firefox: WebDriver BiDi (`--remote-debugging-port`), the same Page interface.
// Browsers always run headless, in a throw-away profile: no window ever appears on the user's screen.
// Development tool only: it talks to 127.0.0.1 and starts only the browsers it finds in the standard install paths.

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export type BrowserName = "chrome" | "edge" | "firefox";

export interface ConsoleEntry {
  level: string;
  source: string;
  text: string;
}

export interface NetEntry {
  url: string;
  status: number;
  method: string;
  mime: string;
  /** Set when the request failed before a response (blocked by CSP, refused connection, ...). */
  failed?: string;
}

export interface Page {
  readonly console: ConsoleEntry[];
  readonly net: NetEntry[];
  goto(url: string): Promise<void>;
  /** Evaluates an expression in the page (awaited) and returns its JSON-serialisable value. */
  eval<T = unknown>(expression: string): Promise<T>;
  /** Polls an expression until it is truthy; throws with `what` on timeout. */
  waitFor(expression: string, what: string, timeoutMs?: number): Promise<void>;
  close(): Promise<void>;
}

export interface Browser {
  readonly name: BrowserName;
  readonly version: string;
  newPage(): Promise<Page>;
  close(): Promise<void>;
}

const pf = process.env.ProgramFiles ?? "C:\\Program Files";
const pf86 = process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)";
const local = process.env.LOCALAPPDATA ?? "";

const CANDIDATES: Record<BrowserName, string[]> = {
  chrome: [process.env.CZUJKA_E2E_CHROME ?? "", join(pf, "Google", "Chrome", "Application", "chrome.exe"), join(pf86, "Google", "Chrome", "Application", "chrome.exe"), join(local, "Google", "Chrome", "Application", "chrome.exe"), "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
  edge: [process.env.CZUJKA_E2E_EDGE ?? "", join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"), join(pf, "Microsoft", "Edge", "Application", "msedge.exe"), "/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
  firefox: [process.env.CZUJKA_E2E_FIREFOX ?? "", join(pf, "Mozilla Firefox", "firefox.exe"), join(pf86, "Mozilla Firefox", "firefox.exe"), join(local, "Mozilla Firefox", "firefox.exe"), "/usr/bin/firefox", "/Applications/Firefox.app/Contents/MacOS/firefox"],
};

/** Path of an installed browser, or null. */
export function findBrowser(name: BrowserName): string | null {
  return CANDIDATES[name].find((p) => p && existsSync(p)) ?? null;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function killTree(child: ChildProcess): void {
  if (!child.pid) return;
  if (process.platform === "win32") spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
  else child.kill("SIGKILL");
}

async function rmRetry(dir: string): Promise<void> {
  for (let i = 0; i < 20; i++) {
    try {
      rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      await sleep(250); // the browser still holds a file
    }
  }
}

function pickText(v: unknown): string {
  if (v === null || v === undefined) return String(v);
  if (typeof v === "string") return v;
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

// ---------------------------------------------------------------- shared page logic

abstract class BasePage implements Page {
  readonly console: ConsoleEntry[] = [];
  readonly net: NetEntry[] = [];
  abstract goto(url: string): Promise<void>;
  abstract close(): Promise<void>;
  protected abstract evalRaw(expression: string): Promise<string>;

  async eval<T = unknown>(expression: string): Promise<T> {
    // Always returns JSON text, so both protocols hand back the same shape.
    const wrapped = `(async () => { return (${expression}); })().then((v) => JSON.stringify(v === undefined ? null : v))`;
    return JSON.parse(await this.evalRaw(wrapped)) as T;
  }

  async waitFor(expression: string, what: string, timeoutMs = 15_000): Promise<void> {
    const end = Date.now() + timeoutMs;
    let last = "";
    while (Date.now() < end) {
      try {
        if (await this.eval<boolean>(`!!(${expression})`)) return;
      } catch (e) {
        last = e instanceof Error ? e.message : String(e); // the page is between documents
      }
      await sleep(100);
    }
    throw new Error(`timed out after ${timeoutMs} ms waiting for: ${what}${last ? ` (last error: ${last})` : ""}`);
  }
}

// ---------------------------------------------------------------- Chromium (Chrome, Edge): DevTools protocol

class Cdp {
  private id = 0;
  private pending = new Map<number, { ok: (v: any) => void; fail: (e: Error) => void }>();
  private listeners: Array<(method: string, params: any, sessionId?: string) => void> = [];

  private constructor(private readonly ws: WebSocket) {
    ws.onmessage = (m) => {
      const d = JSON.parse(String(m.data));
      if (d.id !== undefined && this.pending.has(d.id)) {
        const p = this.pending.get(d.id)!;
        this.pending.delete(d.id);
        if (d.error) p.fail(new Error(`${d.error.message ?? "CDP error"} (${d.error.code})`));
        else p.ok(d.result ?? {});
      } else if (d.method) for (const l of this.listeners) l(d.method, d.params ?? {}, d.sessionId);
    };
    ws.onclose = () => {
      for (const p of this.pending.values()) p.fail(new Error("browser connection closed"));
      this.pending.clear();
    };
  }

  static async connect(url: string): Promise<Cdp> {
    const ws = new WebSocket(url);
    await new Promise<void>((ok, fail) => {
      ws.onopen = () => ok();
      ws.onerror = () => fail(new Error(`cannot connect to ${url}`));
    });
    return new Cdp(ws);
  }

  send<T = any>(method: string, params: object = {}, sessionId?: string): Promise<T> {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    return new Promise<T>((ok, fail) => this.pending.set(id, { ok, fail }));
  }

  on(l: (method: string, params: any, sessionId?: string) => void): void {
    this.listeners.push(l);
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      // already closed
    }
  }
}

class CdpPage extends BasePage {
  private constructor(
    private readonly cdp: Cdp,
    private readonly targetId: string,
    private readonly sessionId: string,
  ) {
    super();
  }

  static async open(cdp: Cdp): Promise<CdpPage> {
    const { targetId } = await cdp.send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    const page = new CdpPage(cdp, targetId, sessionId);
    const pendingUrl = new Map<string, string>();
    const pendingMethod = new Map<string, string>();
    cdp.on((method, p, sid) => {
      if (sid !== sessionId) return;
      if (method === "Runtime.consoleAPICalled") page.console.push({ level: String(p.type), source: "console", text: (p.args ?? []).map((a: any) => pickText(a.value ?? a.description)).join(" ") });
      else if (method === "Runtime.exceptionThrown") page.console.push({ level: "exception", source: "javascript", text: pickText(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text) });
      else if (method === "Log.entryAdded") page.console.push({ level: String(p.entry.level), source: String(p.entry.source), text: `${p.entry.text}${p.entry.url ? ` (${p.entry.url})` : ""}` });
      else if (method === "Network.responseReceived") page.net.push({ url: p.response.url, status: p.response.status, method: pendingMethod.get(p.requestId) ?? "", mime: p.response.mimeType ?? "" });
      else if (method === "Network.loadingFailed") page.net.push({ url: pendingUrl.get(p.requestId) ?? "", status: 0, method: "", mime: "", failed: `${p.errorText}${p.blockedReason ? ` (${p.blockedReason})` : ""}` });
      else if (method === "Network.requestWillBeSent") {
        // A redirect (the 302 of /login) reaches us only as the redirectResponse of the next request.
        if (p.redirectResponse) page.net.push({ url: p.redirectResponse.url, status: p.redirectResponse.status, method: pendingMethod.get(p.requestId) ?? "", mime: "" });
        pendingUrl.set(p.requestId, p.request.url);
        pendingMethod.set(p.requestId, p.request.method);
      }
    });
    for (const d of ["Page", "Runtime", "Log", "Network"]) await cdp.send(`${d}.enable`, {}, sessionId);
    return page;
  }

  async goto(url: string): Promise<void> {
    const r = await this.cdp.send<{ errorText?: string }>("Page.navigate", { url }, this.sessionId);
    if (r.errorText) throw new Error(`navigation to ${url} failed: ${r.errorText}`);
  }

  protected async evalRaw(expression: string): Promise<string> {
    const r = await this.cdp.send<any>("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, this.sessionId);
    if (r.exceptionDetails) throw new Error(pickText(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text));
    return String(r.result.value);
  }

  async close(): Promise<void> {
    await this.cdp.send("Target.closeTarget", { targetId: this.targetId }).catch(() => {});
  }
}

async function launchChromium(name: "chrome" | "edge", exe: string): Promise<Browser> {
  const profile = mkdtempSync(join(tmpdir(), `czujka-e2e-${name}-`));
  const child = spawn(
    exe,
    [
      "--headless=new",
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-sync",
      "--disable-gpu",
      "--mute-audio",
      "--lang=en-US",
      "--window-size=1280,800",
      "about:blank",
    ],
    { stdio: "ignore", windowsHide: true },
  );
  const fail = async (msg: string): Promise<never> => {
    killTree(child);
    await sleep(300);
    await rmRetry(profile);
    throw new Error(msg);
  };
  let wsUrl = "";
  for (let i = 0; i < 150 && !wsUrl; i++) {
    try {
      const [port, path] = readFileSync(join(profile, "DevToolsActivePort"), "utf8").trim().split(/\r?\n/);
      if (port && path) wsUrl = `ws://127.0.0.1:${port}${path}`;
    } catch {
      // not written yet
    }
    if (!wsUrl) await sleep(100);
  }
  if (!wsUrl) return fail(`${name} did not report a DevTools port`);
  let cdp: Cdp;
  try {
    cdp = await Cdp.connect(wsUrl);
  } catch (e) {
    return fail((e as Error).message);
  }
  const version = String((await cdp.send<{ product: string }>("Browser.getVersion")).product);
  return {
    name,
    version,
    newPage: () => CdpPage.open(cdp),
    async close() {
      await cdp.send("Browser.close").catch(() => {});
      cdp.close();
      killTree(child);
      await sleep(300);
      await rmRetry(profile);
    },
  };
}

// ---------------------------------------------------------------- Firefox: WebDriver BiDi

class Bidi {
  private id = 0;
  private pending = new Map<number, { ok: (v: any) => void; fail: (e: Error) => void }>();
  private listeners: Array<(method: string, params: any) => void> = [];

  private constructor(private readonly ws: WebSocket) {
    ws.onmessage = (m) => {
      const d = JSON.parse(String(m.data));
      if (d.type === "event") for (const l of this.listeners) l(d.method, d.params ?? {});
      else if (d.id !== undefined && this.pending.has(d.id)) {
        const p = this.pending.get(d.id)!;
        this.pending.delete(d.id);
        if (d.type === "error") p.fail(new Error(`${d.error}: ${d.message}`));
        else p.ok(d.result ?? {});
      }
    };
    ws.onclose = () => {
      for (const p of this.pending.values()) p.fail(new Error("browser connection closed"));
      this.pending.clear();
    };
  }

  static async connect(url: string): Promise<Bidi> {
    const ws = new WebSocket(url);
    await new Promise<void>((ok, fail) => {
      ws.onopen = () => ok();
      ws.onerror = () => fail(new Error(`cannot connect to ${url}`));
    });
    return new Bidi(ws);
  }

  send<T = any>(method: string, params: object = {}): Promise<T> {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise<T>((ok, fail) => this.pending.set(id, { ok, fail }));
  }

  on(l: (method: string, params: any) => void): void {
    this.listeners.push(l);
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      // already closed
    }
  }
}

class BidiPage extends BasePage {
  private constructor(
    private readonly bidi: Bidi,
    private readonly context: string,
  ) {
    super();
  }

  static async open(bidi: Bidi): Promise<BidiPage> {
    const { context } = await bidi.send<{ context: string }>("browsingContext.create", { type: "tab" });
    const page = new BidiPage(bidi, context);
    bidi.on((method, p) => {
      if (method === "log.entryAdded" && p.source?.context === context) page.console.push({ level: String(p.level), source: String(p.type), text: pickText(p.text) });
      else if (method === "network.responseCompleted" && p.context === context) page.net.push({ url: p.request.url, status: p.response.status, method: p.request.method, mime: p.response.mimeType ?? "" });
      else if (method === "network.fetchError" && p.context === context) page.net.push({ url: p.request.url, status: 0, method: p.request.method, mime: "", failed: pickText(p.errorText) });
    });
    return page;
  }

  async goto(url: string): Promise<void> {
    // wait "none": the navigation chain (meta refresh, redirects) is followed by the callers' waitFor.
    await this.bidi.send("browsingContext.navigate", { context: this.context, url, wait: "none" });
  }

  protected async evalRaw(expression: string): Promise<string> {
    const r = await this.bidi.send<any>("script.evaluate", { expression, target: { context: this.context }, awaitPromise: true, resultOwnership: "none" });
    if (r.type === "exception") throw new Error(pickText(r.exceptionDetails?.text));
    return String(r.result.value);
  }

  async close(): Promise<void> {
    await this.bidi.send("browsingContext.close", { context: this.context }).catch(() => {});
  }
}

async function launchFirefox(exe: string): Promise<Browser> {
  const profile = mkdtempSync(join(tmpdir(), "czujka-e2e-firefox-"));
  const child = spawn(exe, ["--headless", "--no-remote", "--new-instance", "--profile", profile, "--remote-debugging-port", "0", "about:blank"], { stdio: ["ignore", "ignore", "pipe"], windowsHide: true });
  let err = "";
  child.stderr?.on("data", (b) => (err += String(b)));
  const fail = async (msg: string): Promise<never> => {
    killTree(child);
    await sleep(300);
    await rmRetry(profile);
    throw new Error(msg);
  };
  let wsUrl = "";
  for (let i = 0; i < 300 && !wsUrl; i++) {
    const m = /WebDriver BiDi listening on (ws:\/\/[^\s]+)/.exec(err);
    if (m) wsUrl = m[1]!;
    else await sleep(100);
  }
  if (!wsUrl) return fail("firefox did not report a WebDriver BiDi address");
  let bidi: Bidi;
  try {
    bidi = await Bidi.connect(`${wsUrl.replace(/\/$/, "")}/session`);
  } catch (e) {
    return fail((e as Error).message);
  }
  const s = await bidi.send<{ capabilities?: { browserVersion?: string } }>("session.new", { capabilities: {} });
  await bidi.send("session.subscribe", { events: ["log.entryAdded", "network.responseCompleted", "network.fetchError"] });
  return {
    name: "firefox",
    version: `Firefox/${s.capabilities?.browserVersion ?? "?"}`,
    newPage: () => BidiPage.open(bidi),
    async close() {
      await bidi.send("browser.close").catch(() => {});
      bidi.close();
      killTree(child);
      await sleep(300);
      await rmRetry(profile);
    },
  };
}

/** Starts the named browser headless. Throws when it is not installed. */
export async function launchBrowser(name: BrowserName): Promise<Browser> {
  const exe = findBrowser(name);
  if (!exe) throw new Error(`${name} is not installed`);
  return name === "firefox" ? launchFirefox(exe) : launchChromium(name, exe);
}
