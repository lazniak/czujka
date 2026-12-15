// README screenshots of the panel, taken from the dev server with sample data (never a real machine).
//   bun src/ui/dev/mock-server.ts            (first terminal)
//   bun scripts/docs-screenshots.ts          (second terminal; writes docs/img/*.webp)
// Uses headless Chrome over the DevTools protocol on 127.0.0.1:9337. CHROME overrides the browser path.
// Development tool only: it is not part of the program and talks only to 127.0.0.1.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const outDir = process.argv[2] ?? join(import.meta.dir, "..", "docs", "img");
mkdirSync(outDir, { recursive: true });
const plan: Array<{ name: string; hash?: string; w?: number; h?: number; eval?: string; wait?: number; full?: boolean; mobile?: boolean; theme?: string; sel?: string; pad?: number }> = [
 {
  "name": "panel-start-simple",
  "hash": "#/",
  "eval": "[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Simple')?.click(), 'ok'"
 },
 {
  "name": "finding-card",
  "hash": "#/projects/prj_platnosc002",
  "sel": "main article"
 },
 {
  "name": "panel-project",
  "hash": "#/projects/prj_sklepweb0001"
 },
 {
  "name": "panel-this-computer",
  "hash": "#/projects/prj_system00005"
 },
 {
  "name": "panel-start-specialist",
  "hash": "#/",
  "eval": "[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Specialist')?.click(), 'ok'"
 },
 {
  "name": "panel-advisory",
  "hash": "#/advisory/CVE-2021-44228"
 },
 {
  "name": "panel-agents",
  "hash": "#/agents"
 },
 {
  "name": "panel-sources",
  "hash": "#/sources"
 },
 {
  "name": "panel-selfcheck",
  "hash": "#/selfcheck"
 },
 {
  "name": "panel-light",
  "hash": "#/",
  "eval": "document.documentElement.setAttribute('data-theme','light'), 'ok'",
  "theme": "light"
 },
 {
  "name": "panel-mobile",
  "hash": "#/",
  "w": 390,
  "h": 844,
  "mobile": true,
  "eval": "document.documentElement.setAttribute('data-theme','dark'), 'ok'"
 }
];

const port = 9337;
let chrome: any = null;
try { await fetch(`http://127.0.0.1:${port}/json/version`); } catch { chrome = Bun.spawn([
  process.env.CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "--headless=new", `--remote-debugging-port=${port}`, "--lang=en-US", "--accept-lang=en-US,en",
  `--user-data-dir=${join(tmpdir(), "czujka-docs-chrome")}`, "--no-first-run", "--hide-scrollbars", "--window-size=1440,900", "about:blank",
], { stdout: "ignore", stderr: "ignore" }); }

async function sleep(ms: number) { await new Promise((r) => setTimeout(r, ms)); }
let ws = "";
for (let i = 0; i < 100 && !ws; i++) {
  try { const list = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()) as any[]; ws = list.find((t: any) => t.type === "page")?.webSocketDebuggerUrl ?? ""; } catch {}
  if (!ws) await sleep(200);
}
const sock = new WebSocket(ws);
await new Promise((r) => (sock.onopen = r));
let id = 0; const pending = new Map<number, (v: any) => void>();
sock.onmessage = (m) => { const d = JSON.parse(String(m.data)); if (d.id && pending.has(d.id)) { pending.get(d.id)!(d); pending.delete(d.id); } };
function send(method: string, params: any = {}): Promise<any> { const i = ++id; sock.send(JSON.stringify({ id: i, method, params })); return new Promise((r) => pending.set(i, r)); }
async function evaluate(expr: string) { const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true }); return r.result?.result?.value; }

await send("Page.enable"); await send("Runtime.enable");
await send("Emulation.setLocaleOverride", { locale: "en-US" });
await send("Page.navigate", { url: "http://127.0.0.1:47651/login?code=dev" });
await sleep(2500);

for (const s of plan) {
  const w = s.w ?? 1440, h = s.h ?? 900;
  await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: s.mobile ? 2 : 1, mobile: !!s.mobile });
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: s.theme ?? "dark" }] });
  if (s.hash !== undefined) { await evaluate(`location.hash = ${JSON.stringify(s.hash)}`); await sleep(1500); }
  if (s.eval) { console.log(s.name, "eval:", await evaluate(s.eval)); await sleep(s.wait ?? 1200); }
  let clip;
  if (s.sel) { const rect = await evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(s.sel)}); if(!e) return null; e.scrollIntoView({block:"start"}); window.scrollBy(0,-24); const r=e.getBoundingClientRect(); return {x:r.x+scrollX,y:r.y+scrollY,w:r.width,h:r.height};})()`); await sleep(500); if (rect) { const p = s.pad ?? 16; clip = { x: Math.max(0, rect.x - p), y: Math.max(0, rect.y - p), width: rect.w + 2*p, height: Math.min(rect.h + 2*p, 1800), scale: 1 }; } else console.log("no element", s.sel); }
  if (s.full) {
    const m = await send("Page.getLayoutMetrics");
    const ch = Math.min(Math.ceil(m.result.cssContentSize.height), 2600);
    clip = { x: 0, y: 0, width: w, height: ch, scale: 1 };
  }
  await evaluate(`document.querySelectorAll("#toasts > *").forEach((e) => e.remove())`);
  const r = await send("Page.captureScreenshot", { format: "webp", quality: 86, captureBeyondViewport: !!(s.full || s.sel), ...(clip ? { clip } : {}) });
  writeFileSync(join(outDir, s.name + ".webp"), Buffer.from(r.result.data, "base64"));
  console.log("saved", s.name);
}
sock.close();
chrome?.kill();
