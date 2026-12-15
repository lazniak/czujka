// End to end in a real browser: `czujka open` -> redirect file -> /login -> panel, with a real daemon.
//
// Why this exists: until 2 Dec 2026 the login from the redirect file was refused as cross-site (browsers mark the
// step from a file: page to http://127.0.0.1 as cross-site) and nobody noticed, because every test and review used
// `open --print`. Here the real command writes the real file and the browser loads it exactly as the OS would.
//
// Runs only with CZUJKA_E2E=1 (`bun run test:e2e`). Browsers: Chrome and Edge over the DevTools protocol, Firefox over
// WebDriver BiDi; each is skipped with a message when it is not installed. Always headless, never a visible window.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultEnv } from "../../src/platform/env.ts";
import { openCommand } from "../../src/platform/open.ts";
import { createFakeRunner } from "../../src/platform/runner.ts";
import { findBrowser, launchBrowser, type Browser, type BrowserName, type Page } from "./browsers.ts";
import { loginUrlOf, runOpen, startE2eDaemon, type E2eDaemon } from "./harness.ts";

const enabled = process.env.CZUJKA_E2E === "1";
const NAMES: BrowserName[] = ["chrome", "edge", "firefox"];

/** Console lines that mean something is wrong in the panel (CSP, script errors, failed loads). */
function problems(page: Page): string[] {
  return page.console.filter((c) => ["error", "warning", "warn", "exception", "violation"].includes(c.level) || /content.security.policy|refused to|violat/i.test(c.text)).map((c) => `${c.level}/${c.source}: ${c.text}`);
}

/** Requests to the daemon that did not succeed (403 cross-site, 421 host, 401 ...) or never got an answer. */
function refused(page: Page, port: number): string[] {
  return page.net.filter((n) => n.url.startsWith(`http://127.0.0.1:${port}/`) && (n.status >= 400 || n.failed)).map((n) => `${n.method} ${n.status} ${n.url} ${n.failed ?? ""}`);
}

async function codeFor(d: E2eDaemon): Promise<string> {
  const r = await fetch(`http://127.0.0.1:${d.port}/api/v1/auth/code`, { method: "POST", headers: { Authorization: `Bearer ${d.token}`, "X-Czujka": "1", "Content-Type": "application/json" }, body: "{}" });
  expect(r.status).toBe(200);
  return ((await r.json()) as { code: string }).code;
}

const suite = enabled ? describe : describe.skip;

suite("czujka open and panel login in a real browser", () => {
  let d: E2eDaemon;
  beforeAll(async () => {
    d = await startE2eDaemon();
  });
  afterAll(async () => {
    await d?.stop();
  });

  for (const name of NAMES) {
    const installed = findBrowser(name) !== null;
    if (enabled && !installed) console.warn(`[e2e] ${name} is not installed: its tests are skipped (set CZUJKA_E2E_${name.toUpperCase()} to its executable to run them)`);
    (installed ? describe : describe.skip)(installed ? name : `${name} (not installed, skipped)`, () => {
      let browser: Browser;
      let loginUrl = "";
      beforeAll(async () => {
        browser = await launchBrowser(name);
        console.log(`[e2e] ${name}: ${browser.version}`);
      }, 60_000);
      afterAll(async () => {
        await browser?.close();
      }, 30_000);

      test("the redirect file from `czujka open` logs the panel in", async () => {
        const env = defaultEnv();
        const open = await runOpen(d, env);

        // The platform layer hands the OS a file: URL of an owner-only redirect file inside run/.
        expect(open.command).toEqual(openCommand(open.target, env, createFakeRunner()));
        expect(open.target.startsWith("file:///")).toBe(true);
        const file = fileURLToPath(open.target);
        expect(dirname(file)).toBe(d.paths.run);
        expect(file).toMatch(/open-[A-Za-z0-9]{32}\.html$/);
        const html = readFileSync(file, "utf8");
        loginUrl = loginUrlOf(html);
        expect(loginUrl).toMatch(new RegExp(`^http://127\\.0\\.0\\.1:${d.port}/login\\?code=[A-Za-z0-9_-]{22}$`));
        expect(html).not.toContain("<script");

        // The browser loads the file like the default browser would; the meta refresh does the rest.
        const page = await browser.newPage();
        try {
          await page.goto(open.target);
          try {
            await page.waitFor(`location.origin === "http://127.0.0.1:${d.port}" && !document.body.classList.contains("is-locked") && document.querySelector("main .hero__title")`, "the start view of the panel");
          } catch (e) {
            // The usual cause is a refused login: say which request, not only that the panel never appeared.
            throw new Error(`${(e as Error).message}\nrefused requests: ${JSON.stringify(refused(page, d.port))}\nconsole: ${JSON.stringify(problems(page))}\nat: ${await page.eval<string>("location.href").catch(() => "?")}`);
          }

          // Authenticated: the session secret is stored, the address is clean, no locked screen.
          expect(await page.eval<string | null>(`sessionStorage.getItem("czujka.session")`)).toMatch(/^[A-Za-z0-9_-]{22}$/);
          expect(await page.eval<string>(`location.href`)).toBe(`http://127.0.0.1:${d.port}/#/`);
          expect(await page.eval<number>(`document.querySelectorAll(".locked").length`)).toBe(0);

          // Live events: the ticket was issued and the event stream is open (EventSource, single-use ticket).
          await page.waitFor(`document.querySelector(".stream-dot")?.dataset.state === "open"`, "the event stream to open");
          const base = `http://127.0.0.1:${d.port}`;
          expect(page.net.some((n) => n.method === "POST" && n.url === `${base}/api/v1/stream/ticket` && n.status === 200)).toBe(true);
          expect(page.net.some((n) => n.url.startsWith(`${base}/api/v1/stream?ticket=`) && n.status === 200 && n.mime.startsWith("text/event-stream"))).toBe(true);

          // The login itself and every later request: no 403 (cross-site), 421 (host), 401, no blocked load.
          if (name !== "firefox") expect(page.net.some((n) => n.url === loginUrl && n.status === 302)).toBe(true); // BiDi reports redirects differently
          expect(refused(page, d.port)).toEqual([]);
          // Strict CSP: nothing blocked, no script error, no console noise.
          expect(problems(page)).toEqual([]);
        } finally {
          await page.close();
        }

        // `czujka open` itself finishes cleanly and removes the redirect file.
        const r = await open.finish();
        expect(r.code).toBe(0);
        expect(existsSync(file)).toBe(false);
        expect(r.out).toContain(`http://127.0.0.1:${d.port}/`);
        expect(r.out + r.err).not.toContain("code=");
      }, 90_000);

      test("the same login code is refused a second time", async () => {
        expect(loginUrl).not.toBe("");
        // A fresh tab has no session: the used code leads to the locked screen, not to a panel.
        const page = await browser.newPage();
        try {
          await page.goto(loginUrl);
          await page.waitFor(`document.querySelector(".locked")`, "the locked screen");
          expect(await page.eval<string | null>(`sessionStorage.getItem("czujka.session")`)).toBeNull();
          expect(await page.eval<boolean>(`document.body.classList.contains("is-locked")`)).toBe(true);
        } finally {
          await page.close();
        }
        const r = await fetch(loginUrl, { redirect: "manual" });
        expect(r.status).toBe(302);
        expect(r.headers.get("location")).toBe("/#/locked");
      }, 60_000);

      test("a cross-site page cannot use the daemon or the login", async () => {
        const code = await codeFor(d);
        const login = `http://127.0.0.1:${d.port}/login?code=${code}`;
        // "Another site": localhost:<other port> is cross-site and cross-origin to 127.0.0.1:<daemon port>.
        const page_ = `<!doctype html><meta charset=utf-8><body><script>
          fetch("http://127.0.0.1:${d.port}/api/v1/session", { mode: "no-cors" }).catch(() => {});
          fetch("http://localhost:${d.port}/api/v1/overview").catch(() => {});
          const f = document.createElement("iframe"); f.src = ${JSON.stringify(login)}; document.body.append(f);
        </script>`;
        const attacker = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(page_, { headers: { "Content-Type": "text/html" } }) });
        const page = await browser.newPage();
        try {
          await page.goto(`http://localhost:${attacker.port}/`);
          const want = [`http://127.0.0.1:${d.port}/api/v1/session`, `http://localhost:${d.port}/api/v1/overview`, login];
          const seen = () => want.every((u) => page.net.some((n) => n.url === u));
          const end = Date.now() + 15_000;
          while (!seen() && Date.now() < end) await Bun.sleep(100);
          for (const u of want) {
            const hit = page.net.filter((n) => n.url === u);
            expect(hit.length, `no request seen for ${u}`).toBeGreaterThan(0);
            // 403 from the daemon (cross-site / foreign Origin). A browser that blocks the request itself shows it as failed.
            expect(hit.every((n) => n.status === 403 || (n.status === 0 && !!n.failed)), `${u}: ${JSON.stringify(hit)}`).toBe(true);
          }
        } finally {
          await page.close();
          await attacker.stop(true);
        }
        // The refused iframe did not spend the code: it still logs in from a top-level navigation.
        const r = await fetch(login, { redirect: "manual" });
        expect(r.status).toBe(302);
        expect(r.headers.get("location")).toMatch(/^\/#k=[A-Za-z0-9_-]{22}$/);
      }, 60_000);
    });
  }
});
