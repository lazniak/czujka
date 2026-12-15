// Development server for the panel: serves src/ui/public through createUi() and answers every endpoint of
// docs/API.md from in-memory sample data, with a live SSE stream.
//   bun src/ui/dev/mock-server.ts            -> open http://127.0.0.1:47651/login?code=dev
//   CZUJKA_MOCK_LOCKED=1 bun src/ui/dev/...  -> no session at start, like a fresh daemon
// Session contract like the daemon: /login?code= answers 302 to /#k=<secret>, every /api/v1 request carries
// X-Czujka-Session, the SSE stream opens with a one-time ticket from POST /api/v1/stream/ticket (30 s).
// The same app object (createMockApp) is used by test/ui without opening a port.

import { DEFAULT_SETTINGS, VERSION, type Settings } from "../../core/config.ts";
import type { Finding, FindingStatus, Guidelines, IgnoreRule, NotificationRow, Priority, Project } from "../../core/types.ts";
import { scanPercent, type BusEvents, type ScanPhase } from "../../core/bus.ts";
import { createUi } from "../index.ts";
import {
  DAY,
  KEV,
  RULES,
  SOURCES,
  byUrgency,
  checkPackages,
  createMockState,
  eolRows,
  listItem,
  mcpDescribe,
  overview,
  packageHistory,
  paginate,
  projectStatus,
  sbom,
  scanSummary,
  stats,
  techCheck,
  type MockState,
} from "./mock-data.ts";

export const MOCK_PORT = 47651;
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const ALLOWED_HOSTS = new Set(["127.0.0.1", "localhost", "czujka.localhost"]);

const COMMON_HEADERS: Record<string, string> = {
  "Content-Security-Policy": CSP,
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
};

class HttpError extends Error {
  constructor(public status: number, public code: string, public data: Record<string, unknown> = {}) {
    super(code);
  }
}

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...COMMON_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra } });
}

function empty(status: number): Response {
  return new Response(null, { status, headers: { ...COMMON_HEADERS, "Cache-Control": "no-store" } });
}

function err(e: HttpError): Response {
  return json({ error: { code: e.code, data: e.data } }, e.status);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const bool = (v: string | null) => v === "1" || v === "true";
const list = (v: string | null) => (v ? v.split(",").map((s) => s.trim()).filter(Boolean) : []);

export interface MockAppOptions {
  now?: number;
  locked?: boolean;
  /** Background demo activity (feed download in progress, a new P1 after 20 s). Off in tests. */
  ticker?: boolean;
  /** Delay of scans and self-checks, ms. */
  workMs?: number;
}

export function createMockApp(opts: MockAppOptions = {}) {
  const state: MockState = createMockState(opts.now);
  const ui = createUi();
  const workMs = opts.workMs ?? 1600;
  /** Session secrets (X-Czujka-Session) and one-time SSE tickets with their expiry. */
  const sessions = new Set<string>();
  const tickets = new Map<string, number>();
  const newSecret = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  /** Session the tests use; the browser gets its own through /login. */
  const devSession = newSecret();
  if (!opts.locked) sessions.add(devSession);
  const clients = new Set<ReadableStreamDefaultController<Uint8Array>>();
  const enc = new TextEncoder();
  const timers = new Set<ReturnType<typeof setTimeout>>();
  const running = new Set<string>();
  let demoP1Sent = false;

  function emit<K extends keyof BusEvents>(name: K, payload: BusEvents[K]): void {
    const chunk = enc.encode(`event: ${name}\ndata: ${JSON.stringify(payload)}\n\n`);
    for (const c of clients) {
      try {
        c.enqueue(chunk);
      } catch {
        clients.delete(c);
      }
    }
  }

  function later(ms: number, fn: () => void) {
    const t = setTimeout(() => {
      timers.delete(t);
      fn();
    }, ms);
    timers.add(t);
  }

  function logEvent(kind: "outbound" | "mcp" | "scan" | "feed" | "security" | "notify" | "selfcheck" | "admin", level: "info" | "warn" | "error", actor: string, code: string, data: Record<string, unknown>) {
    state.events.unshift({ id: state.ids.event++, ts: Date.now(), kind, level, actor, code, data });
  }

  function notify(row: Omit<NotificationRow, "id" | "ts" | "readAt">) {
    const n: NotificationRow = { ...row, id: state.ids.notification++, ts: Date.now(), readAt: null };
    state.notifications.unshift(n);
    emit("notification", n);
  }

  function runFeed(feedId: string) {
    const f = state.feeds.find((x) => x.id === feedId);
    if (!f || running.has(feedId)) return;
    running.add(feedId);
    f.status = "running";
    f.lastAttemptAt = Date.now();
    emit("feed.started", { feedId });
    const total = f.bytes ?? 5_000_000;
    const steps = 14;
    let i = 0;
    const tick = () => {
      i++;
      if (i <= steps) {
        emit("feed.progress", { feedId, phase: "download", done: Math.round((total * i) / steps), total });
        later(450, tick);
      } else if (i <= steps + 4) {
        emit("feed.progress", { feedId, phase: i <= steps + 2 ? "parse" : "store", done: (i - steps) * 25, total: 100 });
        later(350, tick);
      } else {
        running.delete(feedId);
        f.status = "ok";
        f.errorCode = null;
        f.errorDetail = null;
        f.lastSuccessAt = Date.now();
        f.lastChangedAt = Date.now();
        f.nextDueAt = Date.now() + f.intervalMinutes * 60_000;
        if (!f.bytes) f.bytes = total;
        if (!f.sha256) f.sha256 = "9f2c4be1d07a83c55e0a1b7d2e6c9f30418d5a6b2c7e9f01a3b4c5d6e7f80912";
        if (!f.records) f.records = 1_000;
        logEvent("outbound", "info", "daemon", "outbound.get", { method: "GET", host: new URL(f.url).host, path: new URL(f.url).pathname, status: 200, bytes: total, ms: 3100, sourceId: f.sourceId });
        emit("feed.finished", { feedId, outcome: "updated", records: f.records, added: 3, changed: 11, removed: 0, bytes: total, durationMs: 8200, touchedAdvisories: [], touchedTruncated: false });
      }
    };
    later(300, tick);
  }

  function startTicker() {
    later(1500, () => runFeed("osv:crates.io"));
    const ping = setInterval(() => {
      for (const c of clients) {
        try {
          c.enqueue(enc.encode(": ping\n\n"));
        } catch {
          clients.delete(c);
        }
      }
    }, 25_000);
    timers.add(ping as unknown as ReturnType<typeof setTimeout>);
  }

  function maybeDemoP1() {
    if (demoP1Sent || opts.ticker === false) return;
    demoP1Sent = true;
    later(20_000, () => {
      const f = state.findings.find((x) => x.refId === "MAL-2025-41392");
      if (!f) return;
      f.firstSeen = Date.now();
      f.dueAt = Date.now() + 3 * DAY;
      notify({ level: "alert", code: "finding.new_p1", projectId: f.projectId, findingId: f.id, params: { projectName: "data-lab", refId: f.refId, priority: "P1", kind: f.kind, ecosystem: "PyPI", package: "reqeusts", version: "2.28.1" } });
      emit("findings.changed", { projectId: f.projectId });
    });
  }

  function project(id: string): Project {
    const p = state.projects.find((x) => x.id === id);
    if (!p) throw new HttpError(404, "project.not_found", { id });
    return p;
  }

  function finding(id: number): Finding {
    const f = state.findings.find((x) => x.id === id);
    if (!f) throw new HttpError(404, "finding.not_found", { id });
    return f;
  }

  function validateUntil(until: unknown): string {
    if (typeof until !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(until)) throw new HttpError(400, "ignore.until_invalid", { field: "until" });
    const t = Date.parse(until + "T00:00:00Z");
    if (!Number.isFinite(t) || t <= Date.now()) throw new HttpError(400, "ignore.until_invalid", { field: "until" });
    if (t > Date.now() + 180 * DAY) throw new HttpError(400, "ignore.until_too_far", { max: 180 });
    return until;
  }

  function validateReason(reason: unknown): string {
    if (typeof reason !== "string" || reason.trim().length < 3) throw new HttpError(400, "ignore.reason_required", { field: "reason" });
    return reason.trim().slice(0, 500);
  }

  function validateGuidelines(g: unknown): Guidelines {
    if (!g || typeof g !== "object" || Array.isArray(g)) throw new HttpError(400, "guidelines.invalid", { field: "" });
    const o = g as Record<string, unknown>;
    const known = ["note", "minSeverity", "relaxDevDependencies", "blockAt", "ecosystems", "exclude", "ignores", "disabledRules"];
    for (const k of Object.keys(o)) if (!known.includes(k)) throw new HttpError(400, "guidelines.invalid", { field: k });
    if (o.blockAt !== undefined && !["P1", "P2", "P3", "P4", "never"].includes(String(o.blockAt))) throw new HttpError(400, "guidelines.invalid", { field: "blockAt" });
    if (o.minSeverity !== undefined && !["critical", "high", "medium", "low", "unknown"].includes(String(o.minSeverity))) throw new HttpError(400, "guidelines.invalid", { field: "minSeverity" });
    if (o.ignores !== undefined) {
      if (!Array.isArray(o.ignores)) throw new HttpError(400, "guidelines.invalid", { field: "ignores" });
      for (const r of o.ignores as Array<Record<string, unknown>>) {
        validateReason(r.reason);
        validateUntil(r.until);
      }
    }
    return o as Guidelines;
  }

  function applyIgnores(p: Project) {
    const rules = p.guidelines.ignores ?? [];
    for (const f of state.findings) {
      if (f.projectId !== p.id) continue;
      const rule = rules.find((r) => r.id === f.refId || f.aliases?.includes(r.id));
      if (rule && f.status !== "fixed") {
        f.status = "ignored";
        f.statusReason = rule.reason;
        f.statusUntil = rule.until;
      } else if (!rule && f.status === "ignored") {
        f.status = "open";
        f.statusReason = null;
        f.statusUntil = null;
      }
    }
  }

  async function body(req: Request): Promise<Record<string, unknown>> {
    const text = await req.text();
    if (!text) return {};
    try {
      const v = JSON.parse(text);
      return v && typeof v === "object" ? v : {};
    } catch {
      throw new HttpError(400, "request.invalid_json");
    }
  }

  const FS: Record<string, Array<{ name: string; isRepo: boolean }>> = {
    "C:\\": [{ name: "Users", isRepo: false }, { name: "Program Files", isRepo: false }, { name: "Windows", isRepo: false }],
    "C:\\Users": [{ name: "demo", isRepo: false }],
    "C:\\Users\\demo": [{ name: "code", isRepo: false }, { name: "Documents", isRepo: false }, { name: "Downloads", isRepo: false }],
    "C:\\Users\\demo\\code": [{ name: "acme-payments-api", isRepo: true }, { name: "launch-site", isRepo: true }, { name: "acme-shop", isRepo: true }, { name: "panel-admina", isRepo: true }, { name: "notes", isRepo: false }],
    "D:\\": [{ name: "projects", isRepo: false }],
    "D:\\projects": [{ name: "data-lab", isRepo: true }, { name: "dev-tools-cli", isRepo: true }, { name: "mobile-app", isRepo: true }],
  };

  function fsDirs(path: string) {
    if (!path) return { path: "", parent: null, dirs: [{ name: "C:\\", path: "C:\\", isRepo: false }, { name: "D:\\", path: "D:\\", isRepo: false }, { name: "demo", path: "C:\\Users\\demo", isRepo: false }] };
    const norm = path.replace(/[\\/]+$/, "") || path;
    const key = /^[A-Z]:$/i.test(norm) ? norm.toUpperCase() + "\\" : norm;
    const entries = FS[key];
    if (!entries) {
      if (/^[A-Z]:\\/i.test(key)) return { path: key, parent: key.slice(0, key.lastIndexOf("\\")) || key.slice(0, 3), dirs: [] };
      throw new HttpError(404, "fs.not_found", { path });
    }
    const idx = key.lastIndexOf("\\");
    const parent = key.length <= 3 ? "" : idx <= 2 ? key.slice(0, 3) : key.slice(0, idx);
    return { path: key, parent, dirs: entries.map((e) => ({ name: e.name, path: (key.endsWith("\\") ? key : key + "\\") + e.name, isRepo: e.isRepo })) };
  }

  function stream(): Response {
    let ctrl: ReadableStreamDefaultController<Uint8Array> | null = null;
    const s = new ReadableStream<Uint8Array>({
      start(c) {
        ctrl = c;
        clients.add(c);
        c.enqueue(enc.encode(": connected\n\n"));
      },
      cancel() {
        if (ctrl) clients.delete(ctrl);
      },
    });
    maybeDemoP1();
    return new Response(s, { headers: { ...COMMON_HEADERS, "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", Connection: "keep-alive" } });
  }

  type Handler = (req: Request, url: URL, m: RegExpMatchArray) => Promise<Response> | Response;
  const routes: Array<[string, RegExp, Handler]> = [];
  const on = (method: string, pattern: string, h: Handler) => routes.push([method, new RegExp("^" + pattern.replace(/:(\w+)/g, "([^/]+)") + "$"), h]);

  // ---------------------------------------------------------------- session
  on("GET", "/ping", () => json({ name: "czujka", version: VERSION, ok: true }));
  on("GET", "/session", () => json({ authenticated: true, version: VERSION, settings: state.settings, platform: "win32", home: "C:\\Users\\demo" }));
  on("POST", "/logout", (req) => {
    sessions.delete(req.headers.get("x-czujka-session") ?? "");
    return empty(204);
  });
  on("POST", "/stream/ticket", () => {
    const ticket = newSecret();
    tickets.set(ticket, Date.now() + 30_000);
    return json({ ticket, expiresInMs: 30_000 });
  });
  on("POST", "/auth/code", () => json({ code: "A1B2C3D4", url: `http://127.0.0.1:${MOCK_PORT}/login?code=A1B2C3D4` }));

  // ---------------------------------------------------------------- overview and projects
  on("GET", "/overview", () => json(overview(state)));
  on("GET", "/projects", () => json({ items: state.projects.map((p) => projectStatus(state, p)) }));
  on("POST", "/projects", async (req) => {
    const b = await body(req);
    const kind = (b.kind as Project["kind"]) ?? "repo";
    const path = typeof b.path === "string" ? b.path.trim() : "";
    if (kind === "repo" && !path) throw new HttpError(400, "project.path_required", { field: "path" });
    if (/^[A-Z]:\\?$/i.test(path) || path === "C:\\Users\\demo") throw new HttpError(400, "project.path_forbidden", { path });
    const existing = state.projects.find((p) => p.path && p.path.toLowerCase() === path.toLowerCase());
    if (existing) return json(existing, 200);
    const name = (typeof b.name === "string" && b.name.trim()) || path.split(/[\\/]/).filter(Boolean).pop() || "projekt";
    const p: Project = {
      id: "prj_" + Math.random().toString(36).slice(2, 14).padEnd(12, "0"),
      name,
      path,
      kind,
      exposure: (b.exposure as Project["exposure"]) ?? "internal",
      criticality: (b.criticality as Project["criticality"]) ?? "normal",
      guidelines: {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
      createdBy: "panel",
      lastScanAt: null,
      lastScanStatus: null,
    };
    state.projects.push(p);
    state.components.set(p.id, []);
    logEvent("admin", "info", "panel", "project.created", { projectId: p.id, kind: p.kind });
    emit("project.changed", { projectId: p.id, change: "created" });
    return json(p, 201);
  });
  on("GET", "/projects/:id", (_r, _u, m) => json(projectStatus(state, project(decodeURIComponent(m[1]!)))));
  on("PATCH", "/projects/:id", async (req, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const b = await body(req);
    if (typeof b.name === "string" && b.name.trim()) p.name = b.name.trim().slice(0, 120);
    if (b.exposure && ["internet", "internal", "local"].includes(String(b.exposure))) p.exposure = b.exposure as Project["exposure"];
    if (b.criticality && ["high", "normal", "low"].includes(String(b.criticality))) p.criticality = b.criticality as Project["criticality"];
    if (b.guidelines) p.guidelines = validateGuidelines(b.guidelines);
    p.updatedAt = Date.now();
    emit("project.changed", { projectId: p.id, change: "updated" });
    return json(p);
  });
  on("DELETE", "/projects/:id", (_r, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    state.projects = state.projects.filter((x) => x !== p);
    state.findings = state.findings.filter((f) => f.projectId !== p.id);
    emit("project.changed", { projectId: p.id, change: "deleted" });
    return empty(204);
  });
  on("POST", "/projects/:id/scan", async (_r, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const t0 = Date.now();
    emit("scan.started", { projectId: p.id });
    // the same phases as the engine (walk, files, match, store), a few steps each
    const steps: Array<[ScanPhase, number, number | null]> = [["walk", 0, null], ["files", 0, 40], ["files", 20, 40], ["match", 0, 120], ["match", 60, 120], ["store", 0, 1]];
    for (const [phase, done, total] of steps) {
      emit("scan.progress", { projectId: p.id, phase, done, total, percent: scanPercent(phase, done, total) });
      await sleep(workMs / steps.length);
    }
    if ((state.components.get(p.id) ?? []).length === 0 && p.kind === "repo") {
      let id = 10_000 + state.ids.component++;
      state.components.set(p.id, [
        { id: id++, ecosystem: "npm", name: "astro", version: "5.0.3", kind: "package", sourceFile: "package-lock.json", direct: true, dev: false },
        { id: id++, ecosystem: "npm", name: "sharp", version: "0.33.5", kind: "package", sourceFile: "package-lock.json", direct: true, dev: false },
        { id: id++, ecosystem: "npm", name: "typescript", version: "5.6.3", kind: "package", sourceFile: "package-lock.json", direct: true, dev: true },
      ]);
    }
    p.lastScanAt = Date.now();
    p.lastScanStatus = "ok";
    emit("scan.progress", { projectId: p.id, phase: "store", done: 1, total: 1, percent: 100 });
    const sum = scanSummary(state, p.id, Date.now() - t0);
    logEvent("scan", "info", "panel", "scan.finished", { projectId: p.id, status: sum.status, components: sum.components, newFindings: 0, fixedFindings: 0, durationMs: sum.durationMs });
    emit("scan.finished", { projectId: p.id, components: sum.components, newFindings: 0, fixedFindings: 0, status: "ok" });
    emit("findings.changed", { projectId: p.id });
    return json(sum);
  });
  on("PUT", "/projects/:id/guidelines", async (req, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const g = validateGuidelines(await body(req));
    p.guidelines = { ...g, ignores: (g.ignores ?? []).map((r) => ({ ...r, createdAt: r.createdAt ?? Date.now(), createdBy: r.createdBy ?? "panel" })) };
    p.updatedAt = Date.now();
    applyIgnores(p);
    logEvent("admin", "info", "panel", "guidelines.changed", { projectId: p.id, fields: Object.keys(g) });
    emit("project.changed", { projectId: p.id, change: "updated" });
    emit("findings.changed", { projectId: p.id });
    return json(p);
  });
  on("POST", "/projects/:id/ignores", async (req, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const b = await body(req);
    if (typeof b.id !== "string" || !b.id.trim()) throw new HttpError(400, "ignore.id_required", { field: "id" });
    const rule: IgnoreRule = { id: b.id.trim(), package: typeof b.package === "string" && b.package ? b.package : undefined, reason: validateReason(b.reason), until: validateUntil(b.until), createdAt: Date.now(), createdBy: "panel" };
    p.guidelines = { ...p.guidelines, ignores: [...(p.guidelines.ignores ?? []).filter((r) => r.id !== rule.id), rule] };
    applyIgnores(p);
    emit("findings.changed", { projectId: p.id });
    return json(p);
  });
  on("DELETE", "/projects/:id/ignores/:rule", (_r, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const rid = decodeURIComponent(m[2]!);
    p.guidelines = { ...p.guidelines, ignores: (p.guidelines.ignores ?? []).filter((r) => r.id !== rid) };
    applyIgnores(p);
    emit("findings.changed", { projectId: p.id });
    return json(p);
  });
  on("GET", "/projects/:id/components", (_r, url, m) => {
    const p = project(decodeURIComponent(m[1]!));
    const q = (url.searchParams.get("q") ?? "").toLowerCase();
    const eco = url.searchParams.get("ecosystem") ?? "";
    const rows = (state.components.get(p.id) ?? [])
      .filter((c) => (!q || c.name.toLowerCase().includes(q)) && (!eco || c.ecosystem === eco))
      .map((c) => ({ ...c, findings: state.findings.filter((f) => f.projectId === p.id && f.component?.name === c.name && f.status !== "fixed").length }));
    return json(paginate(rows, url.searchParams.get("limit"), url.searchParams.get("offset")));
  });
  on("GET", "/projects/:id/sbom", (_r, _u, m) => {
    const p = project(decodeURIComponent(m[1]!));
    return json(sbom(state, p.id), 200, { "Content-Disposition": `attachment; filename="${p.name.replace(/[^\w.-]/g, "_")}.cdx.json"` });
  });
  on("POST", "/system/scan", async () => {
    const p = state.projects.find((x) => x.kind === "system")!;
    emit("scan.started", { projectId: p.id });
    await sleep(workMs);
    p.lastScanAt = Date.now();
    const sum = scanSummary(state, p.id, workMs);
    emit("scan.finished", { projectId: p.id, components: sum.components, newFindings: 0, fixedFindings: 0, status: "ok" });
    return json(sum);
  });
  on("GET", "/fs/dirs", (_r, url) => json(fsDirs(url.searchParams.get("path") ?? "")));

  // ---------------------------------------------------------------- findings
  on("GET", "/findings", (_r, url) => {
    const sp = url.searchParams;
    const proj = sp.get("project");
    const status = list(sp.get("status")) as FindingStatus[];
    const prio = list(sp.get("priority")) as Priority[];
    const kind = list(sp.get("kind"));
    const q = (sp.get("q") ?? "").toLowerCase();
    const overdue = bool(sp.get("overdue"));
    const sort = sp.get("sort") ?? "priority";
    const fixReason = list(sp.get("fixReason"));
    let rows = state.findings.filter((f) => (!proj || f.projectId === proj) && (!status.length || status.includes(f.status)) && (!fixReason.length || fixReason.includes(f.fixReason ?? "")) && (!prio.length || prio.includes(f.priority)) && (!kind.length || kind.includes(f.kind)) && (!overdue || (f.status === "open" && f.dueAt !== null && f.dueAt < Date.now())) && (!q || `${f.refId} ${f.component?.name ?? ""} ${f.summary ?? ""}`.toLowerCase().includes(q)));
    rows = [...rows].sort(sort === "due" ? (a, b) => (a.dueAt ?? Infinity) - (b.dueAt ?? Infinity) : sort === "firstSeen" ? (a, b) => b.firstSeen - a.firstSeen : byUrgency);
    return json(paginate(rows, sp.get("limit"), sp.get("offset")));
  });
  on("GET", "/findings/:id", (_r, _u, m) => {
    const f = finding(Number(m[1]));
    const advisory = f.kind === "vulnerability" || f.kind === "malicious" ? state.advisories.find((a) => a.id === f.refId) ?? null : null;
    const rule = f.kind === "config" ? RULES.find((r) => r.id === f.refId) ?? null : null;
    const eol = f.kind === "eol" ? eolRows(state.now).flatMap((p) => p.cycles).find((r) => `eol:${r.product}:${r.cycle}` === f.refId) ?? null : null;
    return json({ ...f, advisory, rule, eol });
  });
  on("PATCH", "/findings/:id", async (req, _u, m) => {
    const f = finding(Number(m[1]));
    const b = await body(req);
    const status = b.status as FindingStatus;
    if (status === "fixed") throw new HttpError(400, "finding.status_forbidden", { status });
    if (!["open", "acknowledged", "ignored"].includes(status)) throw new HttpError(400, "request.invalid", { field: "status" });
    if (status === "ignored") {
      f.statusReason = validateReason(b.reason);
      f.statusUntil = validateUntil(b.until);
      const p = project(f.projectId);
      const rule: IgnoreRule = { id: f.refId, package: f.component ? `${f.component.ecosystem}/${f.component.name}` : undefined, reason: f.statusReason, until: f.statusUntil, createdAt: Date.now(), createdBy: "panel" };
      p.guidelines = { ...p.guidelines, ignores: [...(p.guidelines.ignores ?? []).filter((r) => r.id !== rule.id), rule] };
    } else {
      if (f.status === "ignored") {
        const p = project(f.projectId);
        p.guidelines = { ...p.guidelines, ignores: (p.guidelines.ignores ?? []).filter((r) => r.id !== f.refId) };
      }
      f.statusReason = typeof b.reason === "string" ? b.reason : null;
      f.statusUntil = null;
    }
    const from = f.status;
    f.status = status;
    logEvent("admin", "info", "panel", "finding.status_changed", { findingId: f.id, projectId: f.projectId, from, to: status, until: f.statusUntil });
    emit("findings.changed", { projectId: f.projectId });
    return json(f);
  });

  // ---------------------------------------------------------------- public data
  on("GET", "/advisories", (_r, url) => {
    const sp = url.searchParams;
    const q = (sp.get("q") ?? "").trim().toLowerCase();
    const terms = q ? (q.match(/"[^"]+"|\S+/g) ?? []).map((t) => t.replace(/"/g, "")) : [];
    const sev = list(sp.get("severity"));
    const eco = sp.get("ecosystem");
    const pkg = (sp.get("package") ?? "").toLowerCase();
    const epssMin = Number(sp.get("epssMin") ?? 0) || 0;
    const cwe = (sp.get("cwe") ?? "").toUpperCase();
    const source = (sp.get("source") ?? "").toUpperCase();
    const pf = sp.get("publishedFrom");
    const pt = sp.get("publishedTo");
    const mf = sp.get("modifiedFrom");
    let rows = state.advisories.filter((a) => {
      const hay = `${a.id} ${a.aliases.map((x) => x.alias).join(" ")} ${a.summary ?? ""} ${a.details ?? ""} ${a.affected.map((x) => x.name).join(" ")}`.toLowerCase();
      if (terms.some((t) => (t.endsWith("*") ? !hay.includes(t.slice(0, -1)) : !hay.includes(t)))) return false;
      if (sev.length && !sev.includes(a.severity)) return false;
      if (eco && !a.affected.some((x) => x.ecosystem === eco)) return false;
      if (pkg && !a.affected.some((x) => x.name.toLowerCase().includes(pkg))) return false;
      if (bool(sp.get("kev")) && !a.kev) return false;
      if (bool(sp.get("malicious")) && !a.malicious) return false;
      if (epssMin && (a.epss?.score ?? 0) < epssMin) return false;
      if (cwe && !a.cwe.includes(cwe.startsWith("CWE-") ? cwe : "CWE-" + cwe)) return false;
      if (source && a.source !== source) return false;
      if (pf && (a.published ?? 0) < Date.parse(pf)) return false;
      if (pt && (a.published ?? 0) > Date.parse(pt) + DAY) return false;
      if (mf && (a.modified ?? 0) < Date.parse(mf)) return false;
      if (bool(sp.get("affectsMe")) && a.local.length === 0) return false;
      return true;
    });
    const sort = sp.get("sort") ?? "relevance";
    const dir = sp.get("order") === "asc" ? 1 : -1;
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
    if (sort === "published") rows.sort((a, b) => dir * ((a.published ?? 0) - (b.published ?? 0)));
    else if (sort === "modified") rows.sort((a, b) => dir * ((a.modified ?? 0) - (b.modified ?? 0)));
    else if (sort === "severity") rows.sort((a, b) => dir * (sevRank[a.severity] - sevRank[b.severity]));
    else if (sort === "epss") rows.sort((a, b) => dir * ((a.epss?.score ?? -1) - (b.epss?.score ?? -1)));
    else rows.sort((a, b) => b.local.length - a.local.length || (b.modified ?? 0) - (a.modified ?? 0));
    const page = paginate(rows, sp.get("limit"), sp.get("offset"));
    return json({ ...page, items: page.items.map((a) => listItem(state, a)) });
  });
  on("GET", "/advisories/:id", (_r, _u, m) => {
    const id = decodeURIComponent(m[1]!).toUpperCase();
    const a = state.advisories.find((x) => x.id.toUpperCase() === id || x.aliases.some((y) => y.alias.toUpperCase() === id));
    if (!a) throw new HttpError(404, "advisory.not_found", { id });
    return json(a);
  });
  on("GET", "/packages/:eco/:name", (_r, _u, m) => json(packageHistory(state, decodeURIComponent(m[1]!), decodeURIComponent(m[2]!))));
  on("POST", "/check", async (req) => {
    const b = await body(req);
    const pk = b.packages;
    if (!Array.isArray(pk) || pk.length === 0) throw new HttpError(400, "request.invalid", { field: "packages" });
    if (pk.length > 500) throw new HttpError(400, "check.too_many", { max: 500 });
    return json({ items: checkPackages(state, pk as Array<{ ecosystem: string; name: string; version?: string | null }>) });
  });
  on("GET", "/tech", (_r, url) => {
    const name = url.searchParams.get("name") ?? "";
    if (!name.trim()) throw new HttpError(400, "request.invalid", { field: "name" });
    return json(techCheck(state, name, url.searchParams.get("version") || null));
  });
  on("GET", "/eol", (_r, url) => {
    const q = (url.searchParams.get("q") ?? "").toLowerCase();
    return json({ items: eolRows(state.now).filter((p) => !q || p.product.includes(q) || p.label.toLowerCase().includes(q)).slice(0, 50) });
  });
  on("GET", "/kev", (_r, url) => {
    const sp = url.searchParams;
    const q = (sp.get("q") ?? "").toLowerCase();
    const rows = KEV.filter((k) => (!q || `${k.cveId} ${k.vendor} ${k.product} ${k.name}`.toLowerCase().includes(q)) && (!bool(sp.get("ransomware")) || k.ransomware))
      .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
      .map((k) => {
        const e = state.advisories.find((a) => a.epss?.cveId === k.cveId)?.epss;
        const score = e?.score ?? EPSS_FALLBACK[k.cveId] ?? null;
        // Like the daemon: EPSS as { score, percentile } or null.
        return { ...k, epss: score === null ? null : { score, percentile: e?.percentile ?? Math.min(0.99999, 0.5 + score / 2) } };
      });
    return json(paginate(rows, sp.get("limit"), sp.get("offset")));
  });
  on("GET", "/stats", () => json(stats(state)));
  on("GET", "/rules", () => json({ items: RULES }));
  on("GET", "/saved-queries", () => json({ items: state.savedQueries }));
  on("POST", "/saved-queries", async (req) => {
    const b = await body(req);
    if (typeof b.name !== "string" || !b.name.trim()) throw new HttpError(400, "request.invalid", { field: "name" });
    const row = { id: state.ids.query++, name: b.name.trim().slice(0, 80), query: String(b.query ?? "").slice(0, 2000), createdAt: Date.now() };
    state.savedQueries.push(row);
    return json(row, 201);
  });
  on("DELETE", "/saved-queries/:id", (_r, _u, m) => {
    state.savedQueries = state.savedQueries.filter((x) => x.id !== Number(m[1]));
    return empty(204);
  });

  // ---------------------------------------------------------------- feeds, log, self-check
  on("GET", "/feeds", () => json({ items: state.feeds, busy: running.size > 0, cache: state.cache }));
  on("POST", "/feeds/update", async (req) => {
    const b = await body(req);
    const ids = typeof b.feedId === "string" ? [b.feedId] : state.feeds.filter((f) => f.enabled).map((f) => f.id);
    for (const id of ids) if (!state.feeds.some((f) => f.id === id)) throw new HttpError(404, "feed.not_found", { id });
    ids.forEach((id, i) => later(i * 9000, () => runFeed(id)));
    return json({ started: true }, 202);
  });
  on("PATCH", "/feeds/:id", async (req, _u, m) => {
    const id = decodeURIComponent(m[1]!);
    const f = state.feeds.find((x) => x.id === id);
    if (!f) throw new HttpError(404, "feed.not_found", { id });
    const b = await body(req);
    f.enabled = !!b.enabled;
    f.enabledBy = f.enabled ? "user" : null;
    f.status = f.enabled ? (f.lastSuccessAt ? "ok" : "never") : "disabled";
    return json(f);
  });
  on("POST", "/feeds/cache/clean", async (req) => {
    const b = await body(req);
    const freed = b.all ? state.cache.bytes : Math.round(state.cache.bytes * 0.4);
    const files = b.all ? state.cache.files : 5;
    state.cache = { ...state.cache, bytes: state.cache.bytes - freed, files: state.cache.files - files };
    return json({ removedFiles: files, freedBytes: freed });
  });
  on("GET", "/db/snapshots", () =>
    json({
      dir: "C:\\Users\\demo\\AppData\\Local\\HEXART\\Czujka\\data\\snapshots",
      bytes: state.snapshots.reduce((n, s) => n + s.bytes, 0),
      keep: 2,
      maxBytes: 268_435_456,
      maxAgeDays: 30,
      items: state.snapshots.map((s, i) => ({ ...s, applicable: i === 0 })),
    }),
  );
  on("POST", "/db/rollback", async (req) => {
    const b = await body(req);
    if (b.confirm !== true) throw new HttpError(400, "request.invalid", { field: "confirm", reason: "required" });
    if (running.size > 0) throw new HttpError(409, "feeds.busy", {});
    const s = state.snapshots.shift();
    if (!s) throw new HttpError(409, "db.no_snapshot", {});
    return json({ snapshotId: s.id, createdAt: s.createdAt, feeds: s.feeds, restoredRows: s.rows, advisories: Math.round(s.rows / 4), durationMs: 840 });
  });
  on("GET", "/sources", () => json({ items: SOURCES }));
  on("GET", "/events", (_r, url) => {
    const kind = url.searchParams.get("kind");
    const limit = Math.min(200, Number(url.searchParams.get("limit")) || 50);
    const before = Number(url.searchParams.get("beforeId")) || Infinity;
    return json({ items: state.events.filter((e) => (!kind || e.kind === kind) && e.id < before).slice(0, limit) });
  });
  on("GET", "/notifications", (_r, url) => {
    const unread = bool(url.searchParams.get("unread"));
    const limit = Math.min(200, Number(url.searchParams.get("limit")) || 50);
    return json({ items: state.notifications.filter((n) => !unread || n.readAt === null).slice(0, limit) });
  });
  on("POST", "/notifications/read", async (req) => {
    const b = await body(req);
    const ids = Array.isArray(b.ids) ? (b.ids as number[]) : null;
    for (const n of state.notifications) if (!ids || ids.includes(n.id)) n.readAt ??= Date.now();
    return empty(204);
  });
  on("GET", "/selfcheck", () => json(state.selfcheck));
  on("POST", "/selfcheck/run", async () => {
    await sleep(workMs);
    state.selfcheck = { ...state.selfcheck, at: Date.now(), items: state.selfcheck.items.map((i) => ({ ...i, durationMs: Math.max(1, Math.round(i.durationMs * (0.8 + Math.random() * 0.4))) })) };
    emit("selfcheck.finished", state.selfcheck);
    return json(state.selfcheck);
  });
  on("GET", "/settings", () => json(state.settings));
  on("PATCH", "/settings", async (req) => {
    const b = await body(req);
    const next: Record<string, unknown> = { ...state.settings };
    for (const [k, v] of Object.entries(b)) {
      if (!(k in DEFAULT_SETTINGS)) throw new HttpError(400, "settings.unknown_key", { key: k });
      const def = DEFAULT_SETTINGS[k as keyof Settings];
      if (typeof def !== typeof v) throw new HttpError(400, "settings.invalid", { key: k });
      if (typeof v === "number" && (!Number.isFinite(v) || v < 0)) throw new HttpError(400, "settings.invalid", { key: k });
      next[k] = v;
      logEvent("admin", "info", "panel", "settings.changed", { keys: [k] });
      emit("settings.changed", { key: k });
    }
    state.settings = next as unknown as Settings;
    return json(state.settings);
  });
  on("GET", "/mcp/describe", () => json(mcpDescribe()));
  on("GET", "/clients", () => json({ items: state.clients }));
  on("POST", "/clients/:id/connect", async (req, _u, m) => {
    const cl = state.clients.find((x) => x.id === decodeURIComponent(m[1]!));
    if (!cl) throw new HttpError(404, "client.not_found", { id: m[1] });
    if (!cl.detected || !cl.configFile) throw new HttpError(409, "client.not_detected", { id: cl.id });
    const b = await body(req);
    // Like the daemon for a file it will not touch: 409 client.manual with the snippet to paste.
    if (cl.id === "vscode-copilot") throw new HttpError(409, "client.manual", { reason: "client.file_foreign", file: cl.configFile, snippet: JSON.stringify({ servers: { czujka: { type: "http", url: "http://127.0.0.1:47650/mcp" } } }, null, 2) });
    cl.connected = true;
    cl.transport = b.transport === "http" ? "http" : "stdio";
    const files = [cl.configFile, ...(b.withInstructions && cl.instructionsFile ? [cl.instructionsFile] : [])];
    const stamp = new Date().toISOString().replace(/[-:]/g, "").slice(0, 15);
    logEvent("admin", "info", "panel", "client.connected", { client: cl.id });
    return json({ files, backups: files.map((f) => `${f}.czujka-${stamp}.bak`) });
  });
  on("POST", "/clients/:id/disconnect", (_r, _u, m) => {
    const cl = state.clients.find((x) => x.id === decodeURIComponent(m[1]!));
    if (!cl) throw new HttpError(404, "client.not_found", { id: m[1] });
    cl.connected = false;
    return json({ files: cl.configFile ? [cl.configFile] : [] });
  });
  on("GET", "/service", () => json(state.service));
  on("POST", "/service/install", () => {
    state.service = { installed: true, running: true, method: "schtasks" };
    return json(state.service);
  });
  on("POST", "/service/uninstall", () => {
    state.service = { installed: false, running: true, method: "schtasks" };
    return json(state.service);
  });

  async function handleApi(req: Request, url: URL): Promise<Response> {
    const path = url.pathname.slice("/api/v1".length) || "/";
    const method = req.method.toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      const ct = req.headers.get("content-type") ?? "";
      if (!ct.toLowerCase().startsWith("application/json") || req.headers.get("x-czujka") !== "1") throw new HttpError(400, "request.header_missing");
    }
    if (path === "/stream" && method === "GET") {
      // The SSE stream cannot send headers: a one-time ticket in the query, used once, valid 30 s.
      const ticket = url.searchParams.get("ticket") ?? "";
      const until = tickets.get(ticket);
      tickets.delete(ticket);
      if (until === undefined || until < Date.now()) throw new HttpError(401, "auth.required");
      return stream();
    }
    if (path !== "/ping" && !sessions.has(req.headers.get("x-czujka-session") ?? "")) throw new HttpError(401, "auth.required");
    let pathMatched = false;
    for (const [m, re, h] of routes) {
      const hit = path.match(re);
      if (!hit) continue;
      pathMatched = true;
      if (m === method || (m === "GET" && method === "HEAD")) return await h(req, url, hit);
    }
    throw new HttpError(pathMatched ? 405 : 404, pathMatched ? "request.method_not_allowed" : "request.not_found", { path });
  }

  async function fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const host = (req.headers.get("host") ?? url.host).replace(/:\d+$/, "");
    if (!ALLOWED_HOSTS.has(host)) return err(new HttpError(421, "security.host_rejected"));
    const origin = req.headers.get("origin");
    if (origin && new URL(origin).hostname !== host) return err(new HttpError(403, "security.origin_rejected"));
    try {
      if (url.pathname.startsWith("/api/v1/") || url.pathname === "/api/v1") return await handleApi(req, url);
      if (url.pathname === "/login") {
        // The dev code "dev" and the code from POST /auth/code open a session; the secret travels in the fragment.
        const code = url.searchParams.get("code") ?? "";
        if (code !== "dev" && code !== "A1B2C3D4") return new Response(null, { status: 302, headers: { ...COMMON_HEADERS, Location: "/#/locked" } });
        const secret = newSecret();
        sessions.add(secret);
        return new Response(null, { status: 302, headers: { ...COMMON_HEADERS, Location: "/#k=" + secret, "Referrer-Policy": "no-referrer" } });
      }
      if (req.method !== "GET" && req.method !== "HEAD") return empty(405);
      const a = ui.asset(url.pathname);
      if (!a) return new Response("Not found", { status: 404, headers: { ...COMMON_HEADERS, "Content-Type": "text/plain; charset=utf-8" } });
      const headers = { ...COMMON_HEADERS, "Content-Type": a.contentType, ETag: a.etag, "Cache-Control": "no-cache" };
      if (req.headers.get("if-none-match") === a.etag) return new Response(null, { status: 304, headers });
      return new Response(req.method === "HEAD" ? null : a.body, { headers });
    } catch (e) {
      if (e instanceof HttpError) return err(e);
      console.error(e);
      return err(new HttpError(500, "internal"));
    }
  }

  if (opts.ticker !== false) startTicker();

  return {
    state,
    fetch,
    emit,
    devSession,
    isLocked: () => sessions.size === 0,
    /** true ends every session; false opens devSession again. */
    setLocked: (v: boolean) => {
      if (v) sessions.clear();
      else sessions.add(devSession);
    },
    stop() {
      for (const t of timers) clearTimeout(t);
      timers.clear();
      for (const c of clients) {
        try {
          c.close();
        } catch {
          /* closed already */
        }
      }
      clients.clear();
    },
  };
}

const EPSS_FALLBACK: Record<string, number> = { "CVE-2014-0160": 0.94489, "CVE-2023-4966": 0.94319, "CVE-2024-3400": 0.94301, "CVE-2023-34362": 0.9422, "CVE-2021-34527": 0.94275, "CVE-2024-21762": 0.9264, "CVE-2023-20198": 0.9418, "CVE-2023-38831": 0.9384 };

if (import.meta.main) {
  const app = createMockApp({ locked: process.env.CZUJKA_MOCK_LOCKED === "1" });
  const server = Bun.serve({ hostname: "127.0.0.1", port: MOCK_PORT, idleTimeout: 0, fetch: app.fetch });
  console.log(`Czujka mock: http://127.0.0.1:${server.port}/login?code=dev  (Ctrl+C stops)`);
  const stop = () => {
    app.stop();
    server.stop(true);
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
