// REST API (docs/API.md). Thin: validate input, call a module, return its data. Codes, not sentences.

import { homedir, platform } from "node:os";
import { DEFAULT_SETTINGS, LIMITS, VERSION, type Settings } from "../core/config.ts";
import type { AdvisorySearch, FindingQuery, McpModule, Modules } from "../core/contracts.ts";
import { logEvent, parseJson, setSetting } from "../core/db.ts";
import { resolveEcosystem } from "../core/ecosystems.ts";
import { CzujkaError, FINDING_FIX_REASONS, type EventKind, type EolRow, type FindingKind, type FindingStatus, type KevRow, type PackageQuery, type Priority, type Severity } from "../core/types.ts";
import { listDirs } from "./fsdirs.ts";
import { empty, json } from "./respond.ts";
import type { CacheDirCheck } from "../platform/harden.ts";
import { ORDER_STATUSES } from "../engine/orders.ts";
import { composeGate, compositeSummary, gateView, scanComposite } from "../engine/composite.ts";
import {
  checkUntil,
  invalid,
  isPlainObject,
  onlyKeys,
  optBool,
  optEnum,
  optString,
  PRIORITIES,
  reqObject,
  reqString,
  SEVERITIES,
  validateGuidelines,
  validateIgnoreInput,
  validateProjectInput,
  validateSettingsPatch,
} from "./validate.ts";

export type Actor = "panel" | "cli";

export interface RouteCtx {
  req: Request;
  url: URL;
  params: Record<string, string>;
  actor: Actor;
  /** Who holds streams and tickets: "s:<session hash>" for a panel session, "token" for bearer clients. */
  owner: string;
  /** U-05: token generation the request was authenticated under (from the ticket for a ticket-opened stream). */
  gen: number;
  body: unknown;
}

/** none: open; user: session or token; bearer: token only; ticket: session, token or a one-time stream ticket. */
export type AuthMode = "none" | "user" | "bearer" | "ticket";

export interface Route {
  method: string;
  parts: string[];
  auth: AuthMode;
  /** Long-running: the idle timeout is lifted for this request. */
  long?: boolean;
  handler: (c: RouteCtx) => Promise<unknown> | unknown;
}

export interface RouteDeps {
  modules: Modules;
  mcp: McpModule;
  /** T-02, U-05: an event stream that ends when the credential behind owner (token: generation gen) ends. */
  openStream(req: Request, owner: string, gen: number): Response;
  issueLoginCode(): string;
  baseUrl(): string;
  /** HMAC proof for a ping nonce; null when the nonce is malformed. Never rate limited (N-09). */
  pingProof(nonce: string): string | null;
  issueTicket(owner: string, gen: number): { ticket: string; expiresInMs: number };
  /** New token; ends every panel session, stream ticket and every event stream; logs auth.token_rotated (admin) with counts. */
  rotateToken(actor: string): void;
  /** T-07: creates, tightens and checks a cache folder (platform/harden.ts prepareCacheDir). */
  prepareCacheDir(dir: string): Promise<CacheDirCheck>;
}

// ---------------------------------------------------------------- query helpers

function qStr(url: URL, key: string, max = 500): string | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  if (v.length > max || v.includes("\u0000")) throw invalid(key, "too_long");
  return v;
}

function qInt(url: URL, key: string, min: number, max: number): number | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  if (!/^-?\d{1,15}$/.test(v)) throw invalid(key, "integer_expected");
  const n = Number(v);
  if (n < min || n > max) throw invalid(key, "out_of_range");
  return n;
}

function qNum(url: URL, key: string, min: number, max: number): number | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw invalid(key, "out_of_range");
  return n;
}

function qBool(url: URL, key: string): boolean | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  throw invalid(key, "boolean_expected");
}

function qEnum<T extends string>(url: URL, key: string, values: readonly T[]): T | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  if (!(values as readonly string[]).includes(v)) throw invalid(key, "enum_expected");
  return v as T;
}

function qList<T extends string>(url: URL, key: string, values: readonly T[]): T[] | undefined {
  const v = url.searchParams.get(key);
  if (v === null || v === "") return undefined;
  const parts = v.split(",").map((s) => s.trim()).filter(Boolean);
  for (const p of parts) if (!(values as readonly string[]).includes(p)) throw invalid(key, "enum_expected");
  return parts as T[];
}

function qDate(url: URL, key: string): string | undefined {
  const v = qStr(url, key, 10);
  if (v !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(v)) throw invalid(key, "date_expected");
  return v;
}

function paging(url: URL): { limit: number; offset: number } {
  return { limit: qInt(url, "limit", 1, LIMITS.maxPageSize) ?? 50, offset: qInt(url, "offset", 0, 10_000_000) ?? 0 };
}

function intParam(c: RouteCtx, key: string): number {
  const v = c.params[key] ?? "";
  if (!/^\d{1,15}$/.test(v)) throw new CzujkaError("request.invalid", 400, { field: key, reason: "integer_expected" });
  return Number(v);
}

function idParam(c: RouteCtx, key: string, max = 200): string {
  const v = c.params[key] ?? "";
  if (!v || v.length > max || /[\u0000-\u001f]/.test(v)) throw new CzujkaError("request.invalid", 400, { field: key, reason: "invalid" });
  return v;
}

const FINDING_STATUSES: readonly FindingStatus[] = ["open", "acknowledged", "ignored", "fixed"];
const FINDING_KINDS: readonly FindingKind[] = ["vulnerability", "malicious", "eol", "config"];
const EVENT_KINDS: readonly EventKind[] = ["outbound", "mcp", "scan", "feed", "security", "notify", "selfcheck", "admin"];

function likeArg(s: string): string {
  return `%${s.replace(/[\\%_]/g, (m) => `\\${m}`)}%`;
}

/**
 * N-06: settings whose change in the given direction weakens the protection. Reviewed list (docs/API.md):
 * mcp.requireToken true -> false opens MCP over HTTP to every local program: token only. Not weakeners of the
 * protection: feeds.autoUpdate (offline mode is a user right and answers report data age), notify.* and scan.*
 * (comfort; the gate does not depend on them), mcp.maxDetailChars (quoted text either way), ui.*, cache.maxMb and
 * cache.maxAgeDays (re-creatable data). selfcheck.everyHours is capped at 168 (once a week) by validation.
 * T-07: cache.dir set to a folder (not back to the default "") needs the token too: archives read from that folder
 * decide the gate. The folder is also created, tightened and checked before the change is stored (prepareCacheDir).
 */
export function weakeningSettings(patch: Partial<Settings>, current: <K extends keyof Settings>(k: K) => Settings[K]): string[] {
  const out: string[] = [];
  if (patch["mcp.requireToken"] === false && current("mcp.requireToken") !== false) out.push("mcp.requireToken");
  const dir = patch["cache.dir"];
  if (typeof dir === "string" && dir !== "" && dir !== current("cache.dir")) out.push("cache.dir");
  return out;
}

function allSettings(m: Modules): Settings {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(DEFAULT_SETTINGS) as Array<keyof Settings>) out[k] = m.core.setting(k);
  return out as unknown as Settings;
}

// ---------------------------------------------------------------- routes

export function buildRoutes(d: RouteDeps): Route[] {
  const m = d.modules;
  const db = m.core.db;
  const now = () => m.core.now();
  const routes: Route[] = [];
  const add = (method: string, path: string, auth: AuthMode, handler: Route["handler"], long = false) =>
    routes.push({ method, parts: path.split("/").filter(Boolean), auth, handler, long });

  // ---- session
  // S-05: with ?nonce= the answer proves that this server holds the token, so clients never send the token to a
  // program that merely took the port. Without nonce: as before (no proof).
  add("GET", "/api/v1/ping", "none", (c) => {
    const nonce = c.url.searchParams.get("nonce");
    if (nonce === null) return { name: "czujka", version: VERSION, ok: true };
    const proof = d.pingProof(nonce);
    if (proof === null) throw invalid("nonce", "base64url_16_64_bytes");
    return { name: "czujka", version: VERSION, ok: true, proof };
  });
  add("POST", "/api/v1/auth/code", "bearer", () => {
    const code = d.issueLoginCode();
    return { code, url: `${d.baseUrl()}/login?code=${code}` };
  });
  // S-10, N-06: new token; the old one stops working at once, and every panel session and stream ticket ends with
  // it (the panel signs in again through `czujka open`). Token only: a session cannot end the others. Clients
  // connected over HTTP must be connected again (`czujka connect <id> --http`).
  add("POST", "/api/v1/auth/token/rotate", "bearer", (c) => {
    d.rotateToken(c.actor);
    return { rotated: true };
  });
  add("GET", "/api/v1/session", "user", () => ({ authenticated: true, version: VERSION, settings: allSettings(m), platform: platform(), home: homedir() }));

  // ---- overview and projects
  add("GET", "/api/v1/overview", "user", () => m.engine.overview());
  // stale per project within a time budget (null = not checked this time): the panel never shows green for it
  add("GET", "/api/v1/projects", "user", () => ({ items: m.engine.listProjects({ stale: true }) }));
  add("POST", "/api/v1/projects", "user", (c) => json(m.engine.registerProject(validateProjectInput(c.body, now(), false), c.actor), 201));
  // gate: the composite gate (T-01, U-01) as the agent's project_status gives it, with the projects around and inside
  add("GET", "/api/v1/projects/:id", "user", (c) => {
    const st = m.engine.getProject(idParam(c, "id"));
    return { ...st, gate: gateView(composeGate(m.engine, st, { forced: st.stale === true ? ["project.stale"] : [] })) };
  });
  add("PATCH", "/api/v1/projects/:id", "user", (c) => m.engine.updateProject(idParam(c, "id"), validateProjectInput(c.body, now(), true), c.actor));
  add("DELETE", "/api/v1/projects/:id", "user", (c) => {
    m.engine.deleteProject(idParam(c, "id"), c.actor);
    return empty(204);
  });
  add(
    "POST",
    "/api/v1/projects/:id/scan",
    "user",
    async (c) => {
      // U-23: confirmVanished accepts that files with findings are gone. The engine refuses it for agent actors.
      const o = c.body === undefined || c.body === null ? {} : reqObject(c.body);
      onlyKeys(o, ["confirmVanished"]);
      const confirmVanished = optBool(o, "confirmVanished") ?? false;
      // T-01, U-01: the projects around and inside are scanned again too and their gates close this one, exactly
      // as MCP scan_project and czujka scan answer (engine/composite.ts)
      const done = await scanComposite(m, idParam(c, "id"), c.actor, confirmVanished ? { confirmVanished: true } : {});
      return compositeSummary(done);
    },
    true,
  );
  add("PUT", "/api/v1/projects/:id/guidelines", "user", (c) => m.engine.setGuidelines(idParam(c, "id"), validateGuidelines(c.body, now(), { allowIgnores: true }), c.actor));
  add("POST", "/api/v1/projects/:id/ignores", "user", (c) => m.engine.addIgnore(idParam(c, "id"), validateIgnoreInput(c.body, now()), c.actor));
  add("DELETE", "/api/v1/projects/:id/ignores/:ruleId", "user", (c) => {
    const id = idParam(c, "id");
    const ruleId = idParam(c, "ruleId");
    const g = m.engine.getProject(id).project.guidelines ?? {};
    const ignores = g.ignores ?? [];
    if (!ignores.some((r) => r.id === ruleId)) throw new CzujkaError("ignore.not_found", 404, { id: ruleId });
    return m.engine.setGuidelines(id, { ...g, ignores: ignores.filter((r) => r.id !== ruleId) }, c.actor);
  });
  add("GET", "/api/v1/projects/:id/components", "user", (c) => {
    const eco = qStr(c.url, "ecosystem", 64);
    return m.engine.listComponents(idParam(c, "id"), { q: qStr(c.url, "q", 200), ecosystem: eco ? (resolveEcosystem(eco)?.id ?? eco) : undefined, ...paging(c.url) });
  });
  add("GET", "/api/v1/projects/:id/sbom", "user", (c) => {
    const id = idParam(c, "id");
    const fname = `czujka-${id.replace(/[^A-Za-z0-9_-]/g, "_")}.cdx.json`;
    return json(m.engine.sbom(id), 200, { "Content-Disposition": `attachment; filename="${fname}"` });
  });
  add("POST", "/api/v1/system/scan", "user", (c) => m.engine.scanSystem(c.actor), true);
  add("GET", "/api/v1/fs/dirs", "user", (c) => listDirs(c.url.searchParams.get("path") ?? ""));

  // ---- findings
  add("GET", "/api/v1/findings", "user", (c) => {
    const pid = qStr(c.url, "project", 4096);
    const q: FindingQuery = {
      projectId: pid,
      status: qList(c.url, "status", FINDING_STATUSES),
      priority: qList(c.url, "priority", PRIORITIES),
      kind: qList(c.url, "kind", FINDING_KINDS),
      fixReason: qList(c.url, "fixReason", FINDING_FIX_REASONS),
      q: qStr(c.url, "q", 200),
      overdue: qBool(c.url, "overdue"),
      sort: qEnum(c.url, "sort", ["priority", "due", "firstSeen", "severity"] as const),
      ...paging(c.url),
    };
    return withOrders(m.engine.listFindings(q));
  });
  add("GET", "/api/v1/findings/:id", "user", (c) => m.engine.getFinding(intParam(c, "id")));
  add("PATCH", "/api/v1/findings/:id", "user", (c) => {
    const o = reqObject(c.body);
    onlyKeys(o, ["status", "reason", "until"]);
    if (o.status === "fixed") throw new CzujkaError("finding.status_forbidden", 400, { status: "fixed" });
    const status = optEnum(o, "status", ["acknowledged", "ignored", "open"] as const);
    if (!status) throw invalid("status", "required");
    const reason = optString(o, "reason", 1000, 3);
    let until: string | undefined;
    if (status === "ignored") {
      if (!reason) throw invalid("reason", "required");
      until = checkUntil(o.until, now());
    } else if (o.until !== undefined) until = checkUntil(o.until, now());
    return m.engine.setFindingStatus(intParam(c, "id"), status, { reason, until }, c.actor);
  });

  // ---- work orders ("Zleć wdrożenie"): a person creates and cancels them; agents read them (hook, MCP)
  const orders = () => {
    if (!m.engine.orders) throw new CzujkaError("order.unavailable", 501);
    return m.engine.orders;
  };
  const withOrders = <P extends { items: Array<{ id: number }> }>(page: P): P => {
    const o = m.engine.orders;
    if (!o) return page;
    const map = o.activeByFinding(page.items.map((f) => f.id));
    return { ...page, items: page.items.map((f) => (map.has(f.id) ? { ...f, order: map.get(f.id) } : f)) };
  };
  add("GET", "/api/v1/orders", "user", (c) => {
    const project = qStr(c.url, "project", 200);
    const path = qStr(c.url, "path", 4096);
    const status = qList(c.url, "status", ORDER_STATUSES);
    const limit = qNum(c.url, "limit", 1, 500);
    return { items: orders().list({ projectId: project, path, status, limit }) };
  });
  add("GET", "/api/v1/orders/:id", "user", (c) => orders().get(intParam(c, "id")));
  add("POST", "/api/v1/orders", "user", (c) => {
    const o = reqObject(c.body);
    onlyKeys(o, ["findingIds", "targetVersion", "note"]);
    if (!Array.isArray(o.findingIds) || !o.findingIds.length || o.findingIds.length > 200 || !o.findingIds.every((x) => Number.isInteger(x) && (x as number) > 0)) throw invalid("findingIds", "int_list_1_200");
    return json(orders().create({ findingIds: o.findingIds as number[], targetVersion: optString(o, "targetVersion", 200), note: optString(o, "note", 2000) }, c.actor), 201);
  });
  add("POST", "/api/v1/orders/:id/cancel", "user", (c) => orders().cancel(intParam(c, "id"), c.actor));

  // ---- public data
  add("GET", "/api/v1/advisories", "user", (c) => {
    const eco = qStr(c.url, "ecosystem", 64);
    const s: AdvisorySearch = {
      q: qStr(c.url, "q", 300),
      ecosystem: eco ? (resolveEcosystem(eco)?.id ?? eco) : undefined,
      package: qStr(c.url, "package", 300),
      severity: qList(c.url, "severity", SEVERITIES) as Severity[] | undefined,
      kev: qBool(c.url, "kev"),
      malicious: qBool(c.url, "malicious"),
      epssMin: qNum(c.url, "epssMin", 0, 1),
      cwe: qStr(c.url, "cwe", 20),
      source: qStr(c.url, "source", 20),
      publishedFrom: qDate(c.url, "publishedFrom"),
      publishedTo: qDate(c.url, "publishedTo"),
      modifiedFrom: qDate(c.url, "modifiedFrom"),
      affectsMe: qBool(c.url, "affectsMe"),
      sort: qEnum(c.url, "sort", ["relevance", "published", "modified", "severity", "epss"] as const),
      order: qEnum(c.url, "order", ["asc", "desc"] as const),
      ...paging(c.url),
    };
    return m.engine.searchAdvisories(s);
  });
  add("GET", "/api/v1/advisories/:id", "user", (c) => {
    const a = m.engine.getAdvisory(idParam(c, "id", 100));
    if (!a) throw new CzujkaError("advisory.not_found", 404, {});
    return a;
  });
  add("GET", "/api/v1/packages/:ecosystem/*name", "user", (c) => {
    const eco = resolveEcosystem(idParam(c, "ecosystem", 64));
    if (!eco) throw new CzujkaError("ecosystem.unknown", 400, {});
    return m.engine.packageHistory(eco.id, idParam(c, "name", 300));
  });
  add("POST", "/api/v1/check", "user", (c) => {
    const o = reqObject(c.body);
    onlyKeys(o, ["packages"]);
    if (!Array.isArray(o.packages) || o.packages.length === 0) throw invalid("packages", "array_expected");
    if (o.packages.length > LIMITS.maxBatchPackages) throw invalid("packages", "too_many");
    const qs: PackageQuery[] = o.packages.map((p, i) => {
      const r = reqObject(p, `packages[${i}]`);
      onlyKeys(r, ["ecosystem", "name", "version"], `packages[${i}]`);
      const version = r.version === null ? null : optString(r, "version", 128, 1);
      return { ecosystem: reqString(r, "ecosystem", 64), name: reqString(r, "name", 300), version: version ?? null };
    });
    return { items: m.engine.checkPackages(qs) };
  });
  add("GET", "/api/v1/tech", "user", (c) => {
    const name = qStr(c.url, "name", 100);
    if (!name) throw invalid("name", "required");
    return m.engine.checkTechnology(name, qStr(c.url, "version", 64) ?? null);
  });
  add("GET", "/api/v1/eol", "user", (c) => {
    // Contract gap: no engine method for EOL browsing; read-only query on public tables.
    const q = qStr(c.url, "q", 100);
    const rows = q
      ? db.query<{ product: string; label: string; category: string | null }, [string, string, string]>("SELECT product, label, category FROM eol_product WHERE product LIKE ?1 ESCAPE '\\' OR label LIKE ?2 ESCAPE '\\' OR aliases LIKE ?3 ESCAPE '\\' ORDER BY product LIMIT 50").all(likeArg(q), likeArg(q), likeArg(q))
      : db.query<{ product: string; label: string; category: string | null }, []>("SELECT product, label, category FROM eol_product ORDER BY product LIMIT 50").all();
    const cyc = db.query<Record<string, unknown>, [string]>("SELECT * FROM eol WHERE product = ? ORDER BY release_date DESC LIMIT 200");
    return {
      items: rows.map((r) => ({
        product: r.product,
        label: r.label,
        category: r.category,
        cycles: cyc.all(r.product).map(
          (x): EolRow => ({
            product: String(x.product),
            cycle: String(x.cycle),
            label: (x.label as string | null) ?? null,
            releaseDate: (x.release_date as string | null) ?? null,
            eolFrom: (x.eol_from as string | null) ?? null,
            isEol: Boolean(x.is_eol),
            isMaintained: Boolean(x.is_maintained),
            lts: Boolean(x.lts),
            latest: (x.latest as string | null) ?? null,
            latestDate: (x.latest_date as string | null) ?? null,
            link: (x.link as string | null) ?? null,
          }),
        ),
      })),
    };
  });
  add("GET", "/api/v1/kev", "user", (c) => {
    // Contract gap: no engine method for KEV browsing; read-only query on public tables.
    const q = qStr(c.url, "q", 200);
    const ransomware = qBool(c.url, "ransomware");
    const { limit, offset } = paging(c.url);
    const where: string[] = [];
    const args: Array<string | number> = [];
    if (q) {
      where.push("(k.cve_id LIKE ? ESCAPE '\\' OR k.vendor LIKE ? ESCAPE '\\' OR k.product LIKE ? ESCAPE '\\' OR k.name LIKE ? ESCAPE '\\')");
      args.push(likeArg(q), likeArg(q), likeArg(q), likeArg(q));
    }
    if (ransomware !== undefined) {
      where.push("k.ransomware = ?");
      args.push(ransomware ? 1 : 0);
    }
    const w = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const total = db.query<{ n: number }, Array<string | number>>(`SELECT count(*) AS n FROM kev k ${w}`).get(...args)?.n ?? 0;
    const rows = db.query<Record<string, unknown>, Array<string | number>>(`SELECT k.*, e.score AS epss_score, e.percentile AS epss_pct FROM kev k LEFT JOIN epss e ON e.cve_id = k.cve_id ${w} ORDER BY k.date_added DESC, k.cve_id LIMIT ? OFFSET ?`).all(...args, limit, offset);
    const items = rows.map((r) => {
      const row: KevRow = {
        cveId: String(r.cve_id),
        vendor: String(r.vendor),
        product: String(r.product),
        name: String(r.name),
        dateAdded: String(r.date_added),
        dueDate: (r.due_date as string | null) ?? null,
        ransomware: Boolean(r.ransomware),
        requiredAction: (r.required_action as string | null) ?? null,
        notes: (r.notes as string | null) ?? null,
      };
      return { ...row, epss: r.epss_score === null || r.epss_score === undefined ? null : { score: Number(r.epss_score), percentile: Number(r.epss_pct) } };
    });
    return { items, total, limit, offset };
  });
  add("GET", "/api/v1/stats", "user", () => m.engine.stats());
  add("GET", "/api/v1/rules", "user", () => ({ items: m.scanner.rules() }));
  add("GET", "/api/v1/saved-queries", "user", () => ({
    items: db
      .query<{ id: number; name: string; query: string; created_at: number }, []>("SELECT id, name, query, created_at FROM saved_query ORDER BY created_at DESC LIMIT 200")
      .all()
      .map((r) => ({ id: r.id, name: r.name, query: parseJson<unknown>(r.query, {}), createdAt: r.created_at })),
  }));
  add("POST", "/api/v1/saved-queries", "user", (c) => {
    const o = reqObject(c.body);
    onlyKeys(o, ["name", "query"]);
    const name = reqString(o, "name", 100);
    if (!isPlainObject(o.query)) throw invalid("query", "object_expected");
    const text = JSON.stringify(o.query);
    if (text.length > 10_000) throw invalid("query", "too_long");
    const count = db.query<{ n: number }, []>("SELECT count(*) AS n FROM saved_query").get()?.n ?? 0;
    if (count >= 200) throw new CzujkaError("saved_query.limit", 409, { max: 200 });
    const t = now();
    const row = db.query<{ id: number }, [string, string, number]>("INSERT INTO saved_query (name, query, created_at) VALUES (?, ?, ?) RETURNING id").get(name, text, t);
    return json({ id: row?.id ?? null, name, query: o.query, createdAt: t }, 201);
  });
  add("DELETE", "/api/v1/saved-queries/:id", "user", (c) => {
    const res = db.run("DELETE FROM saved_query WHERE id = ?", [intParam(c, "id")]);
    if (res.changes === 0) throw new CzujkaError("saved_query.not_found", 404, {});
    return empty(204);
  });

  // ---- feeds, audit, self-check, settings
  add("GET", "/api/v1/feeds", "user", () => ({ items: m.feeds.list(), busy: m.feeds.isBusy(), cache: m.feeds.cacheInfo() }));
  add("POST", "/api/v1/feeds/update", "user", (c) => {
    const o = c.body === undefined || c.body === null ? {} : reqObject(c.body);
    onlyKeys(o, ["feedId", "force", "acceptShrink"]);
    const feedId = optString(o, "feedId", 100, 1);
    const force = optBool(o, "force") ?? false;
    // U-24: accepting a drop in the number of records is a decision about one named source, made by a person
    // (panel session or the CLI). There is no MCP tool for it and it never applies to "update all".
    const acceptShrink = optBool(o, "acceptShrink") ?? false;
    if (acceptShrink && !feedId) throw invalid("feedId", "required");
    if (feedId && !m.feeds.list().some((f) => f.id === feedId)) throw new CzujkaError("feed.not_found", 404, {});
    if (m.feeds.isBusy()) throw new CzujkaError("feeds.busy", 409, {});
    logEvent(db, "admin", "feeds.update_requested", { feedId: feedId ?? null, force, acceptShrink }, { actor: c.actor });
    const job = feedId ? m.feeds.update(feedId, acceptShrink ? { force: true, acceptShrink: true, actor: c.actor } : { force }) : m.feeds.updateAll({ force });
    Promise.resolve(job).catch((e: unknown) => m.core.log.error("feeds_update_failed", { error: e instanceof Error ? e.message : String(e) }));
    return json({ started: true }, 202);
  });
  add("PATCH", "/api/v1/feeds/:id", "user", (c) => {
    const o = reqObject(c.body);
    onlyKeys(o, ["enabled"]);
    const enabled = optBool(o, "enabled");
    if (enabled === undefined) throw invalid("enabled", "required");
    return m.feeds.setEnabled(idParam(c, "id", 100), enabled, "user");
  });
  add("POST", "/api/v1/feeds/cache/clean", "user", (c) => {
    const o = c.body === undefined || c.body === null ? {} : reqObject(c.body);
    onlyKeys(o, ["all"]);
    return m.feeds.cleanCache({ all: optBool(o, "all") ?? false });
  });
  // Undo snapshots of the public data (feeds/snapshot.ts). Going back is a person's decision, made in a panel
  // session or with the CLI token after an explicit confirmation: there is no MCP tool for it.
  add("GET", "/api/v1/db/snapshots", "user", () => m.feeds.snapshots());
  add(
    "POST",
    "/api/v1/db/rollback",
    "user",
    async (c) => {
      const o = reqObject(c.body);
      onlyKeys(o, ["confirm"]);
      if (optBool(o, "confirm") !== true) throw invalid("confirm", "required");
      logEvent(db, "admin", "db.rollback_requested", {}, { actor: c.actor });
      return await m.feeds.rollback({ actor: c.actor });
    },
    true,
  );
  add("GET", "/api/v1/sources", "user", () => ({ items: m.feeds.sources() }));
  add("GET", "/api/v1/events", "user", (c) => ({ items: m.engine.listEvents({ kind: qEnum(c.url, "kind", EVENT_KINDS), limit: qInt(c.url, "limit", 1, LIMITS.maxPageSize) ?? 100, beforeId: qInt(c.url, "beforeId", 1, Number.MAX_SAFE_INTEGER) }) }));
  add("GET", "/api/v1/notifications", "user", (c) => ({ items: m.engine.listNotifications({ unread: qBool(c.url, "unread"), limit: qInt(c.url, "limit", 1, LIMITS.maxPageSize) ?? 50 }) }));
  add("POST", "/api/v1/notifications/read", "user", (c) => {
    const o = c.body === undefined || c.body === null ? {} : reqObject(c.body);
    onlyKeys(o, ["ids"]);
    let ids: number[] | undefined;
    if (o.ids !== undefined) {
      if (!Array.isArray(o.ids) || o.ids.length > 1000 || !o.ids.every((x) => typeof x === "number" && Number.isInteger(x) && x > 0)) throw invalid("ids", "array_expected");
      ids = o.ids as number[];
    }
    m.engine.markNotificationsRead(ids);
    return empty(204);
  });
  add("GET", "/api/v1/selfcheck", "user", () => m.selfcheck.last() ?? { status: "never" });
  add("POST", "/api/v1/selfcheck/run", "user", () => m.selfcheck.run(), true);
  add("GET", "/api/v1/settings", "user", () => allSettings(m));
  add("PATCH", "/api/v1/settings", "user", async (c) => {
    const patch = validateSettingsPatch(c.body);
    // U-11d: the current cache.dir sent back unchanged (the panel saves the whole form) is a no-op. Re-resolving it
    // would store wherever the folder points now (a junction swapped in after it was accepted) without the token.
    if (typeof patch["cache.dir"] === "string" && patch["cache.dir"] !== "" && patch["cache.dir"] === m.core.setting("cache.dir")) delete (patch as Record<string, unknown>)["cache.dir"];
    const keys = Object.keys(patch);
    // N-06: a change that weakens the protection needs the token (CLI: `czujka settings set`), not a panel session:
    // a session taken over with a leaked token must not switch the token off for MCP.
    const weakens = weakeningSettings(patch, (k) => m.core.setting(k));
    if (weakens.length && c.actor !== "cli") throw new CzujkaError("settings.token_required", 403, { keys: weakens });
    // T-07: a new cache folder is created, tightened and checked now; on any failure nothing is stored.
    const dir = patch["cache.dir"];
    if (typeof dir === "string" && dir !== "") {
      const r = await d.prepareCacheDir(dir);
      if (!r.ok) {
        logEvent(db, "security", "settings.cache_dir_refused", { reason: r.reason, errors: r.errors, paths: r.insecure }, { actor: c.actor, level: "warn" });
        throw new CzujkaError("settings.cache_dir_refused", 400, { field: "cache.dir", reason: r.reason });
      }
      (patch as Record<string, unknown>)["cache.dir"] = r.real;
      // U-11: files Czujka did not put there are never used, but the person should know they are there
      if (r.foreign?.length) logEvent(db, "security", "daemon.cache_foreign", { paths: r.foreign.slice(0, 20), count: r.foreignCount ?? r.foreign.length, source: "settings" }, { actor: c.actor, level: "warn" });
    }
    for (const k of keys) setSetting(db, k, (patch as Record<string, unknown>)[k]);
    if (keys.length) logEvent(db, "admin", "settings.changed", { keys }, { actor: c.actor, level: keys.includes("mcp.requireToken") ? "warn" : "info" });
    for (const k of keys) m.core.bus.emit("settings.changed", { key: k });
    return allSettings(m);
  });
  add("GET", "/api/v1/mcp/describe", "user", () => d.mcp.describe());

  // ---- agents and service
  const clientId = (c: RouteCtx) => {
    const id = idParam(c, "id", 64);
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(id)) throw new CzujkaError("request.invalid", 400, { field: "id", reason: "invalid" });
    return id;
  };
  add("GET", "/api/v1/clients", "user", async () => ({ items: await m.platform.clients.list() }));
  add("POST", "/api/v1/clients/:id/connect", "user", async (c) => {
    const o = c.body === undefined || c.body === null ? {} : reqObject(c.body);
    onlyKeys(o, ["transport", "withInstructions"]);
    const transport = optEnum(o, "transport", ["http", "stdio"] as const);
    const withInstructions = optBool(o, "withInstructions");
    const id = clientId(c);
    // U-02: an HTTP entry carries the token. A panel session never gets it: a manual client gets the snippet with a
    // placeholder (409 client.manual), any other client 403 client.token_required (`czujka connect <id> --http`).
    const redactToken = c.actor !== "cli";
    const res = await m.platform.clients.connect(id, { ...(transport ? { transport } : {}), ...(withInstructions !== undefined ? { withInstructions } : {}), ...(redactToken ? { redactToken } : {}) });
    logEvent(db, "admin", "client.connected", { client: id }, { actor: c.actor });
    return res;
  });
  add("POST", "/api/v1/clients/:id/disconnect", "user", async (c) => {
    const id = clientId(c);
    const res = await m.platform.clients.disconnect(id);
    logEvent(db, "admin", "client.disconnected", { client: id }, { actor: c.actor });
    return res;
  });
  add("GET", "/api/v1/service", "user", () => m.platform.autostart.status());
  add("POST", "/api/v1/service/install", "user", async (c) => {
    await m.platform.autostart.install();
    logEvent(db, "admin", "service.installed", {}, { actor: c.actor });
    return m.platform.autostart.status();
  });
  add("POST", "/api/v1/service/uninstall", "user", async (c) => {
    await m.platform.autostart.uninstall();
    logEvent(db, "admin", "service.uninstalled", {}, { actor: c.actor });
    return m.platform.autostart.status();
  });

  // ---- live updates
  add("POST", "/api/v1/stream/ticket", "user", (c) => d.issueTicket(c.owner, c.gen));
  add("GET", "/api/v1/stream", "ticket", (c) => d.openStream(c.req, c.owner, c.gen), true);

  return routes;
}

/** Matches raw (still percent-encoded) path segments; params are decoded after matching. */
export function matchRoute(routes: Route[], segments: string[]): { byMethod: Map<string, { route: Route; params: Record<string, string> }> } {
  const byMethod = new Map<string, { route: Route; params: Record<string, string> }>();
  for (const r of routes) {
    const last = r.parts[r.parts.length - 1] ?? "";
    const wildcard = last.startsWith("*");
    const fixed = wildcard ? r.parts.length - 1 : r.parts.length;
    if (wildcard ? segments.length < r.parts.length : segments.length !== r.parts.length) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (let i = 0; i < fixed && ok; i++) {
      const p = r.parts[i]!;
      const s = segments[i]!;
      if (p.startsWith(":")) {
        const v = safeDecode(s);
        if (v === null || v === "") ok = false;
        else params[p.slice(1)] = v;
      } else if (p !== s) ok = false;
    }
    if (ok && wildcard) {
      const decoded = segments.slice(fixed).map(safeDecode);
      if (decoded.some((x) => x === null || x === "")) ok = false;
      else params[last.slice(1)] = decoded.join("/");
    }
    if (ok && !byMethod.has(r.method)) byMethod.set(r.method, { route: r, params });
  }
  return { byMethod };
}

function safeDecode(s: string): string | null {
  try {
    const v = decodeURIComponent(s);
    return v.includes("\u0000") ? null : v;
  } catch {
    return null;
  }
}
