// Project: light, commit gate, findings grouped by deadline, guidelines, scan with live progress.
// Specialist mode adds components, SBOM export, the accepted-risk register and guidelines as JSON.

import { h, mount, icon, shape } from "../lib/dom.js";
import { t, has, lang } from "../lib/i18n.js";
import { api, enc, ApiError } from "../lib/api.js";
import * as store from "../lib/store.js";
import { btn, busy, light, countChip, liveSection, emptyState, sectionHead, pageHead, dialog, confirmDialog, field, select, switchField, radioCards, toast, errorText, errorBox, progress, table, pager, chip, dl } from "../lib/ui.js";
import { describeDue, fmtRelative, fmtDate, fmtNumber, fmtDuration } from "../lib/format.js";
import { validateGuidelines, untilProblem, MAX_IGNORE_DAYS, incompleteScan, isStale, effectiveLight, scanWarnText, REVIEWED, DEFAULT_REVIEW_DAYS, localDay, addDaysTo, loosensGate, withFreshReview, withoutLoosening } from "../lib/data.js";
import { groupFindings, dueBucket, fetchAllPages, checkQueries } from "../lib/groups.js";
import { findingWhat, componentLabel, dueText } from "../lib/sentences.js";
import { safeVersions } from "../lib/check.js";
import { groupCard, findingCard, applySafeVersions, projectTitle, statusLabel, EXPOSURE_OPTS, CRITICALITY_OPTS } from "./parts.js";
import { prioBadge, kevChip, malChip, link } from "../lib/ui.js";

/** Ceiling of findings read for one project (pages of 200). */
const MAX_FINDINGS = 3000;
/** Findings closed as "withdrawn by source" shown in a project (newest first). */
const MAX_WITHDRAWN = 50;

const PRIOS = /** @type {const} */ (["P1", "P2", "P3", "P4"]);
/** Warnings of the last scan started in this tab, per project (the status route does not return them yet). */
const lastWarnings = new Map();
const GL_KEYS = ["note", "minSeverity", "relaxDevDependencies", "blockAt", "ecosystems", "exclude", "ignores", "disabledRules", "gateExemptEcosystems", "reviewBy"];

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  const id = ctx.params[0] ?? "";
  let target = Number(ctx.query.get("finding")) || null;
  let scanning = false;
  const root = h("div", { class: "stack stack--lg" });
  const scanBox = h("div", { "aria-live": "polite" });
  mount(ctx.el, root);

  const load = async () => {
    const [st, fs, wd] = await Promise.all([
      api.get("/projects/" + enc(id), undefined, ctx.signal),
      fetchAllPages((offset, limit) => api.get("/findings", { project: id, status: "open,acknowledged,ignored", sort: "priority", limit, offset }, ctx.signal), { max: MAX_FINDINGS }),
      // closed because the source withdrew the advisory: shown apart, nothing to do in the project
      api.get("/findings", { project: id, status: "fixed", fixReason: "advisory.withdrawn", sort: "firstSeen", limit: MAX_WITHDRAWN }, ctx.signal).catch(() => null),
    ]);
    return { st, findings: fs.items, total: fs.total, capped: fs.capped, withdrawn: Array.isArray(wd?.items) ? wd.items : [] };
  };

  /** @type {{ refresh: () => void }} */
  let live = { refresh: () => {} };
  const refresh = () => live.refresh();

  /** @param {{ confirmVanished?: boolean }} [opts] confirmVanished: a person confirmed that vanished files are gone (U-23) */
  async function scan(opts = {}) {
    if (scanning) return;
    scanning = true;
    showScan();
    try {
      const r = await api.post("/projects/" + enc(id) + "/scan", opts.confirmVanished ? { confirmVanished: true } : {});
      if (opts.confirmVanished) toast(t("gate.vanished.done"), { kind: "ok" });
      toast(t("project.scanDone", { components: r.components, n: r.newFindings, fixed: r.fixedFindings, time: fmtDuration(r.durationMs, lang()) }), { kind: r.status === "ok" ? "ok" : "info" });
      lastWarnings.set(id, Array.isArray(r.warnings) ? r.warnings : []);
      if (r.status === "ok") for (const w of (r.warnings ?? []).slice(0, 3)) toast(scanWarnText(w, t, has), { kind: "info" });
    } catch (e) {
      toast(errorText(e), { kind: "error" });
    } finally {
      scanning = false;
      mount(scanBox);
      refresh();
    }
  }

  /** Bar and step text of the scan shown now (scan.progress moves them). */
  let scanBar = /** @type {ReturnType<typeof progress> | null} */ (null);
  let scanStep = /** @type {HTMLElement | null} */ (null);

  function showScan() {
    const p = progress({ label: t("project.scanning") });
    scanBar = p;
    scanStep = h("span", { class: "subtle", text: t("project.scanningHint") });
    mount(scanBox, h("div", { class: "progress-line" }, h("div", { class: "progress-line__text" }, h("span", { text: t("project.scanning") }), scanStep), p.el));
  }

  /** @param {any} d scan.progress: { phase, done, total, percent } */
  function showProgress(d) {
    if (!scanBar || !scanBox.isConnected || !scanBox.firstChild) showScan();
    const percent = Number(d?.percent);
    if (Number.isFinite(percent)) scanBar?.set(Math.max(0, Math.min(100, percent)), 100);
    const phase = ["walk", "files", "match", "store"].includes(d?.phase) ? d.phase : null;
    if (scanStep && phase) {
      const L = lang();
      const step = t("project.scanPhase." + phase, { done: fmtNumber(Number(d.done) || 0, L), total: fmtNumber(Number(d.total) || 0, L) });
      scanStep.textContent = Number.isFinite(percent) ? t("project.scanPercent", { step, percent: Math.round(percent) }) : step;
    }
  }

  live = liveSection(
    root,
    load,
    (d) => {
      ctx.setTitle(projectTitle(d.st.project));
      const out = view(d, ctx, { refresh, scan, scanBox, target, scanning });
      target = null;
      return out;
    },
    { skeleton: "page", signal: ctx.signal },
  );

  return {
    /** @param {string} name @param {any} data */
    onEvent(name, data) {
      if (data?.projectId && data.projectId !== id) return;
      if (name === "scan.started" && !scanning) {
        scanning = true;
        showScan();
      } else if (name === "scan.progress") {
        scanning = true;
        showProgress(data);
      } else if (name === "scan.finished") {
        scanning = false;
        scanBar = null;
        scanStep = null;
        mount(scanBox);
        refresh();
      } else if (name === "project.changed" && data?.change === "deleted") {
        ctx.navigate("#/", true);
      } else if (["findings.changed", "project.changed", "stream.reconnected"].includes(name)) refresh();
    },
    /** @param {URLSearchParams} q */
    onQuery(q) {
      target = Number(q.get("finding")) || null;
      refresh();
      return true;
    },
  };
}

/**
 * @param {{ st: any, findings: any[], total: number, capped: boolean, withdrawn?: any[] }} d
 * @param {import("../app.js").ViewCtx} ctx
 * @param {{ refresh: () => void, scan: (opts?: { confirmVanished?: boolean }) => Promise<void>, scanBox: HTMLElement, target: number | null, scanning: boolean }} o
 */
function view(d, ctx, o) {
  const { st, findings } = d;
  const p = st.project;
  const now = ctx.now();
  const L = lang();
  const expert = store.get().mode === "expert";
  const scanState = incompleteScan(st);
  const stale = isStale(st);
  // An incomplete or failed scan never shows the green light: what was not read may hide anything. Files changed
  // after the last scan are not checked yet either, and a registered project around or inside that closes the
  // gate closes it here too (st.gate, the same composite gate the agent's scan_project answers).
  const composite = st.gate ?? null;
  const relatedCloses = !!composite && composite.blocked && !st.blocked;
  const own = effectiveLight(st);
  const lightKind = relatedCloses && own === "ok" ? "warn" : own;
  const scanBtn = btn(t("project.scan"), { icon: "i-refresh" });
  scanBtn.addEventListener("click", () => o.scan());
  if (o.scanning) scanBtn.disabled = true;

  const actions = [
    scanBtn,
    btn(t("project.guidelines"), { variant: "secondary", icon: "hx-i-ustawienia", onClick: () => guidelinesDialog(p, o.refresh) }),
    p.kind !== "system" ? btn(t("project.remove"), { variant: "ghost", icon: "i-trash", onClick: () => removeProject(p, ctx) }) : null,
  ].filter(Boolean);

  const head = pageHead({
    kicker: t("project.kind." + p.kind),
    title: projectTitle(p),
    titleNode: h("h1", { class: "page-title row row--wrap" }, light(lightKind, { label: false }), h("span", { text: projectTitle(p) })),
    lead: p.path ?? t("project.systemPath"),
    actions,
  });

  const facts = h(
    "div",
    { class: "row row--wrap" },
    light(lightKind),
    PRIOS.map((x) => countChip(x, st.open[x] ?? 0)),
    chip(t("exposure." + p.exposure), { title: t("exposure." + p.exposure + ".desc") }),
    chip(t("criticality." + p.criticality), { title: t("criticality." + p.criticality + ".desc") }),
    h("span", { class: "small subtle", text: p.lastScanAt ? t("project.scanned", { when: fmtRelative(p.lastScanAt, now, L) }) : t("project.neverScanned") }),
  );

  // a blockAt "never" past its review date no longer counts: the gate is back at P1 (src/engine/review.ts)
  const expiredKeys = new Set((st.reviews ?? []).filter((r) => r.expired).map((r) => r.key));
  const blockAt = expiredKeys.has("blockAt") ? "P1" : (p.guidelines?.blockAt ?? "P1");
  const gate = scanState
    ? incompleteGate(scanState, st.lastScanWarnings ?? p.lastScanWarnings ?? lastWarnings.get(p.id) ?? null, p, o, stale)
    : stale
      ? staleGate(st, blockAt, p, o)
      : h(
          "div",
          { class: "stack stack--sm" },
          h(
            "div",
            { class: ["gate", st.blocked || relatedCloses ? "gate--block" : "gate--pass"], role: "status" },
            shape(st.blocked || relatedCloses ? "alert" : "ok"),
            h("span", { class: "gate__text" }, h("strong", { text: st.blocked ? t("gate.blocked") : relatedCloses ? t("gate.related.blocked") : t("gate.pass") }), " ", h("span", { class: "muted", text: blockAt === "never" ? t("gate.never") : t("gate.rule", { prio: blockAt }) })),
          ),
          exemptNote(p),
        );
  const around = relatedBox(composite);
  const reviews = reviewsBox(p, st, o, now);

  const active = findings.filter((f) => f.status === "open" || f.status === "acknowledged");
  const ignored = findings.filter((f) => f.status === "ignored");
  const grouped = !expert || store.load("projectGrouped") === "1";
  const findingsSection = h(
    "section",
    { class: "section", "aria-labelledby": "pf-title" },
    sectionHead(t("project.findings"), expert ? [groupSwitch(grouped, o.refresh)] : [], "pf-title"),
    p.lastScanAt === null
      ? emptyState({ title: t("project.notScanned.title"), text: t("project.notScanned.text"), actions: [btn(t("project.scan"), { icon: "i-refresh", onClick: () => o.scan() })] })
      : !active.length
        ? scanState
          ? emptyState({ title: t(SCAN_STATE_TITLE[scanState]), text: t(SCAN_STATE_TEXT[scanState]), actions: [btn(t("project.scan"), { icon: "i-refresh", onClick: () => o.scan() })] })
          : emptyState({ title: t("project.clean.title"), text: t("project.clean.text") })
        : grouped
          ? groupedFindings(active, now, o, ctx.signal)
          : flatTable(active, now, o, ctx),
    d.capped ? h("p", { class: "small subtle", role: "status", text: t("project.shownOf", { shown: fmtNumber(findings.length, L), total: fmtNumber(d.total, L) }) }) : null,
    ignored.length
      ? fold(t("project.ignored", { n: ignored.length }), grouped ? groupFindings(ignored).map((g) => groupCard(g, { now, onChanged: o.refresh, targetId: o.target })) : [flatTable(ignored, now, o, ctx)], ignored.some((f) => f.id === o.target))
      : null,
    d.withdrawn?.length
      ? fold(t("project.withdrawn", { n: d.withdrawn.length }), d.withdrawn.map((f) => findingCard(f, { now, actions: false, target: f.id === o.target })), d.withdrawn.some((f) => f.id === o.target))
      : null,
  );

  const out = [head, facts, gate, around, reviews, o.scanBox, findingsSection].filter(Boolean);
  if (expert) out.push(expertSections(p, ctx, o.refresh));
  return out;
}

const SCAN_STATE_TITLE = { error: "project.scanFailed.title", partial: "project.scanIncomplete.title", data: "project.dataMissing.title", vanished: "project.vanished.title" };
const SCAN_STATE_TEXT = { error: "project.scanIncomplete.text", partial: "project.scanIncomplete.text", data: "project.dataMissing.text", vanished: "project.vanished.text" };
/** Warning codes a person may answer by exempting the ecosystem from the gate (no public data, or a feed they switched off). */
const EXEMPTABLE = new Set(["ecosystem.unknown", "feed_disabled_by_user"]);
/**
 * Warning codes that close the gate, name a file, and go away when that file is excluded (guidelines.exclude): the
 * walk drops an excluded file before it is read (src/scan/walk.ts), so no parser, rule or "unsupported" check sees
 * it. Left out on purpose: manifest.link_skipped and scan.reparse_point (reported before the exclude test), folder
 * codes (scan.dir_unreadable, scan.skipped_dir_not_probed, scan.limit_*: their "file" is a folder or nothing),
 * scan.timeout (the file is only the first one left), gitignore.* (the file is a .gitignore, not a dependency list),
 * manifest.include_too_deep (its file is reached only through a "-r" chain, which reads it whatever the excludes say).
 */
const SKIPPABLE = new Set([
  "manifest.unsupported",
  "lockfile.unsupported",
  "manifest.parse_failed",
  "manifest.unreadable",
  "manifest.partial",
  "manifest.include_missing",
  "file.too_large",
  "config.too_large",
  "rule.crashed",
]);
/** Warning codes answered on the Sources page. */
const FEED_CODES = new Set(["feed.missing", "feed.stale_error", "feed_disabled_by_user"]);

/**
 * Closed gate after a failed or incomplete scan, when a file with findings vanished, or when data is missing, with
 * the list of warnings (file, code, what happened) and, where a person may decide, what they can do about each.
 * @param {"partial" | "error" | "data" | "vanished"} state
 * @param {Array<{ code: string, file?: string, detail?: string }> | null} warnings
 * @param {any} p project
 * @param {{ refresh: () => void, scan: (opts?: { confirmVanished?: boolean }) => void }} o
 * @param {boolean} stale files changed after the last scan
 */
function incompleteGate(state, warnings, p, o, stale) {
  const list = Array.isArray(warnings) ? warnings.slice(0, 50) : null;
  const vanished = Array.isArray(warnings) ? warnings.filter((w) => w && w.code === "source.vanished") : [];
  return h(
    "div",
    { class: "gate-box stack stack--sm", role: "status" },
    h("div", { class: "gate gate--block" }, shape("alert"), h("span", { class: "gate__text" }, h("strong", { text: t(SCAN_STATE_TITLE[state]) }))),
    h("p", { class: "small", text: t(SCAN_STATE_TEXT[state]) }),
    stale ? staleNote(o) : null,
    list && list.length
      ? table({
          caption: t(SCAN_STATE_TITLE[state]),
          columns: [
            { label: t("project.warn.file"), cls: "col-id", render: (w) => h("span", { class: "mono small", text: w.file ?? "" }) },
            { label: t("project.warn.code"), cls: "col-id", render: (w) => h("span", { class: "mono small", text: w.code }) },
            { label: t("project.warn.what"), render: (w) => scanWarnText(w, t, has) },
            { label: t("project.warn.action"), render: (w) => warningActions(w, p, o, vanished) },
          ],
          rows: list,
        })
      : h("p", { class: "small subtle", text: t("project.scanIncomplete.none") }),
    exemptNote(p),
  );
}

/** One line with the scan button: files changed after the last scan. @param {{ scan: () => void }} o */
function staleNote(o) {
  return h("div", { class: "row row--wrap" }, shape("warn"), h("span", { class: "small", text: t("project.stale.title") }), btn(t("project.scan"), { variant: "secondary", size: "sm", icon: "i-refresh", onClick: () => o.scan() }));
}

/**
 * Files changed after the last scan (U-06): the stored gate is not an answer, so the panel never says "passes".
 * @param {any} st @param {string} blockAt @param {any} p @param {{ scan: () => void }} o
 */
function staleGate(st, blockAt, p, o) {
  return h(
    "div",
    { class: "gate-box stack stack--sm", role: "status" },
    h("div", { class: "gate gate--block" }, shape("warn"), h("span", { class: "gate__text" }, h("strong", { text: t("project.stale.title") }))),
    h("p", { class: "small", text: t(st.blocked ? "project.stale.textBlocked" : "project.stale.text") }),
    h("p", { class: "small muted", text: blockAt === "never" ? t("gate.never") : t("gate.rule", { prio: blockAt }) }),
    h("div", { class: "actions" }, btn(t("project.scan"), { icon: "i-refresh", onClick: () => o.scan() })),
    exemptNote(p),
  );
}

/**
 * One line under the gate that names the ecosystems a person exempted from it. Never silent. An exemption past its
 * review date no longer counts, so it is not named here (the exceptions box lists it as expired). @param {any} p
 */
function exemptNote(p) {
  const list = Array.isArray(p.guidelines?.gateExemptEcosystems) ? p.guidelines.gateExemptEcosystems : [];
  const until = p.guidelines?.reviewBy?.gateExemptEcosystems;
  if (typeof until !== "string" || until < localDay(Date.now())) return null;
  return list.length ? h("p", { class: "small", role: "note" }, shape("warn"), " ", t("gate.exempt.note", { list: list.join(", ") })) : null;
}

/**
 * T-01, U-01: registered projects around and inside this one, blocked and stale ones first. Their gates close this
 * one too, as they do for the agent's scan_project and for czujka scan.
 * @param {any} composite GET /projects/:id gate
 */
function relatedBox(composite) {
  const list = Array.isArray(composite?.related) ? composite.related : [];
  if (!list.length) return null;
  const more = Math.max(0, Number(composite.relatedTotal ?? list.length) - list.length);
  return h(
    "section",
    { class: "section", "aria-labelledby": "rel-title" },
    sectionHead(t("gate.related.title"), [], "rel-title"),
    h("p", { class: "small muted", text: t("gate.related.help") }),
    table({
      caption: t("gate.related.title"),
      columns: [
        { label: t("gate.related.project"), render: (r) => link("#/projects/" + enc(r.id), r.name) },
        { label: t("gate.related.relation"), render: (r) => t(r.relation === "inside" ? "gate.related.inside" : "gate.related.contains") },
        { label: t("gate.related.path"), cls: "col-id", render: (r) => h("span", { class: "mono small", text: r.path ?? "" }) },
        {
          label: t("gate.related.state"),
          render: (r) => (r.stale ? chip(t("gate.related.stale"), { kind: "warn" }) : r.blocked ? chip(t("gate.related.closed"), { kind: "mal", title: (r.blockReasons ?? []).join(", ") }) : chip(t("gate.related.passes"), { kind: "ok" })),
        },
      ],
      rows: list,
    }),
    more ? h("p", { class: "small subtle", text: t("gate.related.more", { n: more }) }) : null,
  );
}

/**
 * Exceptions that loosen the gate, each with its review date (Guidelines.reviewBy). Past the date the setting no
 * longer loosens the gate (fail closed) until a person renews it here or removes it. Agents cannot renew.
 * @param {any} p @param {any} st @param {{ scan: () => void }} o @param {number} now
 */
function reviewsBox(p, st, o, now) {
  const items = Array.isArray(st.reviews) ? st.reviews : [];
  if (!items.length) return null;
  const g = p.guidelines ?? {};
  const value = (/** @type {string} */ key) => {
    if (key === "blockAt") return t("gl.blockAt.never");
    if (key === "minSeverity") return t("gl.minSeverity.from", { sev: t("sev." + g.minSeverity) });
    const list = Array.isArray(g[key]) ? g[key] : [];
    return list.slice(0, 5).join(", ") + (list.length > 5 ? " " + t("review.more", { n: list.length - 5 }) : "");
  };
  const renewTo = addDaysTo(localDay(now), DEFAULT_REVIEW_DAYS);
  return h(
    "section",
    { class: "section", "aria-labelledby": "rev-title" },
    sectionHead(t("review.title"), [], "rev-title"),
    h("p", { class: "small muted", text: t("review.help") }),
    table({
      caption: t("review.title"),
      columns: [
        { label: t("review.setting"), render: (r) => h("span", { text: t("review.key." + r.key) }) },
        { label: t("review.value"), render: (r) => h("span", { class: r.key === "exclude" || r.key === "disabledRules" ? "mono small" : "small", text: value(r.key) }) },
        { label: t("review.until"), render: (r) => (r.until ? fmtDate(r.until, lang()) : t("review.noDate")) },
        { label: t("review.state"), render: (r) => (r.expired ? chip(t("review.expired"), { kind: "warn", title: t("review.expired.title") }) : chip(t("review.active"), { kind: "ok" })) },
        {
          label: t("review.actions"),
          render: (r) =>
            h(
              "div",
              { class: "row row--wrap" },
              btn(t("review.renew"), { variant: r.expired ? "secondary" : "ghost", size: "sm", attrs: { title: t("review.renew.title", { date: renewTo }) }, onClick: () => renewReview(p, r.key, renewTo, o) }),
              btn(t("review.remove"), { variant: "ghost", size: "sm", onClick: () => removeLoosening(p, r.key, o) }),
            ),
        },
      ],
      rows: items,
    }),
  );
}

/** A person renews one exception to date. @param {any} p @param {string} key @param {string} date @param {{ scan: () => void }} o */
async function renewReview(p, key, date, o) {
  const g = p.guidelines ?? {};
  await saveGuidelines(p, { ...g, reviewBy: { ...(g.reviewBy ?? {}), [key]: date } }, t("review.renewed", { setting: t("review.key." + key), date }), o);
}

/** A person removes one exception: the gate is strict again for it. @param {any} p @param {string} key @param {{ scan: () => void }} o */
async function removeLoosening(p, key, o) {
  const ok = await confirmDialog({ title: t("review.remove.title", { setting: t("review.key." + key) }), text: t("review.remove.text"), confirm: t("review.remove.confirm") });
  if (!ok) return;
  await saveGuidelines(p, withoutLoosening(p.guidelines ?? {}, key), t("review.removed", { setting: t("review.key." + key) }), o);
}

/**
 * What a person can do about one warning. Each choice is theirs alone: the agent cannot make it through MCP.
 * @param {{ code: string, file?: string, detail?: string }} w
 * @param {any} p
 * @param {{ refresh: () => void, scan: (opts?: { confirmVanished?: boolean }) => void }} o
 * @param {Array<{ code: string, file?: string, detail?: string }>} vanished every source.vanished warning of the scan
 */
function warningActions(w, p, o, vanished) {
  const out = [];
  if (FEED_CODES.has(w.code)) out.push(link("#/sources", t("gate.openSources")));
  if (EXEMPTABLE.has(w.code) && w.detail) out.push(btn(t("gate.exempt.action"), { variant: "ghost", size: "sm", onClick: () => exemptEcosystem(p, String(w.detail), o) }));
  if (SKIPPABLE.has(w.code) && w.file) out.push(btn(t("gate.skipFile.action"), { variant: "ghost", size: "sm", onClick: () => skipFile(p, String(w.file), o) }));
  if (w.code === "source.vanished" && w.file && p.kind === "repo") out.push(btn(t("gate.vanished.action"), { variant: "ghost", size: "sm", onClick: () => confirmVanished(vanished, o) }));
  return out.length ? h("div", { class: "row row--wrap" }, out) : null;
}

/**
 * U-23: a person confirms that files with open findings are gone for good. The server confirms every vanished file
 * of the scan at once, so the dialog names them all.
 * @param {Array<{ file?: string, detail?: string }>} vanished
 * @param {{ scan: (opts?: { confirmVanished?: boolean }) => void }} o
 */
async function confirmVanished(vanished, o) {
  const files = vanished.map((v) => String(v.file ?? "")).filter(Boolean);
  const shown = files.slice(0, 5).join(", ") + (files.length > 5 ? " " + t("gate.vanished.more", { n: files.length - 5 }) : "");
  const findings = vanished.reduce((sum, v) => sum + (Number(v.detail) || 0), 0);
  const ok = await confirmDialog({ title: t("gate.vanished.title", { n: files.length }), text: t("gate.vanished.text", { files: shown, findings }), confirm: t("gate.vanished.confirm"), danger: true });
  if (ok) o.scan({ confirmVanished: true });
}

/** @param {any} p @param {string} ecosystem @param {{ scan: () => void }} o */
async function exemptEcosystem(p, ecosystem, o) {
  const ok = await confirmDialog({ title: t("gate.exempt.title", { ecosystem }), text: t("gate.exempt.text", { ecosystem }), confirm: t("gate.exempt.confirm"), danger: true });
  if (!ok) return;
  const g = p.guidelines ?? {};
  const list = [...new Set([...(g.gateExemptEcosystems ?? []), ecosystem])];
  // a new decision: an exemption whose review date passed gets a fresh one, a running date stays
  await saveGuidelines(p, withFreshReview({ ...g, gateExemptEcosystems: list }, "gateExemptEcosystems", Date.now()), t("gate.exempt.saved", { ecosystem }), o);
}

/** @param {any} p @param {string} file @param {{ scan: () => void }} o */
async function skipFile(p, file, o) {
  const ok = await confirmDialog({ title: t("gate.skipFile.title"), text: t("gate.skipFile.text", { file }), confirm: t("gate.skipFile.confirm"), danger: true });
  if (!ok) return;
  const g = p.guidelines ?? {};
  const list = [...new Set([...(g.exclude ?? []), file])];
  await saveGuidelines(p, withFreshReview({ ...g, exclude: list }, "exclude", Date.now()), t("gate.skipFile.saved", { file }), o);
}

/** Saves guidelines and scans again, so the gate shows the new state. @param {any} p @param {any} guidelines @param {string} done @param {{ scan: () => void }} o */
async function saveGuidelines(p, guidelines, done, o) {
  try {
    await api.patch("/projects/" + enc(p.id), { guidelines });
    toast(done, { kind: "ok" });
    o.scan();
  } catch (e) {
    toast(errorText(e), { kind: "error" });
  }
}

/** Expert mode: switch between the flat table and the cards grouped by component. @param {boolean} on @param {() => void} refresh */
function groupSwitch(on, refresh) {
  return switchField(t("project.groupByComponent"), on, (v) => {
    store.save("projectGrouped", v ? "1" : "0");
    refresh();
  });
}

/**
 * Cards grouped by component and file, in deadline buckets, with safe versions from POST /check.
 * @param {any[]} active open and acknowledged findings
 * @param {number} now
 * @param {{ refresh: () => void, target: number | null }} o
 * @param {AbortSignal} signal
 */
function groupedFindings(active, now, o, signal) {
  const L = lang();
  const groups = groupFindings(active);
  const buckets = [
    { title: t("group.overdue"), alert: true, items: /** @type {any[]} */ ([]) },
    { title: t("group.week"), alert: false, items: /** @type {any[]} */ ([]) },
    { title: t("group.later"), alert: false, items: /** @type {any[]} */ ([]) },
    { title: t("group.update"), alert: false, items: /** @type {any[]} */ ([]) },
  ];
  for (const g of groups) /** @type {any} */ (buckets[dueBucket(g, now, describeDue)]).items.push(g);
  const root = h(
    "div",
    { class: "stack" },
    h("p", { class: "small subtle", text: t("project.thingsCount", { n: groups.length, findings: fmtNumber(active.length, L) }) }),
    buckets
      .filter((b) => b.items.length)
      .map((b) =>
        h(
          "div",
          { class: "fgroup" },
          h("div", { class: "fgroup__head" }, h("h3", { class: ["fgroup__title", b.alert && "fgroup__title--alert"], text: b.title }), h("span", { class: "fgroup__count", text: fmtNumber(b.items.length, L) })),
          h("div", { class: "stack" }, b.items.map((g) => groupCard(g, { now, onChanged: o.refresh, targetId: o.target }))),
        ),
      ),
  );
  const queries = checkQueries(groups);
  if (queries.length)
    safeVersions(queries, signal)
      .then((m) => applySafeVersions(root, m))
      .catch((e) => {
        if (!(e instanceof DOMException && e.name === "AbortError")) applySafeVersions(root, "error");
      });
  return root;
}

/**
 * Expert mode: one row per finding.
 * @param {any[]} rows
 * @param {number} now
 * @param {{ target: number | null }} o
 * @param {import("../app.js").ViewCtx} ctx
 */
function flatTable(rows, now, o, ctx) {
  const L = lang();
  const isAdv = (/** @type {any} */ f) => f.kind === "vulnerability" || f.kind === "malicious";
  return table({
    caption: t("project.findings"),
    columns: [
      { label: t("project.col.priority"), render: (f) => prioBadge(f.priority) },
      { label: t("col.id"), cls: "col-id", render: (f) => (isAdv(f) ? h("a", { href: "#/advisory/" + enc(f.refId), text: f.refId, dataset: { focusKey: "f" + f.id } }) : h("span", { text: f.refId })) },
      { label: t("project.col.what"), cls: "col-sum", render: (f) => h("span", { class: "clamp2", text: findingWhat(f, t, L) }) },
      { label: t("project.col.component"), render: (f) => [h("span", { text: f.component ? componentLabel(f, t) : "" }), h("br"), h("span", { class: "mono small subtle", text: f.component?.sourceFile ?? f.evidence?.file ?? "" })] },
      { label: t("project.col.due"), cls: "nowrap", render: (f) => dueText(f.dueAt, now, t, L) },
      { label: t("col.status"), render: (f) => h("span", { class: "row row--wrap" }, h("span", { text: statusLabel(f.status) }), f.kev ? kevChip() : null, f.kind === "malicious" ? malChip() : null) },
    ],
    rows,
    rowClass: (f) => (f.id === o.target ? "is-sel" : false),
    onActivate: (f) => {
      if (isAdv(f)) ctx.navigate("#/advisory/" + enc(f.refId));
    },
  });
}

/** @param {string} title @param {any[]} children @param {boolean} openNow */
function fold(title, children, openNow) {
  return h("details", { class: "fold fgroup", open: openNow || null }, h("summary", null, icon("i-chevron"), h("span", { class: "fgroup__title", text: title })), h("div", { class: "stack" }, children));
}

/** @param {any} p @param {import("../app.js").ViewCtx} ctx */
async function removeProject(p, ctx) {
  const ok = await confirmDialog({ title: t("project.removeTitle"), text: t("project.removeText", { name: p.name }), confirm: t("project.remove"), danger: true });
  if (!ok) return;
  try {
    await api.del("/projects/" + enc(p.id));
    toast(t("project.removed", { name: p.name }), { kind: "ok" });
    ctx.navigate("#/");
  } catch (e) {
    toast(errorText(e), { kind: "error" });
  }
}

/**
 * Guidelines in plain words. Saved with PATCH (exposure, importance, guidelines).
 * @param {any} p
 * @param {() => void} onSaved
 */
function guidelinesDialog(p, onSaved) {
  const g = { ...(p.guidelines ?? {}) };
  let exposure = p.exposure;
  let criticality = p.criticality;
  const note = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea", rows: "3", maxlength: "1000" }));
  note.value = g.note ?? "";
  const blockAt = select([["P1", t("gl.blockAt.P1")], ["P2", t("gl.blockAt.P2")], ["P3", t("gl.blockAt.P3")], ["P4", t("gl.blockAt.P4")], ["never", t("gl.blockAt.never")]], g.blockAt ?? "P1");
  const minSev = select([["", t("gl.minSeverity.all")], ...["critical", "high", "medium", "low"].map((s) => /** @type {[string,string]} */ ([s, t("gl.minSeverity.from", { sev: t("sev." + s) })]))], g.minSeverity ?? "");
  let relax = g.relaxDevDependencies !== false;
  const exclude = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea mono", rows: "3", spellcheck: "false" }));
  exclude.value = (g.exclude ?? []).join("\n");
  const exempt = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea mono", rows: "2", spellcheck: "false" }));
  exempt.value = (g.gateExemptEcosystems ?? []).join("\n");
  // Review dates of the settings that loosen the gate: empty keeps the stored date, or gives DEFAULT_REVIEW_DAYS.
  const today = localDay(Date.now());
  /** @type {Record<string, HTMLInputElement>} */
  const dates = {};
  for (const key of ["blockAt", "minSeverity", "exclude", "gateExemptEcosystems"]) {
    const input = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date", min: addDaysTo(today, 1), max: addDaysTo(today, MAX_IGNORE_DAYS), "aria-label": t("gl.review.label", { setting: t("review.key." + key) }) }));
    input.value = typeof g.reviewBy?.[key] === "string" ? g.reviewBy[key] : "";
    dates[key] = input;
  }
  const dateField = (/** @type {string} */ key) => field({ label: t("gl.review.label", { setting: t("review.key." + key) }), control: dates[key], help: t("gl.review.help", { days: DEFAULT_REVIEW_DAYS }) });
  const errBox = h("div", { role: "alert" });
  const save = btn(t("action.save"), { icon: "hx-i-check" });
  const dlg = dialog({
    title: t("gl.title", { name: projectTitle(p) }),
    size: "wide",
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: t("gl.intro") }),
      radioCards("gl-exposure", EXPOSURE_OPTS(), exposure, (v) => (exposure = v), t("add.exposure")),
      radioCards("gl-criticality", CRITICALITY_OPTS(), criticality, (v) => (criticality = v), t("add.criticality")),
      h("div", { class: "form-grid form-grid--wide" }, field({ label: t("gl.blockAt"), control: blockAt, help: t("gl.blockAt.help") }), field({ label: t("gl.minSeverity"), control: minSev, help: t("gl.minSeverity.help") })),
      h("div", { class: "form-grid form-grid--wide" }, dateField("blockAt"), dateField("minSeverity")),
      switchField(t("gl.relax"), relax, (v) => (relax = v), t("gl.relax.help")),
      field({ label: t("gl.note"), control: note, help: t("gl.note.help") }),
      field({ label: t("gl.exclude"), control: exclude, help: t("gl.exclude.help") }),
      dateField("exclude"),
      field({ label: t("gl.exempt"), control: exempt, help: t("gl.exempt.help") }),
      dateField("gateExemptEcosystems"),
      errBox,
    ),
    foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => dlg.close() }), save],
  });
  save.addEventListener("click", () => {
    const next = { ...g, note: note.value.trim() || undefined, blockAt: blockAt.value, relaxDevDependencies: relax, minSeverity: minSev.value || undefined, exclude: exclude.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean), gateExemptEcosystems: exempt.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean) };
    /** @type {Record<string, string>} */
    const reviewBy = {};
    for (const key of REVIEWED) {
      if (!loosensGate(next, key)) continue;
      const v = dates[key]?.value || (typeof g.reviewBy?.[key] === "string" ? g.reviewBy[key] : "");
      if (v) reviewBy[key] = v;
    }
    if (Object.keys(reviewBy).length) next.reviewBy = reviewBy;
    else delete next.reviewBy;
    const problems = validateGuidelines(next, Date.now());
    if (problems.length) return mount(errBox, h("ul", { class: "errors" }, problems.map((x) => h("li", { text: t(x.code, x.params) }))));
    busy(save, async () => {
      try {
        await api.patch("/projects/" + enc(p.id), { exposure, criticality, guidelines: next });
        dlg.close();
        toast(t("gl.saved"), { kind: "ok" });
        onSaved();
      } catch (e) {
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("state.saving"));
  });
}

/** @param {any} p @param {import("../app.js").ViewCtx} ctx @param {() => void} refresh */
function expertSections(p, ctx, refresh) {
  return h("div", { class: "stack stack--lg" }, componentsSection(p, ctx), risksSection(p, refresh), jsonSection(p, refresh));
}

/** @param {any} p @param {import("../app.js").ViewCtx} ctx */
function componentsSection(p, ctx) {
  const box = h("div");
  let page = 1;
  const size = 50;
  let q = "";
  const search = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input hx-input--sm", type: "search", placeholder: t("comp.search"), "aria-label": t("comp.search"), autocomplete: "off" }));
  let timer = 0;
  search.addEventListener("input", () => {
    clearTimeout(timer);
    timer = /** @type {any} */ (setTimeout(() => { q = search.value.trim(); page = 1; load(); }, 250));
  });
  const L = lang();
  async function load() {
    try {
      const r = await api.get("/projects/" + enc(p.id) + "/components", { q, limit: size, offset: (page - 1) * size }, ctx.signal);
      mount(
        box,
        table({
          caption: t("comp.title"),
          columns: [
            { label: t("comp.name"), render: (c) => h("a", { href: "#/packages/" + enc(c.ecosystem) + "/" + enc(c.name), text: c.name }) },
            { label: t("comp.version"), cls: "mono", render: (c) => c.version ?? c.spec ?? t("comp.noVersion") },
            { label: t("comp.ecosystem"), render: (c) => c.ecosystem },
            { label: t("comp.kind"), render: (c) => [c.direct ? t("finding.direct") : t("finding.transitive"), c.dev ? " · " + t("finding.dev") : ""] },
            { label: t("comp.file"), cls: "mono", render: (c) => c.sourceFile },
            { label: t("comp.findings"), cls: "col-num", render: (c) => (c.findings ? chip(fmtNumber(c.findings, L), { kind: "warn" }) : "0") },
          ],
          rows: r.items,
          onActivate: (c) => ctx.navigate("#/packages/" + enc(c.ecosystem) + "/" + enc(c.name)),
          empty: t("comp.empty"),
        }),
        pager({ page, size, total: r.total, onPage: (n) => { page = n; load(); } }),
      );
    } catch (e) {
      mount(box, errorBox(e, load));
    }
  }
  load();
  const sbom = btn(t("comp.sbom"), { variant: "secondary", size: "sm", icon: "hx-i-pobierz" });
  sbom.addEventListener("click", () => busy(sbom, () => downloadSbom(p), t("state.preparing")));
  return h("section", { class: "section", "aria-labelledby": "comp-title" }, sectionHead(t("comp.title"), [search, sbom], "comp-title"), box);
}

/** @param {any} p */
async function downloadSbom(p) {
  try {
    const data = await api.get("/projects/" + enc(p.id) + "/sbom");
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/vnd.cyclonedx+json" });
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: String(p.name).replace(/[^\w.-]/g, "_") + ".cdx.json" });
    document.body.appendChild(a);
    /** @type {HTMLAnchorElement} */ (a).click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast(t("comp.sbomReady"), { kind: "ok" });
  } catch (e) {
    toast(errorText(e), { kind: "error" });
  }
}

/** Accepted risks: who, why, until when; remove ends it early. @param {any} p @param {() => void} refresh */
function risksSection(p, refresh) {
  const rules = p.guidelines?.ignores ?? [];
  const now = Date.now();
  const L = lang();
  return h(
    "section",
    { class: "section", "aria-labelledby": "risk-title" },
    sectionHead(t("risks.title"), [btn(t("risks.add"), { variant: "secondary", size: "sm", icon: "hx-i-plus", onClick: () => addRuleDialog(p, refresh) })], "risk-title"),
    table({
      caption: t("risks.title"),
      columns: [
        { label: t("risks.id"), cls: "col-id", render: (r) => r.id },
        { label: t("risks.package"), render: (r) => r.package ?? t("risks.anyPackage") },
        { label: t("risks.reason"), cls: "col-sum", render: (r) => h("span", { text: r.reason }) },
        { label: t("risks.until"), cls: "nowrap", render: (r) => [fmtDate(r.until, L), " ", untilProblem(r.until, now) === "gl.ignorePast" ? chip(t("risks.expired"), { kind: "warn" }) : null] },
        { label: t("risks.by"), render: (r) => [r.createdBy, h("br"), h("span", { class: "subtle small", text: fmtDate(r.createdAt, L) })] },
        { label: t("risks.actions"), sr: true, render: (r) => btn(t("risks.remove"), { variant: "ghost", size: "sm", icon: "i-trash", onClick: async (e) => {
          const b = /** @type {HTMLButtonElement} */ (e.currentTarget);
          await busy(b, async () => {
            try {
              await api.del("/projects/" + enc(p.id) + "/ignores/" + enc(r.id));
              toast(t("risks.removed", { id: r.id }), { kind: "ok" });
              refresh();
            } catch (err) {
              toast(errorText(err), { kind: "error" });
            }
          });
        } }) },
      ],
      rows: rules,
      empty: t("risks.empty"),
    }),
  );
}

/** @param {any} p @param {() => void} refresh */
function addRuleDialog(p, refresh) {
  const idIn = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", spellcheck: "false", placeholder: t("risks.idPlaceholder") }));
  const pkgIn = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", spellcheck: "false", placeholder: t("risks.packagePlaceholder") }));
  const reason = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea", rows: "3", maxlength: "500" }));
  const until = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date" }));
  const errBox = h("div", { role: "alert" });
  const save = btn(t("risk.save"), { icon: "hx-i-check" });
  const dlg = dialog({
    title: t("risks.add"),
    body: h("div", { class: "stack" }, field({ label: t("risks.id"), control: idIn, help: t("risks.idHelp") }), field({ label: t("risks.package"), control: pkgIn, help: t("risks.packageHelp") }), field({ label: t("risk.reason"), control: reason, help: t("risk.reasonHelp") }), field({ label: t("risk.until"), control: until, help: t("risk.untilHelp", { n: MAX_IGNORE_DAYS }) }), errBox),
    foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => dlg.close() }), save],
    initialFocus: idIn,
  });
  save.addEventListener("click", () =>
    busy(save, async () => {
      try {
        await api.post("/projects/" + enc(p.id) + "/ignores", { id: idIn.value.trim(), package: pkgIn.value.trim() || undefined, reason: reason.value.trim(), until: until.value });
        dlg.close();
        toast(t("toast.status.ignored"), { kind: "ok" });
        refresh();
      } catch (e) {
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("state.saving")),
  );
}

/** Guidelines as JSON, validated before saving. @param {any} p @param {() => void} refresh */
function jsonSection(p, refresh) {
  const area = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea json-editor", spellcheck: "false", "aria-label": t("json.label"), rows: "14" }));
  area.value = JSON.stringify(p.guidelines ?? {}, null, 2);
  const errBox = h("div", { role: "alert" });
  const check = () => {
    let parsed;
    try {
      parsed = JSON.parse(area.value);
    } catch (e) {
      mount(errBox, h("p", { class: "hx-error-text", text: t("json.syntax", { detail: e instanceof Error ? e.message : "" }) }));
      return null;
    }
    const problems = validateGuidelines(parsed, Date.now());
    if (problems.length) {
      mount(errBox, h("ul", { class: "errors" }, problems.map((x) => h("li", { text: t(x.code, x.params) }))));
      return null;
    }
    mount(errBox, h("p", { class: "small", text: t("json.valid") }));
    return parsed;
  };
  const save = btn(t("json.save"), { icon: "hx-i-check" });
  save.addEventListener("click", () => {
    const parsed = check();
    if (!parsed) return;
    busy(save, async () => {
      try {
        await api.put("/projects/" + enc(p.id) + "/guidelines", parsed);
        toast(t("gl.saved"), { kind: "ok" });
        refresh();
      } catch (e) {
        const detail = e instanceof ApiError && e.data && Array.isArray(e.data.problems) ? /** @type {any[]} */ (e.data.problems) : [];
        mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }), detail.length ? h("ul", { class: "errors" }, detail.map((x) => h("li", { class: "mono", text: String(x.path ?? "") + " " + String(x.code ?? "") }))) : null);
      }
    }, t("state.saving"));
  });
  return h(
    "section",
    { class: "section", "aria-labelledby": "json-title" },
    sectionHead(t("json.title"), [btn(t("json.check"), { variant: "ghost", size: "sm", onClick: () => check() }), save], "json-title"),
    h("p", { class: "small muted", text: t("json.help") }),
    area,
    errBox,
    dl([[t("json.keys"), h("span", { class: "mono small", text: GL_KEYS.join(", ") })]]),
  );
}
