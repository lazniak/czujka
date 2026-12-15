// Start: one light and one sentence, P1–P4 with deadlines, the most urgent work, project cards, data age.

import { h, mount, icon, shape } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api } from "../lib/api.js";
import * as store from "../lib/store.js";
import { btn, countChip, liveSection, emptyState, sectionHead, link, light, chip } from "../lib/ui.js";
import { headlineGroups } from "../lib/sentences.js";
import { fmtRelative, fmtNumber, dataAgeLevel } from "../lib/format.js";
import { groupFindings, summarize, checkQueries, fetchAllPages } from "../lib/groups.js";
import { effectiveLight, isStale, freshnessUnknown } from "../lib/data.js";
import { safeVersions } from "../lib/check.js";
import { groupCard, applySafeVersions, addProjectDialog, scanComputer, projectTitle } from "./parts.js";

const PRIOS = /** @type {const} */ (["P1", "P2", "P3", "P4"]);
/** Ceiling of findings read for the Start screen (pages of 200). */
export const MAX_FINDINGS = 2000;
/** Cards shown at first, and added by "show more". */
const STEP = 8;

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.start"));
  const root = h("div", { class: "stack stack--lg" });
  mount(ctx.el, root);

  const load = async () => {
    const [ov, all] = await Promise.all([
      api.get("/overview", undefined, ctx.signal),
      fetchAllPages((offset, limit) => api.get("/findings", { status: "open,acknowledged", sort: "priority", limit, offset }, ctx.signal), { max: MAX_FINDINGS }),
    ]);
    store.set({ overview: ov });
    return { ov, all };
  };

  const live = liveSection(root, load, (d) => view(d, ctx, () => live.refresh()), { skeleton: "page", signal: ctx.signal });

  return {
    /** @param {string} name */
    onEvent(name) {
      if (["findings.changed", "scan.finished", "project.changed", "feed.finished", "selfcheck.finished", "stream.reconnected"].includes(name)) live.refresh();
    },
  };
}

/**
 * @param {{ ov: any, all: { items: any[], total: number, capped: boolean } }} d
 * @param {import("../app.js").ViewCtx} ctx
 * @param {() => void} refresh
 */
function view(d, ctx, refresh) {
  const { ov, all } = d;
  const urgent = all.items;
  const now = ctx.now();
  const L = lang();
  const repos = ov.projects.filter((/** @type {any} */ p) => p.kind !== "system");
  const names = new Map(ov.projects.map((/** @type {any} */ p) => [p.id, projectTitle(p)]));
  const groups = groupFindings(urgent);
  const sum = summarize(groups, now);
  const head = headlineGroups(ov, sum, now, t, L);

  const addBtn = btn(t("start.addProject"), { icon: "hx-i-plus", onClick: () => addProjectDialog((id) => ctx.navigate("#/projects/" + encodeURIComponent(id))) });
  const sysBtn = btn(t("start.checkComputer"), { variant: "secondary", icon: "hx-i-chip" });
  sysBtn.addEventListener("click", () => scanComputer(sysBtn, ctx.navigate).then(refresh));

  const hero = h(
    "section",
    { class: "hero", "aria-labelledby": "start-title" },
    shape(head.tone, "hero__light tone-" + head.tone),
    h(
      "div",
      null,
      h("p", { class: "hx-kicker", text: t("light." + head.tone) }),
      h("h1", { class: "hero__title", id: "start-title", text: head.title }),
      h("p", { class: "hero__sub", text: subline(ov, now, L) }),
      all.total ? h("p", { class: "hero__count small subtle", text: countLine(all, sum, L) }) : null,
      h("div", { class: "actions hero__actions" }, addBtn, sysBtn),
    ),
  );

  if (!repos.length) {
    return [
      hero,
      emptyState({
        title: t("start.empty.title"),
        text: t("start.empty.text"),
        children: [
          h(
            "ol",
            { class: "steps" },
            h("li", null, h("span", { class: "steps__title", text: t("start.empty.step1") }), h("span", { class: "muted small", text: t("start.empty.step1.text") })),
            h("li", null, h("span", { class: "steps__title", text: t("start.empty.step2") }), h("span", { class: "muted small", text: t("start.empty.step2.text") })),
            h("li", null, h("span", { class: "steps__title", text: t("start.empty.step3") }), h("span", { class: "muted small", text: t("start.empty.step3.text") }), link("#/agents", t("start.empty.step3.link"))),
          ),
        ],
      }),
      ageBar(ov, now, L),
    ];
  }

  const tiles = h(
    "section",
    { class: "prio-tiles", "aria-label": t("start.tiles") },
    PRIOS.map((p) => {
      const n = ov.open[p] ?? 0;
      const overdue = p === "P1" || p === "P2" ? overdueFor(urgent, p, now) : 0;
      return h(
        "button",
        { type: "button", class: "tile", dataset: { prio: p }, on: { click: () => jumpTo(p) }, "aria-label": t("start.tile.aria", { prio: t("prio." + p + ".long"), n }) },
        h("span", { class: "tile__top" }, h("span", { class: ["prio", "tone-" + p.toLowerCase()] }, shape(p), h("span", { class: "prio__text", text: p })), h("span", { class: "tile__label", text: t("prio." + p + ".deadline") })),
        h("span", { class: "tile__value", text: fmtNumber(n, L) }),
        h("span", { class: "tile__label", text: t("prio." + p + ".short") }),
        h("span", { class: "tile__note", text: overdue ? t("start.tile.overdue", { n: overdue }) : "" }),
      );
    }),
  );

  const list = groups.length ? urgentList(groups, { now, names, refresh, signal: ctx.signal }) : emptyState({ title: t("start.urgent.none"), text: t("start.urgent.noneText") });

  const cards = h(
    "div",
    { class: "grid-auto" },
    ov.projects.map((/** @type {any} */ p) => projectCard(p, now, L)),
  );

  return [
    hero,
    h("div", { class: "stack stack--sm" }, tiles, h("p", { class: "small subtle", text: t("start.tiles.note") })),
    ageBar(ov, now, L),
    h("section", { class: "section", "aria-labelledby": "urgent-title" }, sectionHead(t("start.urgent.title"), groups.length && repos.length === 1 ? [link("#/projects/" + encodeURIComponent(/** @type {any} */ (groups[0]).projectId), t("start.urgent.project"))] : [], "urgent-title"), list),
    h("section", { class: "section", "aria-labelledby": "projects-title" }, sectionHead(t("start.projects"), [btn(t("start.addProject"), { variant: "ghost", size: "sm", icon: "hx-i-plus", onClick: () => addProjectDialog((id) => ctx.navigate("#/projects/" + encodeURIComponent(id))) })], "projects-title"), cards),
  ];
}

/**
 * The most urgent things to do, one card per component or file, with "show more" and safe versions from POST /check.
 * @param {import("../lib/groups.js").Group[]} groups
 * @param {{ now: number, names: Map<string, string>, refresh: () => void, signal: AbortSignal }} o
 */
function urgentList(groups, o) {
  const box = h("div", { class: "stack", id: "urgent" });
  const more = btn("", { variant: "secondary", size: "sm", icon: "i-chevron" });
  const status = h("p", { class: "small subtle", role: "status" });
  /** @type {Map<string, string | null> | "error" | null} */
  let safe = null;
  let shown = 0;
  const L = lang();
  const showMore = () => {
    const next = groups.slice(shown, shown + STEP);
    const part = h("div", { class: "stack" }, next.map((g) => groupCard(g, { now: o.now, projectName: o.names.get(g.projectId) ?? null, onChanged: o.refresh })));
    box.appendChild(part);
    shown += next.length;
    if (safe) applySafeVersions(part, safe);
    const left = groups.length - shown;
    more.hidden = left <= 0;
    const label = more.querySelector(".btn-label");
    if (label) label.textContent = t("start.urgent.more", { n: Math.min(STEP, left) });
    status.textContent = t("start.urgent.shown", { shown: fmtNumber(shown, L), total: fmtNumber(groups.length, L) });
    if (shown > STEP) /** @type {HTMLElement | null} */ (part.querySelector("h3"))?.setAttribute("tabindex", "-1");
  };
  more.addEventListener("click", () => {
    const first = shown;
    showMore();
    /** @type {HTMLElement | null} */ (box.querySelectorAll(".fcard h3")[first])?.focus();
  });
  showMore();
  const queries = checkQueries(groups);
  if (queries.length) {
    safeVersions(queries, o.signal)
      .then((m) => {
        safe = m;
        applySafeVersions(box, m);
      })
      .catch((e) => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        safe = "error";
        applySafeVersions(box, "error");
      });
  }
  return h("div", { class: "stack" }, box, h("div", { class: "row row--wrap row--between" }, status, more));
}

/** Full number of findings under the headline. @param {{ items: any[], total: number, capped: boolean }} all @param {{ findings: number }} sum @param {string} L */
function countLine(all, sum, L) {
  const parts = [t("start.findingsTotal", { n: all.total })];
  if (all.capped) parts.push(t("start.findingsShown", { shown: fmtNumber(sum.findings, L), total: fmtNumber(all.total, L) }));
  return parts.join(" ");
}

/** Scroll to the first card of a priority. @param {string} p */
function jumpTo(p) {
  const card = /** @type {HTMLElement | null} */ (document.querySelector(`#urgent .fcard--${p.toLowerCase()}`));
  if (card) {
    card.scrollIntoView({ block: "start" });
    /** @type {HTMLElement | null} */ (card.querySelector("h3"))?.setAttribute("tabindex", "-1");
    /** @type {HTMLElement | null} */ (card.querySelector("h3"))?.focus();
  } else {
    document.getElementById("projects-title")?.scrollIntoView({ block: "start" });
  }
}

/** @param {any[]} items @param {string} p @param {number} now */
function overdueFor(items, p, now) {
  return items.filter((f) => f.priority === p && f.dueAt && f.dueAt < now).length;
}

/** @param {any} ov @param {number} now @param {string} L */
function subline(ov, now, L) {
  const scanned = ov.projects.map((/** @type {any} */ p) => p.lastScanAt).filter(Boolean);
  const last = scanned.length ? Math.max(...scanned) : null;
  const parts = [t("start.sub.projects", { n: ov.projects.filter((/** @type {any} */ p) => p.kind !== "system").length })];
  if (last) parts.push(t("start.sub.lastScan", { when: fmtRelative(last, now, L) }));
  if (ov.overdue) parts.push(t("start.sub.overdue", { n: ov.overdue }));
  return parts.join(" · ");
}

/** Data age, feeds and self-check in one line. @param {any} ov @param {number} now @param {string} L */
function ageBar(ov, now, L) {
  const f = ov.feeds;
  const level = dataAgeLevel(f.oldestSuccessAt, now);
  const tone = level === "fresh" ? "ok" : level === "day" ? "warn" : "alert";
  const sc = ov.selfcheck;
  const scTone = sc.status === "pass" ? "ok" : sc.status === "warn" ? "warn" : sc.status === "fail" ? "alert" : "unknown";
  return h(
    "section",
    { class: "agebar", "aria-label": t("start.data") },
    h("span", { class: "row" }, shape(tone, "tone-" + tone), h("span", { text: f.oldestSuccessAt ? t("start.data.age", { when: fmtRelative(f.oldestSuccessAt, now, L) }) : t("start.data.none") })),
    h("span", { class: "row" }, icon("i-layers", "ic ic--sm"), h("span", { text: t("start.data.records", { n: f.advisories, kev: f.kev }) })),
    f.error || f.stale ? h("span", { class: "row" }, shape("warn", "tone-warn"), link("#/sources", t("start.data.problems", { n: f.error + f.stale }))) : h("span", { class: "row" }, shape("ok", "tone-ok"), h("span", { text: t("start.data.feedsOk", { n: f.total }) })),
    h("span", { class: "row" }, shape(scTone, "tone-" + scTone), link("#/selfcheck", sc.at ? t("start.selfcheck." + sc.status, { when: fmtRelative(sc.at, now, L) }) : t("start.selfcheck.never"))),
  );
}

/**
 * U-06 in the list: files changed after the last scan (stale: true), or the list did not check in time (stale: null).
 * Either way the card is not green, and says why.
 * @param {any} p overview row
 */
function freshChip(p) {
  if (isStale(p)) return chip(t("start.card.stale"), { kind: "warn", title: t("start.card.stale.title") });
  if (freshnessUnknown(p) && p.lastScanAt) return chip(t("start.card.unchecked"), { title: t("start.card.unchecked.title") });
  return null;
}

/** @param {any} p @param {number} now @param {string} L */
function projectCard(p, now, L) {
  const href = "#/projects/" + encodeURIComponent(p.id);
  return h(
    "article",
    { class: "pcard" },
    h("div", { class: "row row--between row--top" }, h("h3", { class: "pcard__title ellipsis" }, h("a", { href, text: projectTitle(p) })), light(effectiveLight(p))),
    p.path ? h("p", { class: "pcard__path ellipsis", title: p.path, text: p.path }) : h("p", { class: "pcard__path", text: p.kind === "system" ? t("project.systemPath") : "" }),
    h("div", { class: "pcard__counts" }, PRIOS.map((x) => countChip(x, p.open[x] ?? 0)), freshChip(p)),
    h(
      "div",
      { class: "pcard__foot" },
      h("span", { text: p.lastScanAt ? t("project.scanned", { when: fmtRelative(p.lastScanAt, now, L) }) : t("project.neverScanned") }),
      p.overdue ? chip(t("project.overdue", { n: p.overdue }), { kind: "warn" }) : h("span", { text: t("project.components", { n: p.components }) }),
    ),
  );
}
