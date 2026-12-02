// Statistics (specialist): plain SVG charts, each with its data as a table.

import { h, mount } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api, isAbort } from "../lib/api.js";
import { pageHead, sectionHead, errorBox, skeleton } from "../lib/ui.js";
import { barChart, hbarChart, lineChart } from "../lib/charts.js";
import { fmtNumber } from "../lib/format.js";

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.stats"));
  const L = lang();
  const localBox = h("div", { class: "stack" }, skeleton("cards"));
  const dbBox = h("div", { class: "stack" }, skeleton("cards"));
  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.data"), title: t("nav.stats"), lead: t("stats.lead") }),
      h("section", { class: "section", "aria-labelledby": "st-local", "aria-busy": "true" }, sectionHead(t("stats.local"), [], "st-local"), localBox),
      h("section", { class: "section", "aria-labelledby": "st-db", "aria-busy": "true" }, sectionHead(t("stats.database"), [], "st-db"), h("p", { class: "small subtle", text: t("stats.slow") }), dbBox),
    ),
  );

  // Section by section: the projects come from the fast overview, the database waits for /stats (it counts
  // hundreds of thousands of records) and never blocks the rest.
  const done = (/** @type {HTMLElement} */ box) => box.closest("section")?.removeAttribute("aria-busy");
  /** @type {Promise<any>} */
  let statsP;
  const loadStats = () => (statsP = api.get("/stats", undefined, ctx.signal, { timeout: 90_000 }));
  loadStats();

  async function local() {
    try {
      const ov = await api.get("/overview", undefined, ctx.signal);
      const repos = (ov.projects ?? []).filter((/** @type {any} */ p) => p.kind !== "system");
      const components = (ov.projects ?? []).reduce((/** @type {number} */ n, /** @type {any} */ p) => n + (p.components ?? 0), 0);
      const extra = h("div", { class: "stack" }, skeleton("list"));
      mount(
        localBox,
        h("div", { class: "grid-auto" }, metric(t("stats.projects"), repos.length, L), metric(t("stats.components"), components, L)),
        barChart({ title: t("stats.openByPriority"), kicker: t("stats.local"), data: ["P1", "P2", "P3", "P4"].map((p) => ({ label: p, value: ov.open?.[p] ?? 0, alert: p === "P1", hl: p === "P2" })), valueLabel: t("stats.findings") }),
        extra,
      );
      done(localBox);
      try {
        const st = await statsP;
        mount(
          extra,
          h("div", { class: "grid-auto" }, metric(t("stats.fixed30"), st.local.fixedLast30d, L), metric(t("stats.medianFix"), st.local.medianDaysToFix ?? 0, L, { maximumFractionDigits: 1 })),
          hbarChart({ title: t("stats.localEco"), kicker: t("stats.local"), data: st.local.byEcosystem.map((/** @type {any} */ x) => ({ label: x.ecosystem, value: x.count })), valueLabel: t("stats.components") }),
        );
      } catch (e) {
        if (!isAbort(e)) mount(extra);
      }
    } catch (e) {
      if (!isAbort(e)) mount(localBox, errorBox(e, local));
    }
  }

  async function database() {
    try {
      const st = await statsP;
      mount(dbBox, databaseView(st, L));
      done(dbBox);
    } catch (e) {
      if (!isAbort(e))
        mount(
          dbBox,
          errorBox(e, () => {
            mount(dbBox, skeleton("cards"));
            loadStats();
            database();
          }),
        );
    }
  }

  local();
  database();
}

/** @param {string} label @param {number} value @param {string} L @param {Intl.NumberFormatOptions} [o] */
function metric(label, value, L, o) {
  return h("div", { class: "metric panel" }, h("span", { class: "metric__value", text: fmtNumber(value, L, o) }), h("span", { class: "metric__label", text: label }));
}

/** @param {any} st @param {string} L */
function databaseView(st, L) {
  const a = st.advisories;
  const month = new Intl.DateTimeFormat(L, { month: "short", timeZone: "UTC" });
  const sevs = ["critical", "high", "medium", "low", "unknown"];
  return [
    h(
      "div",
      { class: "grid-auto" },
      metric(t("stats.advisories"), a.total, L),
      metric(t("stats.malicious"), a.malicious, L),
      metric(t("stats.kev"), st.kev.total, L),
      metric(t("stats.kev30"), st.kev.addedLast30d, L),
      metric(t("stats.ransomware"), st.kev.ransomware, L),
      metric(t("stats.epss50"), st.epss.above50, L),
    ),
    lineChart({ title: t("stats.perMonth"), kicker: t("stats.database"), data: a.publishedPerMonth.map((/** @type {any} */ m) => ({ label: month.format(new Date(m.month + "-01T00:00:00Z")), value: m.count })), valueLabel: t("stats.advisories") }),
    h(
      "div",
      { class: "grid-2" },
      barChart({ title: t("stats.bySeverity"), data: sevs.map((s) => ({ label: t("sev." + s), value: a.bySeverity[s] ?? 0, hl: s === "critical" })), valueLabel: t("stats.advisories") }),
      hbarChart({ title: t("stats.byEcosystem"), data: a.byEcosystem.map((/** @type {any} */ x) => ({ label: x.ecosystem, value: x.count })), valueLabel: t("stats.advisories") }),
      hbarChart({ title: t("stats.bySource"), data: Object.entries(a.bySource).sort((x, y) => Number(y[1]) - Number(x[1])).map(([k, v]) => ({ label: k, value: Number(v) })), valueLabel: t("stats.advisories") }),
    ),
  ];
}
