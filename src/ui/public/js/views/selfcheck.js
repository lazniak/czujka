// Self-check (specialist): each check with its result and data in plain words, "run now", and how canaries work.

import { h, mount, shape } from "../lib/dom.js";
import { t, has, lang } from "../lib/i18n.js";
import { api } from "../lib/api.js";
import { btn, busy, pageHead, sectionHead, liveSection, light, toast, errorText, progress, emptyState } from "../lib/ui.js";
import { fmtRelative, fmtDateTime, fmtNumber, fmtDate, fmtDuration } from "../lib/format.js";
import { checkFacts } from "../lib/checks.js";

const TONE = { pass: "ok", warn: "warn", fail: "alert", skip: "unknown", never: "unknown" };

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.selfcheck"));
  const L = lang();
  const box = h("div", { class: "stack" });
  const status = h("div", { "aria-live": "polite" });
  const run = btn(t("selfcheck.run"), { icon: "i-shield" });
  run.addEventListener("click", () =>
    busy(run, async () => {
      const p = progress({ label: t("selfcheck.running") });
      mount(status, h("div", { class: "progress-line" }, h("div", { class: "progress-line__text" }, h("span", { text: t("selfcheck.running") })), p.el));
      try {
        const r = await api.post("/selfcheck/run", {}, { timeout: 180_000 });
        toast(t("selfcheck.done." + r.status), { kind: r.status === "fail" ? "error" : "ok" });
        live.refresh();
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      } finally {
        p.stop();
        mount(status);
      }
    }, t("selfcheck.running")),
  );

  const live = liveSection(
    box,
    () => api.get("/selfcheck", undefined, ctx.signal),
    (r) => {
      if (!r || r.status === "never" || !Array.isArray(r.items)) return emptyState({ title: t("start.selfcheck.never"), text: t("selfcheck.neverText"), actions: [] });
      const now = ctx.now();
      const tone = /** @type {any} */ (TONE)[r.status] ?? "unknown";
      const counts = { pass: 0, warn: 0, fail: 0, skip: 0 };
      for (const i of r.items) if (i.status in counts) /** @type {any} */ (counts)[i.status]++;
      return [
        h("div", { class: "row row--wrap" }, light(tone), h("span", { class: "muted", text: t("selfcheck.summary", { pass: counts.pass, warn: counts.warn, fail: counts.fail, skip: counts.skip }) }), h("span", { class: "small subtle", title: fmtDateTime(r.at, L), text: r.at ? t("selfcheck.at", { when: fmtRelative(r.at, now, L), version: r.version ?? "" }) : t("start.selfcheck.never") })),
        h("ul", { class: "checks" }, r.items.map((/** @type {any} */ i) => checkItem(i, L))),
      ];
    },
    { skeleton: "list", signal: ctx.signal },
  );

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.trust"), title: t("nav.selfcheck"), lead: t("selfcheck.lead"), actions: [run] }),
      status,
      box,
      h(
        "section",
        { class: "panel stack", "aria-labelledby": "sc-canary" },
        sectionHead(t("selfcheck.canaryTitle"), [], "sc-canary"),
        h("p", { text: t("selfcheck.canary1") }),
        h("p", { text: t("selfcheck.canary2") }),
        h("p", { class: "small muted", text: t("selfcheck.canary3") }),
      ),
    ),
  );

  return {
    /** @param {string} name */
    onEvent(name) {
      if (name === "selfcheck.finished" || name === "stream.reconnected") live.refresh();
    },
  };
}

/**
 * One check: title, one status tag with a shape, what it checks, why it was skipped or failed, its data as a table.
 * @param {any} i
 * @param {string} L
 */
function checkItem(i, L) {
  const tone = /** @type {any} */ (TONE)[i.status] ?? "unknown";
  const titleKey = "check." + i.id;
  const descKey = "check." + i.id + ".desc";
  const facts = checkFacts(i, { t, has, lang: L, fmtDate, fmtDateTime, fmtNumber, fmtDuration });
  return h(
    "li",
    { class: "check" },
    h(
      "div",
      { class: "check__head" },
      h("strong", { class: "check__title", text: has(titleKey) ? t(titleKey) : i.id }),
      h("span", { class: ["status-tag", "tone-" + tone] }, shape(tone), h("span", { class: "status-tag__text", text: t("check.status." + i.status) })),
    ),
    h("p", { class: "small muted", text: has(descKey) ? t(descKey) : t("check.unknownDesc", { id: i.id }) }),
    facts.reason ? h("p", { class: ["small", i.status === "fail" ? "hx-error-text" : ""], text: facts.reason }) : null,
    facts.rows.length
      ? h(
          "dl",
          { class: "dl dl--compact" },
          facts.rows.map((row) => [h("dt", { text: row.label }), h("dd", { class: row.mono ? "mono" : null }, row.nested ? h("dl", { class: "dl dl--compact dl--nested" }, row.nested.map((n) => [h("dt", { text: n.label }), h("dd", { class: n.mono ? "mono" : null, text: n.value })])) : row.value)]),
        )
      : null,
    h("p", { class: "small subtle", text: t("selfcheck.ms", { n: fmtNumber(i.durationMs, L) }) }),
  );
}
