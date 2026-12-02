// End-of-life browser (specialist): release cycles from endoflife.date with support dates.

import { h, mount, shape } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api } from "../lib/api.js";
import { btn, pageHead, searchField, table, errorBox, skeleton, emptyState, extLink, chip } from "../lib/ui.js";
import { buildHash, readParams } from "../lib/filters.js";
import { fmtDate } from "../lib/format.js";
import { eolUrl } from "../lib/links.js";

// endoflife.date categories that have a translated label; anything new shows as "other", never as a raw key.
const EOL_CATEGORIES = new Set(["runtime", "lang", "database", "os", "app", "server", "framework", "server-app", "service", "library", "device", "llm", "standard"]);

const SOON = 180 * 86_400_000;

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.eol"));
  const L = lang();
  let st = readParams(ctx.query, { q: "text" });
  const q = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "search", "data-search": "", autocomplete: "off", placeholder: t("eol.placeholder") }));
  const out = h("div", { class: "stack stack--lg" });
  const form = h("form", { role: "search", on: { submit: (/** @type {Event} */ e) => { e.preventDefault(); ctx.navigate(buildHash("/eol", { q: q.value.trim() })); } } }, searchField({ label: t("eol.search"), control: /** @type {HTMLInputElement} */ (q), button: btn(t("explore.search"), { type: "submit", icon: "hx-i-szukaj", attrs: { "aria-label": t("explore.search") } }) }));

  async function load() {
    q.value = st.q;
    mount(out, skeleton("table"));
    try {
      const r = await api.get("/eol", { q: st.q }, ctx.signal);
      const now = ctx.now();
      if (!r.items.length) return mount(out, emptyState({ title: t("eol.none"), text: t("eol.noneText") }));
      mount(
        out,
        r.items.map((/** @type {any} */ p) =>
          h(
            "section",
            { class: "section", "aria-labelledby": "eol-" + p.product },
            h("div", { class: "section__head" }, h("h2", { class: "section__title", id: "eol-" + p.product, text: p.label }), h("div", { class: "actions" }, chip(t("eol.cat." + (EOL_CATEGORIES.has(p.category) ? p.category : "other"))), extLink(eolUrl(p.product), "endoflife.date", { domain: false }))),
            table({
              caption: p.label,
              columns: [
                { label: t("eol.cycle"), cls: "mono", render: (c) => [c.cycle, c.lts ? [" ", chip(t("eol.lts"), { kind: "gold" })] : null] },
                { label: t("col.status"), render: (c) => { const k = status(c, now); return h("span", { class: "row" }, shape(k.tone, "tone-" + k.tone), h("span", { text: t("eol.status." + k.key) })); } },
                { label: t("eol.release"), cls: "nowrap", render: (c) => fmtDate(c.releaseDate, L) },
                { label: t("eol.until"), cls: "nowrap", render: (c) => (c.eolFrom ? fmtDate(c.eolFrom, L) : t("eol.notAnnounced")) },
                { label: t("eol.latest"), cls: "mono", render: (c) => c.latest ?? "" },
              ],
              rows: p.cycles,
            }),
          ),
        ),
      );
    } catch (e) {
      if (!(e instanceof DOMException && e.name === "AbortError")) mount(out, errorBox(e, load));
    }
  }

  mount(ctx.el, h("div", { class: "stack stack--lg" }, pageHead({ kicker: t("nav.group.data"), title: t("nav.eol"), lead: t("eol.lead") }), form, out));
  load();
  return {
    /** @param {URLSearchParams} p */
    onQuery(p) {
      st = readParams(p, { q: "text" });
      load();
      return true;
    },
  };
}

/** @param {any} c @param {number} now */
function status(c, now) {
  if (c.isEol) return { tone: "alert", key: "ended" };
  if (c.eolFrom && Date.parse(c.eolFrom) - now < SOON) return { tone: "warn", key: "soon" };
  return { tone: "ok", key: "supported" };
}
