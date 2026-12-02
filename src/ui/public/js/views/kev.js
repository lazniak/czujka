// KEV browser (specialist): CISA Known Exploited Vulnerabilities, newest first, filters in the address.

import { h, mount } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api, enc } from "../lib/api.js";
import { btn, pageHead, sectionHead, toggleChip, chip, table, pager, errorBox, skeleton, extLink, searchField } from "../lib/ui.js";
import { buildHash, readParams } from "../lib/filters.js";
import { fmtDate, fmtPercent } from "../lib/format.js";
import { kevUrl } from "../lib/links.js";

const SIZE = 50;

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.kev"));
  const L = lang();
  let st = readParams(ctx.query, { q: "text", ransomware: "bool", page: "page" });
  const q = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "search", "data-search": "", autocomplete: "off", placeholder: t("kev.placeholder") }));
  const count = h("p", { class: "small muted", role: "status", "aria-live": "polite" });
  const out = h("div");
  const ransom = h("span");
  const go = (/** @type {Record<string, any>} */ patch) => {
    st = { ...st, page: 1, ...patch };
    ctx.navigate(buildHash("/kev", { q: st.q, ransomware: st.ransomware, page: st.page > 1 ? st.page : null }));
  };
  const form = h("form", { role: "search", on: { submit: (/** @type {Event} */ e) => { e.preventDefault(); go({ q: q.value.trim() }); } } }, searchField({ label: t("kev.search"), control: q, button: btn(t("explore.search"), { type: "submit", icon: "hx-i-szukaj", attrs: { "aria-label": t("explore.search") } }) }));

  let seq = 0;
  async function load() {
    q.value = st.q;
    mount(ransom, toggleChip(t("kev.onlyRansomware"), st.ransomware, (v) => go({ ransomware: v })));
    const my = ++seq;
    if (!out.firstChild) mount(out, skeleton("table"));
    try {
      const r = await api.get("/kev", { q: st.q, ransomware: st.ransomware, limit: SIZE, offset: (st.page - 1) * SIZE }, ctx.signal);
      if (my !== seq) return;
      count.textContent = t("kev.count", { n: r.total });
      mount(
        out,
        table({
          caption: t("nav.kev"),
          columns: [
            { label: t("col.cve"), cls: "col-id", render: (k) => h("a", { href: "#/advisory/" + enc(k.cveId), text: k.cveId, dataset: { focusKey: k.cveId } }) },
            { label: t("kev.vendor"), render: (k) => [h("strong", { text: k.vendor }), " ", k.product] },
            { label: t("col.summary"), cls: "col-sum", render: (k) => h("span", { class: "clamp2", text: k.name }) },
            { label: t("kev.added"), cls: "nowrap", render: (k) => fmtDate(k.dateAdded, L) },
            { label: t("kev.due"), cls: "nowrap", render: (k) => (k.dueDate ? fmtDate(k.dueDate, L) : "") },
            { label: t("col.epss"), cls: "col-num", render: (k) => fmtPercent(typeof k.epss === "number" ? k.epss : k.epss?.score ?? null, L) },
            { label: t("kev.ransomware"), render: (k) => (k.ransomware ? chip(t("kev.ransomwareYes"), { kind: "kev" }) : h("span", { class: "subtle", text: t("kev.ransomwareNo") })) },
            { label: t("col.source"), sr: true, cls: "nowrap", render: (k) => extLink(kevUrl(k.cveId), t("kev.cisa"), { domain: false }) },
          ],
          rows: r.items,
          onActivate: (k) => ctx.navigate("#/advisory/" + enc(k.cveId)),
          empty: t("kev.empty"),
        }),
        pager({ page: st.page, size: SIZE, total: r.total, onPage: (n) => go({ page: n }) }),
      );
    } catch (e) {
      if (my === seq && !(e instanceof DOMException && e.name === "AbortError")) mount(out, errorBox(e, load));
    }
  }

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.data"), title: t("nav.kev"), lead: t("kev.lead") }),
      form,
      h("section", { class: "section", "aria-labelledby": "kev-res" }, sectionHead(t("explore.results"), [ransom], "kev-res"), count, out),
      h("p", { class: "legal" }, t("kev.notice"), " ", extLink("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", t("kev.catalog"))),
    ),
  );
  load();
  return {
    /** @param {URLSearchParams} p */
    onQuery(p) {
      st = readParams(p, { q: "text", ransomware: "bool", page: "page" });
      load();
      return true;
    },
  };
}
