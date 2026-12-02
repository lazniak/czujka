// Explorer (specialist): full-text search with filters, sort, paging, saved queries, export of the page.
// The whole filter state lives in the address, so every view can be bookmarked and shared.

import { h, mount, icon, debounce } from "../lib/dom.js";
import { t, lang } from "../lib/i18n.js";
import { api, enc, isAbort } from "../lib/api.js";
import { btn, busy, sevLabel, kevChip, malChip, chip, table, pager, field, select, toggleChip, pageHead, sectionHead, dialog, toast, errorText, errorBox, skeleton, emptyState, searchField } from "../lib/ui.js";
import { explorerFromParams, explorerToParams, explorerToApi, buildHash, parseQuery, SEVERITIES, SORTS, ID_FAMILIES, PAGE_SIZES } from "../lib/filters.js";
import { fmtDate, fmtNumber, fmtPercent } from "../lib/format.js";
import { toCsv, isTotalCapped } from "../lib/data.js";
import { looksLikeId } from "../lib/links.js";

export const ECOSYSTEMS = ["npm", "PyPI", "Maven", "Go", "crates.io", "NuGet", "Packagist", "RubyGems", "Hex", "Pub", "GitHub Actions", "Debian", "Alpine", "Ubuntu"];

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.explore"));
  let s = explorerFromParams(ctx.query);
  const L = lang();
  /** @type {any[]} */
  let lastRows = [];
  let seq = 0;

  const go = (/** @type {Partial<typeof s>} */ patch, resetPage = true) => {
    s = { ...s, ...patch, ...(resetPage && !("page" in patch) ? { page: 1 } : {}) };
    ctx.navigate(buildHash("/explore", explorerToParams(s)));
  };
  /** Text filters wait until typing stops. */
  const goLater = debounce((/** @type {Partial<typeof s>} */ patch) => go(patch), 450);

  // ------------------------------------------------ controls
  const q = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "search", "data-search": "", placeholder: t("explore.placeholder"), "aria-label": t("explore.query"), autocomplete: "off", spellcheck: "false", maxlength: "300" }));
  const qForm = h("form", { role: "search", on: { submit: (/** @type {Event} */ e) => { e.preventDefault(); submitQuery(); } } }, searchField({ label: t("explore.query"), control: q, help: t("explore.queryHelp"), button: btn(t("explore.search"), { type: "submit", icon: "hx-i-szukaj", attrs: { "aria-label": t("explore.search") } }) }));
  const terms = h("p", { class: "small subtle", "aria-live": "polite" });

  function submitQuery() {
    const v = q.value.trim();
    if (looksLikeId(v) && !s.eco && !s.pkg) {
      const id = v.toUpperCase().startsWith("GHSA-") ? "GHSA-" + v.slice(5).toLowerCase() : v.toUpperCase();
      ctx.navigate("#/advisory/" + enc(id));
      return;
    }
    go({ q: v });
  }
  q.addEventListener("input", () => showTerms(q.value));
  /** @param {string} v */
  function showTerms(v) {
    const parts = parseQuery(v);
    mount(terms, parts.length ? [t("explore.readAs") + " ", parts.map((p, i) => [i ? " " + t("explore.and") + " " : null, h("span", { class: "mono", text: p.kind === "phrase" ? `„${p.text}”` : p.kind === "prefix" ? p.text + "*" : p.text }), h("span", { class: "sr", text: " " + t("explore.term." + p.kind) })])] : null);
  }

  const eco = select([["", t("explore.anyEcosystem")], ...ECOSYSTEMS.map((e) => /** @type {[string,string]} */ ([e, e]))], s.eco, (v) => go({ eco: v }));
  const pkg = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "text", autocomplete: "off", spellcheck: "false", placeholder: t("explore.pkgPlaceholder") }));
  pkg.addEventListener("input", () => goLater({ pkg: pkg.value.trim() }));
  pkg.addEventListener("change", () => { goLater.cancel(); if (pkg.value.trim() !== s.pkg) go({ pkg: pkg.value.trim() }); });
  const src = select([["", t("explore.anySource")], ...ID_FAMILIES.map((x) => /** @type {[string,string]} */ ([x, x]))], s.src, (v) => go({ src: v }));
  const cwe = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", autocomplete: "off", spellcheck: "false", placeholder: "CWE-79", inputmode: "text" }));
  cwe.addEventListener("input", () => goLater({ cwe: cwe.value.trim() }));
  cwe.addEventListener("change", () => { goLater.cancel(); if (cwe.value.trim() !== s.cwe) go({ cwe: cwe.value.trim() }); });
  const from = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date" }));
  const to = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date" }));
  const mod = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "date" }));
  from.addEventListener("change", () => go({ from: from.value }));
  to.addEventListener("change", () => go({ to: to.value }));
  mod.addEventListener("change", () => go({ mod: mod.value }));
  const epss = /** @type {HTMLInputElement} */ (h("input", { type: "range", min: "0", max: "1", step: "0.05", "aria-label": t("explore.epssMin") }));
  const epssOut = h("output", { "aria-live": "polite" });
  epss.addEventListener("input", () => (epssOut.textContent = fmtPercent(Number(epss.value), L, 0)));
  epss.addEventListener("change", () => go({ epss: Number(epss.value) }));
  const sort = select(SORTS.map((x) => /** @type {[string,string]} */ ([x, t("sort." + x)])), s.sort, (v) => go({ sort: v }));
  const order = select([["desc", t("order.desc")], ["asc", t("order.asc")]], s.order, (v) => go({ order: v }));
  const size = select(PAGE_SIZES.map((x) => /** @type {[string,string]} */ ([String(x), t("explore.perPage", { n: x })])), String(s.size), (v) => go({ size: Number(v) }));
  const sevBox = h("div", { class: "row row--wrap", role: "group", "aria-label": t("explore.severity") });
  const flagBox = h("div", { class: "row row--wrap", role: "group", "aria-label": t("explore.flags") });

  function syncControls() {
    q.value = s.q;
    showTerms(s.q);
    eco.value = s.eco;
    pkg.value = s.pkg;
    src.value = s.src;
    cwe.value = s.cwe;
    from.value = s.from;
    to.value = s.to;
    mod.value = s.mod;
    epss.value = String(s.epss);
    epssOut.textContent = fmtPercent(s.epss, L, 0);
    sort.value = s.sort;
    order.value = s.order;
    order.disabled = s.sort === "relevance";
    size.value = String(s.size);
    mount(sevBox, SEVERITIES.map((v) => toggleChip(t("sev." + v), s.sev.includes(v), (on) => go({ sev: on ? [...s.sev, v] : s.sev.filter((x) => x !== v) }))));
    mount(
      flagBox,
      toggleChip(t("badge.kev"), s.kev, (on) => go({ kev: on })),
      toggleChip(t("badge.malicious"), s.mal, (on) => go({ mal: on })),
      toggleChip(t("explore.affectsMe"), s.me, (on) => go({ me: on })),
    );
  }

  const filters = h(
    "details",
    { class: "panel fold", open: hasFilters(s) || null },
    h("summary", null, icon("i-chevron"), icon("i-filter"), h("span", { text: t("explore.filters") })),
    h(
      "div",
      { class: "stack" },
      h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("explore.severity") }), sevBox),
      h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("explore.flags") }), flagBox),
      h(
        "div",
        { class: "form-grid" },
        field({ label: t("explore.ecosystem"), control: eco }),
        field({ label: t("explore.package"), control: pkg }),
        field({ label: t("explore.source"), control: src }),
        field({ label: t("explore.cwe"), control: cwe }),
        field({ label: t("explore.from"), control: from }),
        field({ label: t("explore.to"), control: to }),
        field({ label: t("explore.modified"), control: mod }),
        h("div", { class: "hx-field" }, h("span", { class: "hx-label", text: t("explore.epssMin") }), h("div", { class: "range" }, epss, epssOut)),
      ),
      h("div", { class: "actions" }, btn(t("explore.reset"), { variant: "ghost", size: "sm", icon: "i-refresh", onClick: () => ctx.navigate("#/explore") })),
    ),
  );

  // ------------------------------------------------ results
  const count = h("p", { class: "small muted", role: "status", "aria-live": "polite" });
  const results = h("div");
  const savedBox = h("div", { class: "row row--wrap" });

  const exportCsv = btn(t("explore.csv"), { variant: "ghost", size: "sm", icon: "hx-i-pobierz", onClick: () => exportPage("csv") });
  const exportJson = btn(t("explore.json"), { variant: "ghost", size: "sm", icon: "hx-i-pobierz", onClick: () => exportPage("json") });
  const saveBtn = btn(t("explore.save"), { variant: "secondary", size: "sm", icon: "hx-i-plus", onClick: () => saveQuery() });

  /** @param {"csv"|"json"} kind */
  function exportPage(kind) {
    if (!lastRows.length) return toast(t("explore.exportEmpty"), { kind: "info" });
    const header = ["id", "aliases", "summary", "severity", "cvss", "epss", "kev", "malicious", "packages", "published", "modified", "local"];
    const rows = lastRows.map((a) => [a.id, a.aliases.join(" "), a.summary ?? "", a.severity, a.cvssScore ?? "", a.epss ?? "", a.kev, a.malicious, a.packages.map((/** @type {any} */ p) => `${p.ecosystem}/${p.name}`).join(" "), a.published ? new Date(a.published).toISOString().slice(0, 10) : "", a.modified ? new Date(a.modified).toISOString().slice(0, 10) : "", a.localHits]);
    const body = kind === "csv" ? "﻿" + toCsv(header, rows) : JSON.stringify(lastRows, null, 2);
    const blob = new Blob([body], { type: kind === "csv" ? "text/csv;charset=utf-8" : "application/json" });
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: `czujka-advisories-p${s.page}.${kind}` });
    document.body.appendChild(a);
    /** @type {HTMLAnchorElement} */ (a).click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast(t("explore.exported", { n: lastRows.length }), { kind: "ok" });
  }

  async function loadSaved() {
    try {
      const r = await api.get("/saved-queries", undefined, ctx.signal);
      mount(
        savedBox,
        r.items.length
          ? r.items.map((/** @type {any} */ x) =>
              h(
                "span",
                { class: "chip chip--gold" },
                h("a", { class: "plain", href: "#/explore?" + String(x.query).replace(/^\?/, ""), text: x.name }),
                h("button", { type: "button", class: "hx-btn hx-btn--ghost hx-btn--sm hx-btn--icon", "aria-label": t("explore.savedRemove", { name: x.name }), on: { click: async () => { try { await api.del("/saved-queries/" + x.id); loadSaved(); } catch (e) { toast(errorText(e), { kind: "error" }); } } } }, icon("hx-i-zamknij", "ic ic--sm")),
              ),
            )
          : h("span", { class: "small subtle", text: t("explore.savedNone") }),
      );
    } catch {
      mount(savedBox);
    }
  }

  function saveQuery() {
    const name = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "text", maxlength: "80", required: true }));
    name.value = s.q || t("explore.savedDefault");
    const errBox = h("div", { role: "alert" });
    const ok = btn(t("action.save"), { icon: "hx-i-check" });
    const d = dialog({ title: t("explore.save"), size: "narrow", body: h("div", { class: "stack" }, field({ label: t("explore.savedName"), control: name }), h("p", { class: "small subtle mono", text: explorerToParams(s) || t("explore.savedAll") }), errBox), foot: [btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() }), ok], initialFocus: name });
    ok.addEventListener("click", () =>
      busy(ok, async () => {
        try {
          await api.post("/saved-queries", { name: name.value.trim(), query: explorerToParams(s) });
          d.close();
          toast(t("explore.saved"), { kind: "ok" });
          loadSaved();
        } catch (e) {
          mount(errBox, h("p", { class: "hx-error-text", text: errorText(e) }));
        }
      }),
    );
  }

  /** @type {AbortController | null} */
  let pending = null;
  ctx.signal.addEventListener("abort", () => pending?.abort(), { once: true });
  async function search() {
    const my = ++seq;
    pending?.abort();
    const ctrl = new AbortController();
    pending = ctrl;
    if (!lastRows.length) mount(results, skeleton("table"));
    results.setAttribute("aria-busy", "true");
    try {
      const r = await api.get("/advisories", explorerToApi(s), ctrl.signal);
      if (my !== seq) return;
      lastRows = r.items;
      count.textContent = isTotalCapped(r) ? t("explore.countCapped", { n: r.total }) : t("explore.count", { n: r.total });
      mount(
        results,
        r.total === 0
          ? emptyState({ title: t("explore.none"), text: t("explore.noneText"), actions: [btn(t("explore.reset"), { variant: "secondary", onClick: () => ctx.navigate("#/explore") })] })
          : [
              table({
                caption: t("explore.results"),
                columns: [
                  { label: t("col.id"), cls: "col-id", render: (a) => h("a", { href: "#/advisory/" + enc(a.id), text: a.id, dataset: { focusKey: a.id } }) },
                  { label: t("col.summary"), cls: "col-sum", render: (a) => [h("span", { class: "clamp2", text: a.summary ?? t("adv.noSummary") }), a.aliases.length ? h("span", { class: "small subtle mono", text: a.aliases.slice(0, 3).join(" ") }) : null] },
                  { label: t("col.severity"), render: (a) => [sevLabel(a.severity), a.cvssScore ? h("span", { class: "small subtle", text: " " + fmtNumber(a.cvssScore, L, { minimumFractionDigits: 1 }) }) : null] },
                  { label: t("col.epss"), cls: "col-num", render: (a) => (a.epss === null ? "" : fmtPercent(a.epss, L)) },
                  { label: t("col.flags"), render: (a) => h("span", { class: "row row--wrap" }, a.kev ? kevChip() : null, a.malicious ? malChip() : null, a.withdrawn ? chip(t("adv.withdrawn")) : null) },
                  { label: t("col.packages"), render: (a) => [a.packages.slice(0, 2).map((/** @type {any} */ p, /** @type {number} */ i) => [i ? ", " : null, h("a", { href: "#/packages/" + enc(p.ecosystem) + "/" + enc(p.name), text: p.name })]), a.packages.length > 2 ? h("span", { class: "subtle", text: " " + t("explore.more", { n: a.packages.length - 2 }) }) : null] },
                  { label: t("col.published"), cls: "nowrap", render: (a) => fmtDate(a.published, L) },
                  { label: t("col.local"), cls: "col-num", render: (a) => (a.localHits ? chip(fmtNumber(a.localHits, L), { kind: "warn", title: t("explore.localHits", { n: a.localHits }) }) : "") },
                ],
                rows: r.items,
                onActivate: (a) => ctx.navigate("#/advisory/" + enc(a.id)),
              }),
              pager({ page: s.page, size: s.size, total: r.total, onPage: (n) => go({ page: n }, false) }),
            ],
      );
    } catch (e) {
      if (my !== seq || isAbort(e)) return;
      lastRows = [];
      mount(results, errorBox(e, search));
    } finally {
      if (my === seq) results.removeAttribute("aria-busy");
    }
  }

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.data"), title: t("nav.explore"), lead: t("explore.lead") }),
      h("div", { class: "stack" }, qForm, terms),
      h("div", { class: "row row--wrap" }, h("span", { class: "hx-label", text: t("explore.savedTitle") }), savedBox),
      filters,
      h("section", { class: "section", "aria-labelledby": "res-title" }, sectionHead(t("explore.results"), [h("label", { class: "row small" }, h("span", { text: t("explore.sort") }), sort), order, size, saveBtn, exportCsv, exportJson], "res-title"), count, results),
    ),
  );
  /** Filter changes come in bursts (chips, dates): wait a moment, the newest one wins. */
  const searchSoon = debounce(() => search(), 200);
  syncControls();
  loadSaved();
  search();

  return {
    /** @param {URLSearchParams} qp */
    onQuery(qp) {
      s = explorerFromParams(qp);
      syncControls();
      searchSoon();
      return true;
    },
  };
}

/** @param {import("../lib/filters.js").ExplorerState} s */
function hasFilters(s) {
  return !!(s.eco || s.pkg || s.sev.length || s.kev || s.mal || s.epss || s.cwe || s.src || s.from || s.to || s.mod || s.me);
}
