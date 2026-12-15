// Packages (specialist): quick check of packages (POST /check) and of a technology (GET /tech).
// The form state lives in the address, so a check can be bookmarked.

import { h, mount, shape, icon } from "../lib/dom.js";
import { t, tCode, lang } from "../lib/i18n.js";
import { api, enc } from "../lib/api.js";
import { btn, busy, field, select, pageHead, sevLabel, kevChip, malChip, chip, extLink, link, table, errorBox, emptyState, copyBox } from "../lib/ui.js";
import { buildHash } from "../lib/filters.js";
import { fmtDate, fmtPercent, fmtNumber } from "../lib/format.js";
import { productLabel } from "../lib/sentences.js";
import { fixCommand } from "../lib/fix.js";
import { safeFromCheck } from "../lib/data.js";
import { ECOSYSTEMS } from "./explorer.js";

const VERDICT_TONE = { clean: "ok", vulnerable: "warn", malicious: "alert", unknown_ecosystem: "unknown", feed_missing: "unknown" };
const TECH_TONE = { supported: "ok", eol_soon: "warn", eol: "alert", unknown: "unknown" };

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.packages"));
  const L = lang();

  // ------------------------------------------------ packages
  const eco = select(ECOSYSTEMS.map((e) => /** @type {[string,string]} */ ([e, e])), ctx.query.get("eco") || "npm");
  const name = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", required: true, autocomplete: "off", spellcheck: "false", "data-search": "", placeholder: t("pkg.namePlaceholder") }));
  const version = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", autocomplete: "off", spellcheck: "false", placeholder: t("pkg.versionPlaceholder") }));
  name.value = ctx.query.get("name") ?? "";
  version.value = ctx.query.get("v") ?? "";
  const bulk = /** @type {HTMLTextAreaElement} */ (h("textarea", { class: "hx-textarea mono", rows: "5", spellcheck: "false", placeholder: t("pkg.bulkPlaceholder") }));
  const pkgOut = h("div", { "aria-live": "polite" });
  const checkBtn = btn(t("pkg.check"), { type: "submit", icon: "hx-i-szukaj" });

  /** @param {Array<{ ecosystem: string, name: string, version?: string | null }>} list */
  async function runCheck(list) {
    try {
      const r = await api.post("/check", { packages: list });
      mount(pkgOut, r.items.length === 1 ? checkResult(r.items[0], L) : bulkTable(r.items, L, ctx));
    } catch (e) {
      mount(pkgOut, errorBox(e));
    }
  }

  const pkgForm = h(
    "form",
    {
      class: "stack",
      on: {
        submit: (/** @type {Event} */ e) => {
          e.preventDefault();
          const lines = parseBulk(bulk.value);
          if (lines.length) return busy(checkBtn, () => runCheck(lines), t("pkg.checking"));
          if (!name.value.trim()) return name.focus();
          const q = { eco: eco.value, name: name.value.trim(), v: version.value.trim() };
          history.replaceState(null, "", buildHash("/packages", { ...q, tech: ctx.query.get("tech"), tv: ctx.query.get("tv") }));
          busy(checkBtn, () => runCheck([{ ecosystem: q.eco, name: q.name, version: q.v || null }]), t("pkg.checking"));
        },
      },
    },
    h("div", { class: "form-grid" }, field({ label: t("comp.ecosystem"), control: eco }), field({ label: t("comp.name"), control: name }), field({ label: t("comp.version"), control: version, help: t("pkg.versionHelp") })),
    h("details", { class: "fold" }, h("summary", null, icon("i-chevron"), h("span", { text: t("pkg.bulk") })), field({ label: t("pkg.bulkLabel"), control: bulk, help: t("pkg.bulkHelp") })),
    h("div", { class: "actions" }, checkBtn, btn(t("pkg.openCard"), { variant: "ghost", onClick: () => name.value.trim() && ctx.navigate("#/packages/" + enc(eco.value) + "/" + enc(name.value.trim())) })),
  );

  // ------------------------------------------------ technology
  const tech = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "text", autocomplete: "off", spellcheck: "false", placeholder: t("tech.namePlaceholder") }));
  const techV = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", autocomplete: "off", spellcheck: "false", placeholder: t("tech.versionPlaceholder") }));
  tech.value = ctx.query.get("tech") ?? "";
  techV.value = ctx.query.get("tv") ?? "";
  const techOut = h("div", { "aria-live": "polite" });
  const techBtn = btn(t("tech.check"), { type: "submit", icon: "hx-i-szukaj" });
  async function runTech() {
    try {
      const r = await api.get("/tech", { name: tech.value.trim(), version: techV.value.trim() || undefined });
      mount(techOut, techResult(r, L));
    } catch (e) {
      mount(techOut, errorBox(e));
    }
  }
  const techForm = h(
    "form",
    {
      class: "stack",
      on: {
        submit: (/** @type {Event} */ e) => {
          e.preventDefault();
          if (!tech.value.trim()) return tech.focus();
          history.replaceState(null, "", buildHash("/packages", { eco: ctx.query.get("eco"), name: ctx.query.get("name"), v: ctx.query.get("v"), tech: tech.value.trim(), tv: techV.value.trim() }));
          busy(techBtn, runTech, t("pkg.checking"));
        },
      },
    },
    h("div", { class: "form-grid" }, field({ label: t("tech.name"), control: tech, help: t("tech.nameHelp") }), field({ label: t("tech.version"), control: techV })),
    h("div", { class: "actions" }, techBtn, link("#/eol", t("tech.allEol"))),
  );

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.data"), title: t("nav.packages"), lead: t("pkg.lead") }),
      h("div", { class: "grid-2" }, h("section", { class: "panel stack", "aria-labelledby": "pkg-title" }, h("h2", { class: "section__title", id: "pkg-title", text: t("pkg.title") }), pkgForm, pkgOut), h("section", { class: "panel stack", "aria-labelledby": "tech-title" }, h("h2", { class: "section__title", id: "tech-title", text: t("tech.title") }), techForm, techOut)),
    ),
  );
  if (name.value.trim()) busy(checkBtn, () => runCheck([{ ecosystem: eco.value, name: name.value.trim(), version: version.value.trim() || null }]), t("pkg.checking"));
  if (tech.value.trim()) busy(techBtn, runTech, t("pkg.checking"));
  return { onQuery: () => true };
}

/** "npm lodash 4.17.20" per line, also "npm:lodash@4.17.20". @param {string} text */
export function parseBulk(text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(\S+?)[\s:]+(\S+?)(?:[\s@]+(\S+))?$/.exec(line);
    if (m) out.push({ ecosystem: /** @type {string} */ (m[1]), name: /** @type {string} */ (m[2]), version: m[3] ?? null });
    if (out.length >= 500) break;
  }
  return out;
}

/** @param {any} r PackageCheck @param {string} L */
function checkResult(r, L) {
  const tone = /** @type {any} */ (VERDICT_TONE)[r.verdict] ?? "unknown";
  const q = r.query;
  const cmd = r.safeVersion ? fixCommand(q.ecosystem, q.name, r.safeVersion) : null;
  return h(
    "div",
    { class: "check-result" },
    h("p", { class: "verdict" }, shape(tone, "tone-" + tone), h("span", { text: t("verdict." + r.verdict, { name: q.name, version: q.version ?? "" }) })),
    r.safeVersion
      ? h("div", { class: "stack stack--sm" }, h("p", { class: "small", text: t("pkg.safeVersion", { version: r.safeVersion }) }), cmd ? copyBox(cmd) : null)
      : safeFromCheck(r) === "review"
        ? h("p", { class: "small", text: t("pkg.safeNeedsReview") })
        : null,
    r.hits.length
      ? h(
          "ul",
          { class: "stack stack--sm" },
          r.hits.map((/** @type {any} */ x) =>
            h(
              "li",
              { class: "fcard" },
              h("div", { class: "fcard__meta" }, sevLabel(x.severity), x.kev ? kevChip() : null, x.malicious ? malChip() : null, x.epss !== null && x.epss >= 0.1 ? chip(t("badge.epss", { value: fmtPercent(x.epss, L) }), { kind: "epss" }) : null, x.confidence === "needs_review" ? chip(t("badge.review"), { kind: "warn" }) : null),
              h("p", { class: "fcard__what" }, h("a", { href: "#/advisory/" + enc(x.advisoryId), text: x.advisoryId }), x.summary ? h("span", { class: "muted", text: " " + x.summary }) : null),
              h("p", { class: "small", text: x.fixedVersion ? t("pkg.fixedIn", { version: x.fixedVersion }) : t("adv.noFix") }),
              h("div", { class: "fcard__links" }, x.links.slice(0, 3).map((/** @type {string} */ u) => extLink(u))),
            ),
          ),
        )
      : null,
    lookalikeLine(q.ecosystem, r.lookalike),
    notesLine(r, L),
    h("p", null, link("#/packages/" + enc(q.ecosystem) + "/" + enc(q.name), t("pkg.openCard"))),
  );
}

/**
 * Typosquatting hint (check_packages note name.lookalike): the name is very close to a well-known package and is not
 * known itself. Informational: never a finding, never the gate.
 * @param {string} eco @param {any} l LookalikeNote or null
 */
export function lookalikeLine(eco, l) {
  if (!l) return null;
  return h(
    "div",
    { class: "stack stack--sm" },
    h("p", { class: "row row--wrap" }, chip(t("badge.lookalike"), { kind: "warn" }), h("span", { text: t("pkg.lookalike", { name: l.name }) })),
    h("p", { class: "small muted" }, h("span", { text: tCode("lookalike.rule.", l.rule, { name: l.name }) + " " }), link("#/packages/" + enc(eco) + "/" + enc(l.name), t("pkg.lookalikeOpen", { name: l.name }))),
  );
}

/** @param {any} r @param {string} L */
function notesLine(r, L) {
  // a note may carry an argument after the first colon (a Maven name has colons of its own); the look-alike note has
  // its own line above
  const notes = (r.notes ?? [])
    .filter((/** @type {string} */ n) => !(r.lookalike && n.startsWith("name.lookalike:")))
    .map((/** @type {string} */ n) => {
      const i = n.indexOf(":");
      return tCode("note.", i < 0 ? n : n.slice(0, i), { name: i < 0 ? "" : n.slice(i + 1) });
    });
  if (r.feedAgeMinutes !== null && r.feedAgeMinutes !== undefined) notes.push(t("pkg.feedAge", { n: r.feedAgeMinutes }));
  return notes.length ? h("ul", { class: "small muted stack stack--sm" }, notes.map((/** @type {string} */ n) => h("li", { text: n }))) : null;
}

/** @param {any[]} items @param {string} L @param {import("../app.js").ViewCtx} ctx */
function bulkTable(items, L, ctx) {
  const bad = items.filter((x) => x.verdict === "vulnerable" || x.verdict === "malicious").length;
  return h(
    "div",
    { class: "stack" },
    h("p", { class: "small", text: t("pkg.bulkSummary", { n: items.length, bad }) }),
    table({
      caption: t("pkg.bulkResult"),
      columns: [
        { label: t("comp.name"), render: (r) => h("a", { href: "#/packages/" + enc(r.query.ecosystem) + "/" + enc(r.query.name), text: r.query.name }) },
        { label: t("comp.version"), cls: "mono", render: (r) => r.query.version ?? "" },
        { label: t("comp.ecosystem"), render: (r) => r.query.ecosystem },
        { label: t("col.verdict"), render: (r) => { const tone = /** @type {any} */ (VERDICT_TONE)[r.verdict] ?? "unknown"; return h("span", { class: "row" }, shape(tone, "tone-" + tone), h("span", { text: t("verdictShort." + r.verdict) })); } },
        { label: t("col.severity"), render: (r) => (r.hits.length ? sevLabel(r.severity) : "") },
        { label: t("pkg.safe"), cls: "mono", render: (r) => r.safeVersion ?? (safeFromCheck(r) === "review" ? h("span", { class: "small", text: t("pkg.safeReviewShort") }) : "") },
        { label: t("col.hits"), cls: "col-num", render: (r) => fmtNumber(r.hits.length, L) },
      ],
      rows: items,
      onActivate: (r) => ctx.navigate("#/packages/" + enc(r.query.ecosystem) + "/" + enc(r.query.name)),
    }),
  );
}

/** @param {any} r TechCheck @param {string} L */
function techResult(r, L) {
  const tone = /** @type {any} */ (TECH_TONE)[r.status] ?? "unknown";
  if (!r.product) return emptyState({ title: t("tech.notFound", { name: r.query.name }), text: t("tech.notFoundText") });
  const label = productLabel(r.product);
  return h(
    "div",
    { class: "check-result" },
    h("p", { class: "verdict" }, shape(tone, "tone-" + tone), h("span", { text: t("tech." + r.status, { product: label, cycle: r.cycle ?? r.query.version ?? "", date: r.eolFrom ? fmtDate(r.eolFrom, L) : "" }) })),
    r.latest ? h("p", { class: "small", text: t("tech.latest", { product: label, version: r.latest }) }) : null,
    r.kev.length
      ? h("div", { class: "stack stack--sm" }, h("h3", { class: "hx-label", text: t("tech.kev", { n: r.kev.length }) }), h("ul", { class: "stack stack--sm" }, r.kev.map((/** @type {any} */ k) => h("li", null, h("a", { href: "#/advisory/" + enc(k.cveId), class: "mono", text: k.cveId }), " ", h("span", { class: "muted", text: k.name }), k.ransomware ? [" ", chip(t("kev.ransomware"), { kind: "kev" })] : null))), h("p", { class: "small subtle", text: t("tech.kevHeuristic") }))
      : null,
    h("div", { class: "fcard__links" }, r.links.map((/** @type {string} */ u) => extLink(u))),
  );
}
