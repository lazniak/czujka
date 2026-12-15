// Sources and licences (specialist): required notices verbatim, feeds with status, size and SHA-256,
// switch, "download now" with live progress, the cache with size, limit and cleaning, and the snapshots of the
// public data with "undo the last update" (a person's decision, confirmed in a dialog).

import { h, mount, shape } from "../lib/dom.js";
import { t, tCode, has, lang } from "../lib/i18n.js";
import { api, enc } from "../lib/api.js";
import { btn, busy, pageHead, sectionHead, extLink, chip, table, toast, errorText, liveSection, progress, confirmDialog, dl, copyText, dialog } from "../lib/ui.js";
import { fmtRelative, fmtBytes, fmtNumber, fmtDateTime } from "../lib/format.js";
import { prefixesOf, sourceOfFeed, needsConsent } from "../lib/licences.js";
import { feedErrorParams, SHRINK_CODES } from "../lib/data.js";

const TONE = { ok: "ok", running: "unknown", never: "unknown", stale: "warn", error: "alert", disabled: "unknown" };

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.sources"));
  const L = lang();
  /** @type {Map<string, { el: HTMLElement, bar: ReturnType<typeof progress>, text: HTMLElement }>} */
  const bars = new Map();

  const feedsBox = h("div", { class: "stack" });
  /** @type {any[]} */
  let sources = [];
  const cacheBox = h("div");
  const snapBox = h("div");
  const sourcesBox = h("div", { class: "stack stack--lg" });

  const all = btn(t("feeds.updateAll"), { icon: "hx-i-pobierz" });
  all.addEventListener("click", () =>
    busy(all, async () => {
      try {
        await api.post("/feeds/update", {});
        toast(t("feeds.started"), { kind: "ok" });
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      }
    }),
  );

  /** @param {string} id */
  function bar(id) {
    let b = bars.get(id);
    if (!b) {
      const p = progress({ label: t("feeds.progressOf", { feed: id }) });
      const text = h("span", { class: "small subtle" });
      b = { el: h("div", { class: "progress-line feed-row-progress" }, p.el, text), bar: p, text };
      bars.set(id, b);
    }
    return b;
  }

  const feeds = liveSection(
    feedsBox,
    () => api.get("/feeds", undefined, ctx.signal),
    (r) => {
      const now = ctx.now();
      cacheView(r.cache);
      for (const f of r.items) if (f.status === "running") bar(f.id);
      return table({
        caption: t("feeds.title"),
        columns: [
          { label: t("feeds.feed"), render: (f) => [h("strong", { text: f.label }), h("br"), h("span", { class: "mono small subtle", text: f.id }), needsConsent(f, sources) ? [h("br"), h("span", { class: "small subtle", text: t("feeds.userOnly") })] : null] },
          { label: t("col.status"), render: (f) => statusCell(f, now, L, bars.get(f.id), acceptShrink) },
          { label: t("feeds.records"), cls: "col-num", render: (f) => fmtNumber(f.records, L) },
          { label: t("feeds.size"), cls: "col-num", render: (f) => (f.bytes ? fmtBytes(f.bytes, L) : "") },
          { label: t("feeds.sha"), render: (f) => (f.sha256 ? h("button", { type: "button", class: "hx-btn hx-btn--ghost hx-btn--sm mono", title: f.sha256, "aria-label": t("feeds.copySha", { feed: f.label }), on: { click: () => copyText(f.sha256) }, text: f.sha256.slice(0, 12) + "…" }) : "") },
          { label: t("feeds.next"), cls: "nowrap", render: (f) => (f.enabled && f.nextDueAt ? fmtRelative(f.nextDueAt, now, L) : "") },
          { label: t("feeds.enabled"), render: (f) => toggle(f) },
          { label: t("feeds.actions"), sr: true, render: (f) => (f.enabled ? btn(t("feeds.updateOne"), { variant: "ghost", size: "sm", icon: "hx-i-pobierz", onClick: (e) => updateOne(/** @type {HTMLButtonElement} */ (e.currentTarget), f.id) }) : "") },
        ],
        rows: r.items,
      });
    },
    { skeleton: "table", signal: ctx.signal },
  );

  /** @param {any} f */
  function toggle(f) {
    const input = /** @type {HTMLInputElement} */ (h("input", { class: "hx-switch", type: "checkbox", role: "switch", "aria-label": t("feeds.toggle", { feed: f.label }) }));
    input.checked = f.enabled;
    input.addEventListener("change", async () => {
      if (input.checked && needsConsent(f, sources)) {
        const ok = await consentDialog(f, /** @type {any} */ (sourceOfFeed(f, sources)));
        if (!ok) {
          input.checked = false;
          return;
        }
      }
      try {
        await api.patch("/feeds/" + enc(f.id), { enabled: input.checked });
        toast(input.checked ? t("feeds.on", { feed: f.label }) : t("feeds.off", { feed: f.label }), { kind: "ok" });
        feeds.refresh();
      } catch (e) {
        input.checked = !input.checked;
        toast(errorText(e), { kind: "error" });
      }
    });
    return input;
  }

  /** @param {HTMLButtonElement} b @param {string} id */
  function updateOne(b, id) {
    return busy(b, async () => {
      try {
        await api.post("/feeds/update", { feedId: id });
        bar(id);
        feeds.refresh();
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      }
    });
  }

  /**
   * U-24: the source lost many records at once and Czujka kept the previous data. Accepting the drop is a person's
   * decision about this one source (no agent can make it): the dialog shows the numbers and why it matters.
   * @param {HTMLButtonElement} b @param {any} f
   */
  async function acceptShrink(b, f) {
    const ok = await confirmDialog({
      title: t("feeds.shrink.title", { feed: f.label }),
      text: feedErrText(f) + " " + t("feeds.shrink.warning"),
      confirm: t("feeds.shrink.confirm"),
      danger: true,
    });
    if (!ok) return;
    await busy(b, async () => {
      try {
        await api.post("/feeds/update", { feedId: f.id, force: true, acceptShrink: true });
        toast(t("feeds.shrink.started", { feed: f.label }), { kind: "ok" });
        bar(f.id);
        feeds.refresh();
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      }
    });
  }

  /** @param {any} c */
  function cacheView(c) {
    if (!c) return mount(cacheBox);
    const clean = btn(t("cache.clean"), { variant: "secondary", size: "sm", icon: "i-trash" });
    clean.addEventListener("click", () => busy(clean, () => cleanCache(false)));
    const wipe = btn(t("cache.cleanAll"), { variant: "ghost", size: "sm" });
    wipe.addEventListener("click", async () => {
      const ok = await confirmDialog({ title: t("cache.cleanAllTitle"), text: t("cache.cleanAllText"), confirm: t("cache.cleanAll"), danger: true });
      if (ok) await busy(wipe, () => cleanCache(true));
    });
    const share = c.maxBytes ? c.bytes / c.maxBytes : 0;
    mount(
      cacheBox,
      h(
        "div",
        { class: "stack" },
        dl([
          [t("cache.dir"), h("span", { class: "mono small", text: c.dir })],
          [t("cache.size"), t("cache.sizeOf", { size: fmtBytes(c.bytes, L), max: fmtBytes(c.maxBytes, L), files: c.files })],
        ]),
        h("div", { class: "meter", role: "img", "aria-label": t("cache.meter", { pct: Math.round(share * 100) }), vars: { "--p": String(Math.min(1, share)), "--m": "0.9" } }, h("span", { class: "meter__fill" }), h("span", { class: "meter__mark" })),
        h("p", { class: "small subtle", text: t("cache.help") }),
        h("div", { class: "actions" }, clean, wipe, h("a", { class: "hx-link small", href: "#/settings", text: t("cache.limits") })),
      ),
    );
  }

  const snaps = liveSection(snapBox, () => api.get("/db/snapshots", undefined, ctx.signal), (r) => snapView(r), { skeleton: "table", signal: ctx.signal });

  /**
   * Snapshots of the public data taken before updates that changed it. Undo puts back the state before the newest
   * one; projects, findings and settings stay. Only here and in the CLI, never through an agent.
   * @param {any} r
   */
  function snapView(r) {
    const now = ctx.now();
    const next = r.items.find((/** @type {any} */ x) => x.applicable);
    return h(
      "div",
      { class: "stack" },
      r.items.length
        ? table({
            caption: t("snap.title"),
            columns: [
              { label: t("snap.created"), cls: "nowrap", render: (s) => h("span", { title: fmtDateTime(s.createdAt, L), text: fmtRelative(s.createdAt, now, L) }) },
              { label: t("snap.feeds"), render: (s) => h("span", { class: "mono small", text: s.feeds.join(", ") }) },
              { label: t("snap.rows"), cls: "col-num", render: (s) => fmtNumber(s.rows, L) },
              { label: t("feeds.size"), cls: "col-num", render: (s) => fmtBytes(s.bytes, L) },
              { label: t("snap.next"), render: (s) => (s.applicable ? chip(t("snap.nextChip"), { kind: "gold" }) : "") },
            ],
            rows: r.items,
          })
        : h("p", { class: "muted", text: t("snap.none") }),
      dl([
        [t("cache.dir"), h("span", { class: "mono small", text: r.dir })],
        [t("cache.size"), t("snap.sizeOf", { size: fmtBytes(r.bytes, L), keep: r.keep, days: r.maxAgeDays })],
      ]),
      h("p", { class: "small subtle", text: t("snap.help") }),
      next ? h("div", { class: "actions" }, btn(t("snap.rollback"), { variant: "secondary", size: "sm", onClick: (e) => rollback(/** @type {HTMLButtonElement} */ (e.currentTarget), next) })) : null,
    );
  }

  /** @param {HTMLButtonElement} b @param {any} s */
  async function rollback(b, s) {
    const when = fmtDateTime(s.createdAt, L);
    const ok = await confirmDialog({ title: t("snap.confirmTitle"), text: t("snap.confirmText", { when, feeds: s.feeds.join(", ") }), confirm: t("snap.rollback"), danger: true });
    if (!ok) return;
    await busy(b, async () => {
      try {
        const r = await api.post("/db/rollback", { confirm: true });
        toast(t("snap.done", { when, rows: fmtNumber(r.restoredRows, L) }), { kind: "ok" });
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      }
      snaps.refresh();
      feeds.refresh();
    });
  }

  /** @param {boolean} everything */
  async function cleanCache(everything) {
    try {
      const r = await api.post("/feeds/cache/clean", { all: everything });
      toast(t("cache.cleaned", { files: r.removedFiles, size: fmtBytes(r.freedBytes, L) }), { kind: "ok" });
      feeds.refresh();
    } catch (e) {
      toast(errorText(e), { kind: "error" });
    }
  }

  async function loadSources() {
    try {
      const r = await api.get("/sources", undefined, ctx.signal);
      sources = r.items ?? [];
      const families = sources.filter((/** @type {any} */ x) => x.id.startsWith("osv-"));
      const others = sources.filter((/** @type {any} */ x) => !x.id.startsWith("osv-"));
      mount(sourcesBox, others.map((/** @type {any} */ x) => sourcePanel(x, x.id === "osv" ? familiesTable(families) : null)));
      feeds.refresh();
    } catch (e) {
      mount(sourcesBox, h("p", { class: "hx-error-text", text: errorText(e) }));
    }
  }

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.trust"), title: t("nav.sources"), lead: t("sources.lead"), actions: [all] }),
      h("section", { class: "section", "aria-labelledby": "feeds-t" }, sectionHead(t("feeds.title"), [], "feeds-t"), feedsBox),
      h("section", { class: "section", "aria-labelledby": "cache-t" }, sectionHead(t("cache.title"), [], "cache-t"), cacheBox),
      h("section", { class: "section", "aria-labelledby": "snap-t" }, sectionHead(t("snap.title"), [], "snap-t"), snapBox),
      h("section", { class: "section", "aria-labelledby": "src-t" }, sectionHead(t("sources.title"), [], "src-t"), h("p", { class: "muted", text: t("sources.intro") }), sourcesBox),
    ),
  );
  loadSources();

  return {
    /** @param {string} name @param {any} d */
    onEvent(name, d) {
      if (name === "feed.started") {
        bar(d.feedId).bar.set(null, null);
        feeds.refresh();
      } else if (name === "feed.progress") {
        const b = bar(d.feedId);
        b.bar.set(d.done, d.total);
        b.text.textContent = t("feeds.phase." + d.phase, { done: d.phase === "download" ? fmtBytes(d.done, L) : fmtNumber(d.done, L) + "%", total: d.phase === "download" ? fmtBytes(d.total, L) : "" });
        if (!b.el.isConnected) feeds.refresh();
      } else if (name === "feed.finished") {
        const b = bars.get(d.feedId);
        b?.bar.stop();
        bars.delete(d.feedId);
        toast(d.outcome === "error" ? t("feeds.failed", { feed: d.feedId, error: tCode("error.", d.errorCode ?? "unknown") }) : t("feeds.done", { feed: d.feedId, added: d.added, changed: d.changed }), { kind: d.outcome === "error" ? "error" : "ok" });
        feeds.refresh();
        snaps.refresh();
      } else if (name === "db.restored") {
        feeds.refresh();
        snaps.refresh();
      } else if (name === "stream.reconnected") {
        feeds.refresh();
        snaps.refresh();
      }
    },
    cleanup() {
      for (const b of bars.values()) b.bar.stop();
    },
  };
}

/**
 * One source: publisher, homepage, licence, attribution, hosts and the required notice verbatim.
 * @param {any} s
 * @param {HTMLElement | null} extra
 */
function sourcePanel(s, extra) {
  return h(
    "article",
    { class: "panel stack", "aria-labelledby": "src-" + s.id },
    h("div", { class: "row row--between row--wrap" }, h("h3", { class: "section__title", id: "src-" + s.id, text: s.title }), chip(s.mode === "default" ? t("source.default") : t("source.optional"), { kind: s.mode === "default" ? "gold" : undefined })),
    dl([
      [t("source.publisher"), s.publisher],
      [t("source.homepage"), extLink(s.homepage)],
      [t("source.licence"), extLink(s.licenceUrl, s.licenceName)],
      [t("source.attribution"), h("span", { text: s.attribution })],
      [t("source.hosts"), s.hosts?.length ? h("ul", { class: "hostlist" }, s.hosts.map((/** @type {string} */ x) => h("li", { text: x }))) : null],
    ]),
    s.requiredNotice ? h("div", { class: "stack stack--sm" }, h("h4", { class: "hx-label", text: t("source.notice") }), h("blockquote", { class: "quote" }, h("p", { class: "quote__text notice", lang: "en", text: s.requiredNotice }))) : null,
    has("sources.terms." + s.id) ? h("p", { class: "small muted", text: t("sources.terms." + s.id) }) : null,
    extra,
  );
}

/**
 * OSV records carry the licence of their publisher: one row per identifier family, with the notice verbatim.
 * @param {any[]} families
 */
function familiesTable(families) {
  if (!families.length) return null;
  return h(
    "div",
    { class: "stack stack--sm" },
    h("h4", { class: "hx-label", text: t("sources.families") }),
    h("p", { class: "small muted", text: t("sources.familiesHelp") }),
    table({
      caption: t("sources.families"),
      columns: [
        { label: t("sources.family"), cls: "col-id", render: (s) => prefixesOf(s).join(", ") || "" },
        { label: t("sources.familySource"), render: (s) => [h("strong", { text: s.title }), h("br"), extLink(s.homepage)] },
        { label: t("source.licence"), render: (s) => [extLink(s.licenceUrl, s.licenceName), h("br"), h("span", { class: "small subtle", text: s.mode === "default" ? t("source.default") : t("source.optional") })] },
        { label: t("source.notice"), cls: "col-sum", render: (s) => (s.requiredNotice ? h("span", { class: "notice small", lang: "en", text: s.requiredNotice }) : h("span", { class: "subtle small", text: t("sources.noNotice") })) },
      ],
      rows: families,
    }),
  );
}

/**
 * Turning on a feed whose licence the user has to accept: why Czujka leaves it off, the licence and its notice.
 * @param {any} f
 * @param {any} s
 * @returns {Promise<boolean>}
 */
function consentDialog(f, s) {
  return new Promise((resolve) => {
    let ok = false;
    const why = has("sources.why." + s.id) ? t("sources.why." + s.id) : t("sources.why.optional");
    const yes = btn(t("sources.consent.accept"), { icon: "hx-i-check", onClick: () => { ok = true; d.close(); } });
    const no = btn(t("action.cancel"), { variant: "ghost", onClick: () => d.close() });
    const d = dialog({
      title: t("sources.consent.title", { feed: f.label }),
      body: h(
        "div",
        { class: "stack" },
        h("p", { text: why }),
        dl([
          [t("source.publisher"), s.publisher],
          [t("source.licence"), extLink(s.licenceUrl, s.licenceName)],
        ]),
        s.requiredNotice ? h("div", { class: "stack stack--sm" }, h("h3", { class: "hx-label", text: t("source.notice") }), h("blockquote", { class: "quote" }, h("p", { class: "quote__text notice", lang: "en", text: s.requiredNotice }))) : null,
        h("p", { class: "small muted", text: t("sources.consent.local") }),
      ),
      foot: [no, yes],
      onClose: () => resolve(ok),
      initialFocus: no,
    });
  });
}

/**
 * Why the last update failed: a sentence with the numbers or the file when the source view has one for the code
 * (feeds.err.*) and the stored detail fills it, else the plain error sentence.
 * @param {any} f
 */
function feedErrText(f) {
  if (!f.errorCode) return "";
  const params = feedErrorParams(f.errorDetail);
  if (has("feeds.err." + f.errorCode)) {
    const s = t("feeds.err." + f.errorCode, params);
    if (!/\{\w+\}/.test(s)) return s;
  }
  return tCode("error.", f.errorCode, params);
}

/**
 * @param {any} f @param {number} now @param {string} L @param {{ el: HTMLElement } | undefined} running
 * @param {(b: HTMLButtonElement, f: any) => void} onAcceptShrink
 */
function statusCell(f, now, L, running, onAcceptShrink) {
  const tone = /** @type {any} */ (TONE)[f.status] ?? "unknown";
  const errText = feedErrText(f);
  const shrink = f.enabled && f.status !== "running" && SHRINK_CODES.has(f.errorCode);
  return h(
    "div",
    { class: "stack stack--sm" },
    h("span", { class: "row" }, shape(tone, "tone-" + tone), h("span", { text: t("feed.status." + f.status) })),
    f.status === "running" && running ? running.el : null,
    f.lastSuccessAt ? h("span", { class: "small subtle", title: fmtDateTime(f.lastSuccessAt, L), text: t("feeds.lastOk", { when: fmtRelative(f.lastSuccessAt, now, L) }) }) : null,
    errText ? h("span", { class: "small hx-error-text", text: errText }) : null,
    shrink ? h("div", null, btn(t("feeds.shrink.action"), { variant: "secondary", size: "sm", onClick: (e) => onAcceptShrink(/** @type {HTMLButtonElement} */ (e.currentTarget), f) })) : null,
  );
}
