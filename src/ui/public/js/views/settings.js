// Settings: every key of Settings, autostart, language, theme, mode, session, and "About".

import { h, s, mount } from "../lib/dom.js";
import { t, LANGUAGES } from "../lib/i18n.js";
import { api, ApiError, endSession } from "../lib/api.js";
import * as store from "../lib/store.js";
import { btn, busy, pageHead, sectionHead, field, select, switchField, toast, errorText, liveSection, extLink, dl, chip, copyBox } from "../lib/ui.js";
import { applyTheme, setLanguage, setMode } from "../app.js";

const REPO = "https://github.com/lazniak/czujka";
const LICENCE_URL = "https://spdx.org/licenses/MIT.html";

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.settings"));
  const box = h("div", { class: "stack stack--lg" });
  const live = liveSection(
    box,
    async () => {
      const [settings, service, session] = await Promise.all([api.get("/settings", undefined, ctx.signal), api.get("/service", undefined, ctx.signal).catch(() => null), api.get("/session", undefined, ctx.signal).catch(() => null)]);
      return { settings, service, session };
    },
    (d) => view(d, () => live.refresh()),
    { skeleton: "page", signal: ctx.signal },
  );
  mount(ctx.el, h("div", { class: "stack stack--lg" }, pageHead({ kicker: t("nav.group.setup"), title: t("nav.settings"), lead: t("settings.lead") }), box));
  return {
    /** @param {string} name */
    onEvent(name) {
      if (name === "settings.changed") live.refresh();
    },
  };
}

/**
 * @param {string} key
 * @param {unknown} value
 */
async function save(key, value) {
  try {
    await api.patch("/settings", { [key]: value });
    toast(t("settings.saved"), { kind: "ok", timeout: 2500 });
    return true;
  } catch (e) {
    toast(errorText(e), { kind: "error" });
    return false;
  }
}

/** @param {string} key @param {number} value @param {{ min: number, max: number, step?: number, unit: string }} o */
function numberField(key, value, o) {
  const input = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input", type: "number", inputmode: "numeric", min: String(o.min), max: String(o.max), step: String(o.step ?? 1) }));
  input.value = String(value);
  input.addEventListener("change", async () => {
    const n = Number(input.value);
    if (!Number.isFinite(n) || n < o.min || n > o.max) {
      input.setAttribute("aria-invalid", "true");
      toast(t("settings.range", { min: o.min, max: o.max }), { kind: "error" });
      return;
    }
    input.removeAttribute("aria-invalid");
    if (!(await save(key, n))) input.value = String(value);
  });
  return field({ label: t("set." + key), control: input, help: t("set." + key + ".help", { unit: o.unit }) });
}

/** @param {string} key @param {boolean} value */
function boolField(key, value) {
  return switchField(t("set." + key), value, async (v, el) => {
    if (!(await save(key, v))) el.checked = !v;
  }, t("set." + key + ".help"));
}

/** @param {{ settings: any, service: any, session: any }} d @param {() => void} refresh */
function view(d, refresh) {
  const st = d.settings;

  const langSel = select([["auto", t("settings.langAuto")], ...LANGUAGES.map((l) => /** @type {[string,string]} */ ([l.code, l.label]))], st["ui.language"], async (v) => {
    if (await save("ui.language", v)) {
      store.save("lang", v === "auto" ? null : v);
      if (v !== "auto") await setLanguage(v);
    }
  });
  const themeSel = select([["dark", t("theme.dark")], ["light", t("theme.light")], ["auto", t("theme.auto")]], st["ui.theme"], async (v) => {
    applyTheme(v);
    await save("ui.theme", v);
  });
  const modeSel = select([["simple", t("mode.simple")], ["expert", t("mode.expert")]], store.get().mode, (v) => setMode(v === "expert" ? "expert" : "simple"));
  const prioSel = select([["P1", t("set.notify.minPriority.P1")], ["P2", t("set.notify.minPriority.P2")], ["P3", t("set.notify.minPriority.P3")]], st["notify.minPriority"], (v) => save("notify.minPriority", v));
  const cacheDir = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input mono", type: "text", spellcheck: "false", readonly: "readonly", placeholder: t("set.cache.dir.placeholder") }));
  cacheDir.value = st["cache.dir"] ?? "";

  const svc = d.service;
  const svcBtn = svc
    ? btn(svc.installed ? t("service.uninstall") : t("service.install"), { variant: svc.installed ? "ghost" : "primary", size: "sm" })
    : null;
  svcBtn?.addEventListener("click", () =>
    busy(svcBtn, async () => {
      try {
        await api.post(svc.installed ? "/service/uninstall" : "/service/install", {});
        toast(svc.installed ? t("service.removed") : t("service.added"), { kind: "ok" });
        refresh();
      } catch (e) {
        toast(errorText(e), { kind: "error" });
      }
    }),
  );

  const logout = btn(t("session.lock"), { variant: "secondary", size: "sm", icon: "i-lock" });
  logout.addEventListener("click", () => busy(logout, async () => {
    try {
      await api.post("/logout", {});
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) toast(errorText(e), { kind: "error" });
    }
    // Forget the secret here too, even when the daemon did not answer.
    endSession();
  }));

  const version = d.session?.version ?? store.get().overview?.version ?? "";
  return [
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-look" },
      sectionHead(t("settings.look"), [], "set-look"),
      h("div", { class: "form-grid" }, field({ label: t("settings.language"), control: langSel }), field({ label: t("settings.theme"), control: themeSel }), field({ label: t("mode.label"), control: modeSel, help: t("settings.modeHelp") })),
    ),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-notify" },
      sectionHead(t("settings.notify"), [], "set-notify"),
      boolField("notify.os", st["notify.os"]),
      h("div", { class: "form-grid" }, field({ label: t("set.notify.minPriority"), control: prioSel, help: t("set.notify.minPriority.help") })),
    ),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-data" },
      sectionHead(t("settings.data"), [], "set-data"),
      boolField("feeds.autoUpdate", st["feeds.autoUpdate"]),
      boolField("scan.autoRescan", st["scan.autoRescan"]),
      h(
        "div",
        { class: "form-grid" },
        numberField("scan.watchMinutes", st["scan.watchMinutes"], { min: 0, max: 1440, unit: t("unit.minutes") }),
        numberField("selfcheck.everyHours", st["selfcheck.everyHours"], { min: 1, max: 168, unit: t("unit.hours") }),
      ),
    ),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-cache" },
      sectionHead(t("settings.cache"), [h("a", { class: "hx-link small", href: "#/sources", text: t("settings.cacheNow") })], "set-cache"),
      h("div", { class: "form-grid form-grid--wide" }, field({ label: t("set.cache.dir"), control: cacheDir, help: t("set.cache.dir.help") })),
      // T-07: another folder is set with the token in hand (the daemon creates and hardens it first); the panel
      // session may only go back to the default folder.
      h("div", { class: "stack stack--sm" }, h("p", { class: "small muted", text: t("set.cache.dir.locked") }), copyBox("czujka settings set cache.dir <folder>", t("set.cache.dir.locked"))),
      st["cache.dir"] ? h("div", { class: "actions" }, btn(t("set.cache.dir.reset"), { variant: "secondary", onClick: async () => { if (await save("cache.dir", "")) refresh(); } })) : null,
      h("div", { class: "form-grid" }, numberField("cache.maxMb", st["cache.maxMb"], { min: 100, max: 100_000, step: 100, unit: "MB" }), numberField("cache.maxAgeDays", st["cache.maxAgeDays"], { min: 1, max: 365, unit: t("unit.days") })),
    ),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-mcp" },
      sectionHead(t("settings.agents"), [], "set-mcp"),
      // Read-only here: switching the token requirement off weakens the protection, and the server takes that
      // only from the terminal (token), never from a panel session. Switching it back on is allowed.
      h("p", { class: "small" }, h("strong", { text: t("set.mcp.requireToken") }), ": ", st["mcp.requireToken"] ? t("state.on") : t("state.off")),
      st["mcp.requireToken"]
        ? h("div", { class: "stack" }, h("p", { class: "small muted", text: t("set.mcp.requireToken.locked") }), copyBox("czujka settings set mcp.requireToken false", t("set.mcp.requireToken.locked")))
        : h(
            "div",
            { class: "stack" },
            h("p", { class: "small hx-error-text", text: t("set.mcp.requireToken.off") }),
            h("div", { class: "actions" }, btn(t("set.mcp.requireToken.enable"), { onClick: async () => { if (await save("mcp.requireToken", true)) refresh(); } })),
          ),
      h("div", { class: "form-grid" }, numberField("mcp.maxDetailChars", st["mcp.maxDetailChars"], { min: 200, max: 20_000, step: 100, unit: t("unit.chars") })),
    ),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-svc" },
      sectionHead(t("service.title"), svcBtn ? [svcBtn] : [], "set-svc"),
      svc ? dl([[t("service.state"), chip(svc.installed ? t("service.on") : t("service.off"), { kind: svc.installed ? "ok" : undefined })], [t("service.method"), h("span", { class: "mono", text: svc.method })], [t("service.running"), svc.running ? t("bool.yes") : t("bool.no")]]) : h("p", { class: "muted", text: t("service.unknown") }),
      h("p", { class: "small subtle", text: t("service.help") }),
    ),
    h("section", { class: "panel stack", "aria-labelledby": "set-session" }, sectionHead(t("session.title"), [logout], "set-session"), h("p", { class: "small muted", text: t("session.help") })),
    h(
      "section",
      { class: "panel stack", "aria-labelledby": "set-about" },
      sectionHead(t("about.title"), [], "set-about"),
      dl([
        [t("about.version"), h("span", { class: "mono", text: version })],
        [t("about.licence"), extLink(LICENCE_URL, "MIT")],
        [t("about.source"), extLink(REPO, t("about.repo"))],
        [t("about.data"), h("a", { class: "hx-link", href: "#/sources", text: t("about.dataLink") })],
        [t("about.platform"), h("span", { class: "mono", text: d.session?.platform ?? "" })],
      ]),
      h("p", { class: "muted", text: t("about.text") }),
      h(
        "div",
        { class: "stack stack--sm" },
        h("span", { class: "hx-label", text: t("about.madeBy") }),
        s("svg", { class: "logo-hexart", viewBox: "0 0 2711.88 1039.02", role: "img", "aria-label": "HEXART" }, s("use", { href: "/img/ui.svg#hexart-logo" })),
        h("p", { class: "legal", text: t("about.legal") }),
      ),
    ),
  ];
}
