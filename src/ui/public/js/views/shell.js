// Shell overlays: command palette (Ctrl+K), keyboard help (?), notifications drawer.

import { h, icon, shape, mount, nextId } from "../lib/dom.js";
import { t, has, lang, LANGUAGES } from "../lib/i18n.js";
import { api } from "../lib/api.js";
import { dialog, drawer, btn, skeleton, errorBox, emptyState, toast, errorText } from "../lib/ui.js";
import { fmtRelative } from "../lib/format.js";
import { looksLikeId } from "../lib/links.js";
import { buildHash } from "../lib/filters.js";
import { notificationText as sentence } from "../lib/logtext.js";

/**
 * Notification sentence from its code and parameters (see lib/logtext.js).
 * @param {{ code: string, params: Record<string, string | number> }} n
 */
export function notificationText(n) {
  return sentence(n, { t, has, lang: lang() });
}

/** @param {{ level: string }} n */
const notifTone = (n) => (n.level === "alert" ? "alert" : n.level === "warn" ? "warn" : "unknown");

/**
 * @param {() => void} onRead called after everything is marked as read
 */
export function openNotifications(onRead) {
  const body = h("div", null, skeleton("list"));
  const markAll = btn(t("notif.markAll"), { variant: "ghost", size: "sm", icon: "hx-i-check" });
  const d = drawer({ title: t("notif.title"), body, foot: [markAll] });
  /** @type {any[]} */
  let items = [];
  const render = () => {
    if (!items.length) return mount(body, h("div", { class: "dlg__body" }, emptyState({ title: t("notif.empty"), text: t("notif.emptyText") })));
    const now = Date.now();
    mount(
      body,
      h(
        "div",
        { role: "list" },
        items.map((n) => {
          const href = n.projectId ? `#/projects/${encodeURIComponent(n.projectId)}${n.findingId ? "?finding=" + n.findingId : ""}` : n.code.startsWith("feed.") ? "#/sources" : n.code.startsWith("selfcheck.") ? "#/selfcheck" : "#/";
          return h(
            "a",
            {
              role: "listitem",
              class: ["notif", !n.readAt && "notif--unread"],
              href,
              on: {
                click: () => {
                  if (!n.readAt) api.post("/notifications/read", { ids: [n.id] }).catch(() => {});
                  d.close();
                },
              },
            },
            shape(notifTone(n), "tone-" + notifTone(n)),
            h("span", { class: "notif__text" }, h("span", { class: "sr", text: (n.readAt ? "" : t("notif.unread") + ". ") + t("light." + notifTone(n)) + ". " }), notificationText(n)),
            h("time", { class: "notif__time", datetime: new Date(n.ts).toISOString(), text: fmtRelative(n.ts, now, lang()) }),
          );
        }),
      ),
    );
  };
  markAll.addEventListener("click", async () => {
    try {
      await api.post("/notifications/read", {});
      items = items.map((n) => ({ ...n, readAt: n.readAt ?? Date.now() }));
      render();
      onRead();
    } catch (e) {
      toast(errorText(e), { kind: "error" });
    }
  });
  api
    .get("/notifications", { limit: 50 })
    .then((r) => {
      items = r.items ?? [];
      render();
    })
    .catch((e) => mount(body, h("div", { class: "dlg__body" }, errorBox(e))));
}

/**
 * @param {{ navigate: (h: string) => void, projects: any[], setMode: (m: "simple"|"expert") => void, applyTheme: (t: string) => void, setLanguage: (l: string) => Promise<void>, mode: string, theme: string }} ctx
 */
export function openPalette(ctx) {
  const listId = nextId("pal");
  const input = /** @type {HTMLInputElement} */ (h("input", { class: "hx-input palette__input", type: "search", role: "combobox", "aria-expanded": "true", "aria-controls": listId, "aria-autocomplete": "list", "aria-label": t("palette.label"), placeholder: t("palette.placeholder"), autocomplete: "off", spellcheck: "false" }));
  const list = h("ul", { class: "palette__list", id: listId, role: "listbox", "aria-label": t("palette.results") });
  const d = dialog({ title: t("palette.title"), body: h("div", null, input, list), top: true, cls: "palette", initialFocus: input });

  /** @type {Array<{ id: string, label: string, hint?: string, icon: string, run: () => void }>} */
  const base = [
    { id: "go-start", label: t("nav.start"), icon: "i-home", run: () => ctx.navigate("#/") },
    { id: "go-explore", label: t("nav.explore"), icon: "hx-i-szukaj", run: () => ctx.navigate("#/explore") },
    { id: "go-packages", label: t("nav.packages"), icon: "hx-i-kostka-3d", run: () => ctx.navigate("#/packages") },
    { id: "go-kev", label: t("nav.kev"), icon: "i-alert", run: () => ctx.navigate("#/kev") },
    { id: "go-eol", label: t("nav.eol"), icon: "i-eol", run: () => ctx.navigate("#/eol") },
    { id: "go-stats", label: t("nav.stats"), icon: "i-chart", run: () => ctx.navigate("#/stats") },
    { id: "go-sources", label: t("nav.sources"), icon: "i-layers", run: () => ctx.navigate("#/sources") },
    { id: "go-events", label: t("nav.events"), icon: "hx-i-wyslij", run: () => ctx.navigate("#/events") },
    { id: "go-selfcheck", label: t("nav.selfcheck"), icon: "i-shield", run: () => ctx.navigate("#/selfcheck") },
    { id: "go-agents", label: t("nav.agents"), icon: "hx-i-ai", run: () => ctx.navigate("#/agents") },
    { id: "go-settings", label: t("nav.settings"), icon: "hx-i-ustawienia", run: () => ctx.navigate("#/settings") },
    ...ctx.projects.map((p) => ({ id: "p-" + p.id, label: p.kind === "system" ? t("project.systemName") : p.name, hint: t("palette.project"), icon: p.kind === "system" ? "hx-i-chip" : "i-repo", run: () => ctx.navigate("#/projects/" + encodeURIComponent(p.id)) })),
    { id: "mode", label: ctx.mode === "expert" ? t("palette.modeSimple") : t("palette.modeExpert"), hint: t("palette.action"), icon: "i-layers", run: () => ctx.setMode(ctx.mode === "expert" ? "simple" : "expert") },
    { id: "theme", label: t("palette.theme"), hint: t("palette.action"), icon: ctx.theme === "light" ? "i-moon" : "i-sun", run: () => {
      const next = ctx.theme === "light" ? "dark" : "light";
      ctx.applyTheme(next);
      api.patch("/settings", { "ui.theme": next }).catch(() => {});
    } },
    ...LANGUAGES.map((l) => ({ id: "lang-" + l.code, label: t("palette.language", { language: l.label }), hint: t("palette.action"), icon: "i-globe", run: () => {
      ctx.setLanguage(l.code);
      api.patch("/settings", { "ui.language": l.code }).catch(() => {});
    } })),
    { id: "help", label: t("help.title"), hint: "?", icon: "i-keyboard", run: () => openHelp() },
  ];

  let sel = 0;
  /** @type {typeof base} */
  let shown = [];
  const compute = () => {
    const q = input.value.trim();
    const ql = q.toLowerCase();
    /** @type {typeof base} */
    const extra = [];
    if (q && looksLikeId(q)) extra.push({ id: "open-id", label: t("palette.openId", { id: q.toUpperCase().startsWith("GHSA-") ? "GHSA-" + q.slice(5).toLowerCase() : q.toUpperCase() }), hint: t("palette.card"), icon: "i-log", run: () => ctx.navigate("#/advisory/" + encodeURIComponent(q.toUpperCase().startsWith("GHSA-") ? "GHSA-" + q.slice(5).toLowerCase() : q.toUpperCase())) });
    if (q) extra.push({ id: "search", label: t("palette.search", { q }), hint: t("nav.explore"), icon: "hx-i-szukaj", run: () => ctx.navigate(buildHash("/explore", { q })) });
    const filtered = ql ? base.filter((x) => x.label.toLowerCase().includes(ql)) : base;
    shown = [...extra, ...filtered].slice(0, 30);
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    render();
  };
  const render = () => {
    mount(
      list,
      shown.length
        ? shown.map((it, i) =>
            h(
              "li",
              { id: `${listId}-${i}`, role: "option", class: "palette__item", "aria-selected": String(i === sel), on: { click: () => run(i), mousemove: () => { if (sel !== i) { sel = i; render(); } } } },
              icon(it.icon),
              h("span", { class: "ellipsis", text: it.label }),
              it.hint ? h("span", { class: "palette__hint", text: it.hint }) : null,
            ),
          )
        : h("li", { class: "palette__item", role: "option", "aria-disabled": "true", "aria-selected": "false", text: t("palette.none") }),
    );
    input.setAttribute("aria-activedescendant", shown.length ? `${listId}-${sel}` : "");
    list.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  };
  /** @param {number} i */
  const run = (i) => {
    const it = shown[i];
    if (!it) return;
    d.close();
    it.run();
  };
  input.addEventListener("input", () => {
    sel = 0;
    compute();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(shown.length - 1, sel + 1); render(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(0, sel - 1); render(); }
    else if (e.key === "Enter") { e.preventDefault(); run(sel); }
  });
  compute();
}

export function openHelp() {
  const keys = [
    ["Ctrl + K", t("help.palette")],
    ["?", t("help.help")],
    ["/", t("help.search")],
    ["n", t("help.notifications")],
    ["g s", t("help.goStart")],
    ["g e", t("help.goExplore")],
    ["g p", t("help.goPackages")],
    ["g k", t("help.goKev")],
    ["g l", t("help.goEol")],
    ["g t", t("help.goStats")],
    ["g z", t("help.goSources")],
    ["g r", t("help.goEvents")],
    ["g c", t("help.goSelfcheck")],
    ["g a", t("help.goAgents")],
    ["g u", t("help.goSettings")],
    ["↑ ↓ Enter", t("help.tables")],
    ["Esc", t("help.close")],
  ];
  dialog({
    title: t("help.title"),
    size: "narrow",
    body: h("dl", { class: "keys" }, keys.map(([k, v]) => [h("dt", null, String(k).split(" + ").map((x, i) => [i ? " + " : null, h("kbd", { text: x })])), h("dd", { text: v })])),
  });
}

export { icon };
