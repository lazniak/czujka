// Czujka panel: entry module. Loads the language, checks the session, builds the shell, routes "#/..." to views.

import { h, mount, icon, shape, byId, debounce } from "./lib/dom.js";
import { t, lang, loadLanguage, pickLanguage, LANGUAGES, onLanguage } from "./lib/i18n.js";
import { api, onLocked, ApiError } from "./lib/api.js";
import { takeSecretFromUrl, hasPending, confirmPending } from "./lib/session.js";
import { connectStream } from "./lib/sse.js";
import * as store from "./lib/store.js";
import { parseHash } from "./lib/filters.js";
import { effectiveLight } from "./lib/data.js";
import { iconBtn, select, toast, skeleton, errorBox, emptyState, btn } from "./lib/ui.js";
import { openPalette, openHelp, openNotifications, notificationText } from "./views/shell.js";

/** @typedef {{ el: HTMLElement, params: string[], query: URLSearchParams, path: string, signal: AbortSignal, navigate: (hash: string, replace?: boolean) => void, setTitle: (s: string) => void, now: () => number }} ViewCtx */
/** @typedef {{ onEvent?: (name: string, data: any) => void, onQuery?: (q: URLSearchParams) => boolean, cleanup?: () => void } | void} ViewHandle */

const ROUTES = [
  { re: /^\/$/, view: "start", nav: "start" },
  { re: /^\/projects\/([^/]+)$/, view: "project", nav: "project" },
  { re: /^\/explore$/, view: "explorer", nav: "explore", expert: true },
  { re: /^\/advisory\/([^/]+)$/, view: "advisory", nav: "explore", expert: true },
  { re: /^\/packages$/, view: "packages", nav: "packages", expert: true },
  { re: /^\/packages\/([^/]+)\/([^/]+)$/, view: "package", nav: "packages", expert: true },
  { re: /^\/kev$/, view: "kev", nav: "kev", expert: true },
  { re: /^\/eol$/, view: "eol", nav: "eol", expert: true },
  { re: /^\/stats$/, view: "stats", nav: "stats", expert: true },
  { re: /^\/sources$/, view: "sources", nav: "sources", expert: true },
  { re: /^\/events$/, view: "events", nav: "events", expert: true },
  { re: /^\/selfcheck$/, view: "selfcheck", nav: "selfcheck", expert: true },
  { re: /^\/agents$/, view: "agents", nav: "agents" },
  { re: /^\/settings$/, view: "settings", nav: "settings" },
  { re: /^\/locked$/, view: "locked", nav: "" },
];

export const NAV = [
  { group: "nav.group.overview", items: [{ id: "start", href: "#/", icon: "i-home", label: "nav.start" }] },
  {
    group: "nav.group.data",
    items: [
      { id: "explore", href: "#/explore", icon: "hx-i-szukaj", label: "nav.explore" },
      { id: "packages", href: "#/packages", icon: "hx-i-kostka-3d", label: "nav.packages" },
      { id: "kev", href: "#/kev", icon: "i-alert", label: "nav.kev" },
      { id: "eol", href: "#/eol", icon: "i-eol", label: "nav.eol" },
      { id: "stats", href: "#/stats", icon: "i-chart", label: "nav.stats" },
    ],
  },
  {
    group: "nav.group.trust",
    items: [
      { id: "sources", href: "#/sources", icon: "i-layers", label: "nav.sources" },
      { id: "events", href: "#/events", icon: "hx-i-wyslij", label: "nav.events" },
      { id: "selfcheck", href: "#/selfcheck", icon: "i-shield", label: "nav.selfcheck" },
    ],
  },
  {
    group: "nav.group.setup",
    items: [
      { id: "agents", href: "#/agents", icon: "hx-i-ai", label: "nav.agents" },
      { id: "settings", href: "#/settings", icon: "hx-i-ustawienia", label: "nav.settings" },
    ],
  },
];

/** @type {{ handle: ViewHandle, ctrl: AbortController, view: string, path: string } | null} */
let current = null;
let stopStream = () => {};
let locked = false;
/** @type {ReturnType<typeof setTimeout> | undefined} */
let gTimer;
let gPending = false;

// ---------------------------------------------------------------- theme, mode

/** @param {string} theme "dark" | "light" | "auto" */
export function applyTheme(theme) {
  const v = theme === "light" || theme === "auto" ? theme : "dark";
  document.documentElement.dataset.theme = v;
  const light = v === "light" || (v === "auto" && matchMedia("(prefers-color-scheme: light)").matches);
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", light ? "#F6F3EC" : "#0A0A0C");
  store.save("theme", v);
  store.set({ theme: v });
}

/** @param {"simple" | "expert"} mode */
export function setMode(mode) {
  store.save("mode", mode);
  store.set({ mode });
  document.body.classList.toggle("is-expert", mode === "expert");
  renderHeader();
  renderSide();
}

/** @param {string} code */
export async function setLanguage(code) {
  store.save("lang", code);
  await loadLanguage(code);
}

// ---------------------------------------------------------------- header and side navigation

function renderHeader() {
  const top = byId("top");
  if (!top) return;
  const st = store.get();
  const mode = st.mode;
  const unread = st.overview?.unreadNotifications ?? 0;
  const brand = h("a", { class: "brand", href: "#/", "aria-label": t("app.home") }, h("img", { class: "brand__mark", src: "/icons/icon.svg", alt: "", width: "28", height: "28", on: { error: (e) => /** @type {HTMLElement} */ (e.target).setAttribute("hidden", "") } }), h("span", { class: "brand__name", text: "Czujka" }));
  if (locked) {
    mount(top, brand, h("span", { class: "top__spacer" }), langSelect());
    return;
  }
  const seg = modeSwitch(mode);
  const moreBtn = iconBtn("i-globe", t("top.more"), (e) => toggleTopMenu(/** @type {HTMLElement} */ (e.currentTarget)), { cls: "top__more", attrs: { "aria-haspopup": "true", "aria-expanded": "false", "aria-controls": "top-pop" } });
  const bell = iconBtn("i-bell", unread ? t("notif.openUnread", { n: unread }) : t("notif.open"), () => openNotifications(onNotificationsRead), { attrs: { id: "bell" } });
  if (unread) bell.appendChild(h("span", { class: ["count", st.overview?.open?.P1 ? "count--alert" : ""], "aria-hidden": "true", text: unread > 99 ? "99+" : String(unread) }));
  const streamDot = h("span", { class: "stream-dot", "data-state": st.streamState, title: t("stream." + st.streamState), role: "img", "aria-label": t("stream." + st.streamState) });
  mount(
    top,
    iconBtn("i-menu", t("nav.toggle"), toggleSide, { cls: "top__menu", attrs: { "aria-controls": "side", "aria-expanded": String(document.body.classList.contains("side-open")) } }),
    brand,
    h("span", { class: "top__spacer" }),
    seg,
    h("button", { type: "button", class: "hx-btn hx-btn--ghost hx-btn--sm", "aria-label": t("palette.open"), title: t("palette.open"), on: { click: () => openPalette(paletteCtx()) } }, icon("hx-i-szukaj"), h("span", { class: "kbd-hint", "aria-hidden": "true", text: "Ctrl K" })),
    langSelect(),
    moreBtn,
    streamDot,
    bell,
    mode === "simple" ? iconBtn("hx-i-ustawienia", t("nav.settings"), () => navigate("#/settings")) : null,
  );
}

/** @param {"simple" | "expert"} mode @param {() => void} [after] */
function modeSwitch(mode, after) {
  const pick = (/** @type {"simple" | "expert"} */ m) => {
    setMode(m);
    after?.();
  };
  return h(
    "div",
    { class: "seg", role: "group", "aria-label": t("mode.label") },
    h("button", { type: "button", class: "seg__btn", "aria-pressed": String(mode === "simple"), on: { click: () => pick("simple") }, text: t("mode.simple") }),
    h("button", { type: "button", class: "seg__btn", "aria-pressed": String(mode === "expert"), on: { click: () => pick("expert") }, text: t("mode.expert") }),
  );
}

/** @type {{ el: HTMLElement, close: (focusBack?: boolean) => void } | null} */
let topMenu = null;

/**
 * Narrow screens: mode and language move from the header into this small panel under the header.
 * It always fits the screen (fixed, width and height limited), closes on Escape and outside clicks.
 * @param {HTMLElement} anchor
 */
function toggleTopMenu(anchor) {
  if (topMenu) return topMenu.close(true);
  const selId = "top-pop-lang";
  const sel = langSelect();
  sel.id = selId;
  const el = h(
    "div",
    { class: "top-pop", id: "top-pop", role: "group", "aria-label": t("top.more") },
    h("p", { class: "hx-label", text: t("mode.label") }),
    modeSwitch(store.get().mode, () => topMenu?.close(false)),
    h("label", { class: "hx-label", for: selId, text: t("settings.language") }),
    sel,
  );
  /** @param {KeyboardEvent} e */
  const onKey = (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      topMenu?.close(true);
    }
  };
  /** @param {MouseEvent} e */
  const onDown = (e) => {
    const target = /** @type {HTMLElement} */ (e.target);
    if (!el.contains(target) && !target.closest?.(".top__more")) topMenu?.close(false);
  };
  const close = (/** @type {boolean} */ focusBack = false) => {
    document.removeEventListener("keydown", onKey, true);
    document.removeEventListener("mousedown", onDown, true);
    el.remove();
    topMenu = null;
    const btn = /** @type {HTMLElement | null} */ (document.querySelector(".top__more"));
    btn?.setAttribute("aria-expanded", "false");
    if (focusBack) btn?.focus();
  };
  document.addEventListener("keydown", onKey, true);
  document.addEventListener("mousedown", onDown, true);
  document.body.appendChild(el);
  anchor.setAttribute("aria-expanded", "true");
  topMenu = { el, close };
  /** @type {HTMLElement | null} */ (el.querySelector("button"))?.focus();
}

function langSelect() {
  const sel = select(LANGUAGES.map((l) => [l.code, l.label]), lang(), async (v) => {
    topMenu?.close(false);
    await setLanguage(v);
    api.patch("/settings", { "ui.language": v }).catch(() => {});
  }, "hx-select lang-select");
  sel.setAttribute("aria-label", t("settings.language"));
  return sel;
}

function toggleSide() {
  const open = !document.body.classList.contains("side-open");
  document.body.classList.toggle("side-open", open);
  byId("side-scrim")?.toggleAttribute("hidden", !open);
  renderHeader();
  if (open) /** @type {HTMLElement | null} */ (byId("side")?.querySelector("a"))?.focus();
}

function closeSide() {
  if (!document.body.classList.contains("side-open")) return;
  document.body.classList.remove("side-open");
  byId("side-scrim")?.setAttribute("hidden", "");
  renderHeader();
}

function renderSide() {
  const side = byId("side");
  if (!side) return;
  const st = store.get();
  if (st.mode !== "expert" || locked) {
    side.hidden = true;
    return;
  }
  side.hidden = false;
  const active = current ? ROUTES.find((r) => r.view === current?.view)?.nav : "";
  const projects = st.overview?.projects ?? [];
  const activeProject = current?.view === "project" ? decodeURIComponent(current.path.split("/")[2] ?? "") : "";
  mount(
    side,
    NAV.map((g) => [
      h("p", { class: "side__group hx-label", text: t(g.group) }),
      g.items.map((it) => h("a", { href: it.href, "aria-current": active === it.id ? "page" : null }, icon(it.icon), h("span", { class: "ellipsis", text: t(it.label) }))),
      g.group === "nav.group.overview" && projects.length
        ? projects.map((p) => h("a", { href: "#/projects/" + encodeURIComponent(p.id), "aria-current": activeProject === p.id ? "page" : null, title: p.path ?? "" }, shape(effectiveLight(p), "tone-" + effectiveLight(p)), h("span", { class: "ellipsis", text: projectTitle(p) }), h("span", { class: "sr", text: t("light." + effectiveLight(p)) })))
        : null,
    ]),
  );
}

/** @param {{ name: string, kind: string }} p */
export function projectTitle(p) {
  return p.kind === "system" ? t("project.systemName") : p.name;
}

// ---------------------------------------------------------------- routing

/** @param {string} hash @param {boolean} [replace] */
export function navigate(hash, replace = false) {
  if (replace) {
    history.replaceState(null, "", hash);
    route();
  } else if (location.hash === hash) route();
  else location.hash = hash;
}

/** @param {string} text */
function setTitle(text) {
  document.title = text ? `${text} · Czujka` : "Czujka";
}

async function route() {
  const { path, params } = parseHash(location.hash);
  closeSide();
  if (locked && path !== "/locked") return renderLocked();
  if (!locked && path === "/locked") return navigate("#/", true);
  const r = ROUTES.find((x) => x.re.test(path));
  const main = /** @type {HTMLElement} */ (byId("main"));
  if (current && r && current.view === r.view && current.path === path && current.handle && current.handle.onQuery?.(params)) return;
  current?.ctrl.abort();
  current?.handle?.cleanup?.();
  const ctrl = new AbortController();
  const container = h("div", { class: "view" });
  mount(main, container);
  current = { handle: undefined, ctrl, view: r?.view ?? "notfound", path };
  renderSide();
  if (!r) {
    setTitle(t("notFound.title"));
    mount(container, emptyState({ title: t("notFound.title"), text: t("notFound.text"), actions: [btn(t("notFound.home"), { onClick: () => navigate("#/") })] }));
    return;
  }
  const m = /** @type {RegExpMatchArray} */ (path.match(r.re));
  let groups;
  try {
    groups = m.slice(1).map((x) => decodeURIComponent(x));
  } catch {
    groups = m.slice(1);
  }
  mount(container, skeleton("page"));
  try {
    const mod = await import(`./views/${r.view}.js`);
    if (ctrl.signal.aborted) return;
    /** @type {ViewCtx} */
    const ctx = { el: container, params: groups, query: params, path, signal: ctrl.signal, navigate, setTitle, now: () => Date.now() };
    const handle = await mod.render(ctx);
    if (ctrl.signal.aborted) {
      handle?.cleanup?.();
      return;
    }
    current.handle = handle;
  } catch (e) {
    if (ctrl.signal.aborted) return;
    console.error(e);
    mount(container, errorBox(e, () => route()));
  }
}

function renderLocked() {
  current?.ctrl.abort();
  current?.handle?.cleanup?.();
  current = null;
  const main = /** @type {HTMLElement} */ (byId("main"));
  const container = h("div", { class: "view" });
  mount(main, container);
  import("./views/locked.js").then((m) => m.render({ el: container, params: [], query: new URLSearchParams(), path: "/locked", signal: new AbortController().signal, navigate, setTitle, now: () => Date.now() }));
}

// ---------------------------------------------------------------- live data

const refreshOverview = debounce(async () => {
  try {
    const ov = await api.get("/overview");
    store.set({ overview: ov });
  } catch {
    /* the next event tries again */
  }
}, 350);

/** @param {string} name @param {any} data */
function onStreamEvent(name, data) {
  if (name === "stream.error") {
    // A closed stream can mean the session ended: check once.
    api.get("/session").catch(() => {});
    return;
  }
  if (name === "notification") {
    const ov = store.get().overview;
    if (ov) store.set({ overview: { ...ov, unreadNotifications: (ov.unreadNotifications ?? 0) + 1 } });
    if (data.level === "alert" || data.code === "finding.new_p1") {
      toast(notificationText(data), {
        kind: "alert",
        action: data.projectId ? { label: t("action.show"), onClick: () => navigate(`#/projects/${encodeURIComponent(data.projectId)}${data.findingId ? "?finding=" + data.findingId : ""}`) } : undefined,
      });
    }
  }
  if (name === "settings.changed") reloadSettings();
  if (["findings.changed", "project.changed", "scan.finished", "feed.finished", "db.restored", "selfcheck.finished", "notification", "stream.reconnected"].includes(name)) refreshOverview();
  try {
    current?.handle?.onEvent?.(name, data);
  } catch (e) {
    console.error(e);
  }
}

const reloadSettings = debounce(async () => {
  try {
    const s = await api.get("/settings");
    store.set({ settings: s });
    applySettings(s);
  } catch {
    /* ignore */
  }
}, 300);

/** @param {any} s */
function applySettings(s) {
  if (!s) return;
  if (s["ui.theme"] && s["ui.theme"] !== store.get().theme) applyTheme(s["ui.theme"]);
  const want = s["ui.language"] && s["ui.language"] !== "auto" ? s["ui.language"] : null;
  if (want && want !== lang()) setLanguage(want);
}

function onNotificationsRead() {
  const ov = store.get().overview;
  if (ov) store.set({ overview: { ...ov, unreadNotifications: 0 } });
}

function paletteCtx() {
  return {
    navigate,
    projects: store.get().overview?.projects ?? [],
    setMode,
    applyTheme,
    setLanguage,
    mode: store.get().mode,
    theme: store.get().theme,
  };
}

// ---------------------------------------------------------------- keyboard

/** @param {KeyboardEvent} e */
function onKey(e) {
  if (locked) return;
  const target = /** @type {HTMLElement} */ (e.target);
  const typing = target.closest("input, textarea, select, [contenteditable='true']");
  const modal = document.querySelector(".dlg-root, .drawer-root");
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (!document.querySelector(".palette")) openPalette(paletteCtx());
    return;
  }
  if (typing || modal || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === "?") {
    e.preventDefault();
    openHelp();
  } else if (e.key === "/") {
    const search = /** @type {HTMLElement | null} */ (document.querySelector("[data-search]"));
    if (search) {
      e.preventDefault();
      search.focus();
    }
  } else if (e.key === "g") {
    gPending = true;
    clearTimeout(gTimer);
    gTimer = setTimeout(() => (gPending = false), 1200);
  } else if (gPending) {
    gPending = false;
    const map = { s: "#/", e: "#/explore", k: "#/kev", l: "#/eol", t: "#/stats", z: "#/sources", r: "#/events", c: "#/selfcheck", a: "#/agents", u: "#/settings", p: "#/packages" };
    const to = /** @type {Record<string,string>} */ (map)[e.key.toLowerCase()];
    if (to) {
      e.preventDefault();
      navigate(to);
    }
  } else if (e.key === "n") {
    openNotifications(onNotificationsRead);
  }
}

// ---------------------------------------------------------------- start

async function boot() {
  // Login link: /#k=<secret>. Read, store and clean the address before the router sees it.
  takeSecretFromUrl();
  // A link that arrived while a session exists replaces it only when the daemon knows the new secret.
  if (hasPending()) await confirmPending();
  applyTheme(store.load("theme") ?? "dark");
  const mode = store.load("mode") === "expert" ? "expert" : "simple";
  store.set({ mode });
  document.body.classList.toggle("is-expert", mode === "expert");
  await loadLanguage(pickLanguage({ stored: store.load("lang"), navigatorLangs: navigator.languages ?? [navigator.language] }));

  const skip = byId("skip");
  if (skip) skip.textContent = t("app.skip");
  byId("side")?.setAttribute("aria-label", t("nav.label"));
  byId("side-scrim")?.addEventListener("click", closeSide);

  onLanguage(() => {
    if (skip) skip.textContent = t("app.skip");
    byId("side")?.setAttribute("aria-label", t("nav.label"));
    renderHeader();
    renderSide();
    if (locked) renderLocked();
    else route();
  });
  store.subscribe((_s, changed) => {
    if (changed.includes("overview") || changed.includes("streamState")) {
      renderHeader();
      renderSide();
    }
  });
  onLocked(() => {
    if (locked) return;
    locked = true;
    stopStream();
    document.body.classList.add("is-locked");
    renderHeader();
    renderSide();
    navigate("#/locked", true);
  });

  document.addEventListener("keydown", onKey);
  window.addEventListener("hashchange", () => {
    // A login link opened in a tab that already runs the panel: take the new secret and start again.
    if (takeSecretFromUrl()) {
      location.reload();
      return;
    }
    if (hasPending()) {
      confirmPending().then((adopted) => (adopted ? location.reload() : route()));
      return;
    }
    route();
  });

  try {
    const session = await api.get("/session");
    store.set({ session, settings: session.settings });
    if (session.settings?.["ui.language"] && session.settings["ui.language"] !== "auto" && session.settings["ui.language"] !== lang()) await setLanguage(session.settings["ui.language"]);
    if (session.settings?.["ui.theme"]) applyTheme(session.settings["ui.theme"]);
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) {
      renderHeader();
      mount(/** @type {HTMLElement} */ (byId("main")), h("div", { class: "view" }, errorBox(e, () => location.reload())));
      return;
    }
    return; // onLocked already switched the screen
  }
  renderHeader();
  route();
  try {
    store.set({ overview: await api.get("/overview") });
  } catch {
    /* the Start view shows its own error */
  }
  stopStream = connectStream(onStreamEvent, (state) => store.set({ streamState: state }));
}

boot();
