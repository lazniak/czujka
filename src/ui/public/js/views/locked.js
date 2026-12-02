// Locked screen (401): the panel opens only from the tray icon or with "czujka open".

import { h, mount, shape } from "../lib/dom.js";
import { t } from "../lib/i18n.js";
import { btn, copyBox } from "../lib/ui.js";

/** @param {import("../app.js").ViewCtx} ctx */
export function render(ctx) {
  ctx.setTitle(t("locked.title"));
  mount(
    ctx.el,
    h(
      "section",
      { class: "empty locked", "aria-labelledby": "locked-title" },
      h("div", { class: "row" }, shape("unknown", "hero__light tone-unknown"), h("h1", { class: "hero__title", id: "locked-title", text: t("locked.title") })),
      h("p", { class: "empty__text", text: t("locked.text") }),
      h(
        "ol",
        { class: "steps" },
        h("li", null, h("span", { class: "steps__title", text: t("locked.tray") }), h("span", { class: "small muted", text: t("locked.trayText") })),
        h("li", null, h("span", { class: "steps__title", text: t("locked.cli") }), copyBox("czujka open", t("locked.cli"))),
      ),
      h("p", { class: "small subtle", text: t("locked.why") }),
      h("div", { class: "actions" }, btn(t("locked.retry"), { icon: "i-refresh", onClick: () => location.reload() })),
    ),
  );
}
