// Agents: detected AI clients, connect dialog (stdio or HTTP, optional instruction rule),
// configuration snippet for manual setup, and the MCP map from /mcp/describe.

import { h, mount, shape, icon } from "../lib/dom.js";
import { t, tCode } from "../lib/i18n.js";
import { api, enc, ApiError } from "../lib/api.js";
import { btn, busy, pageHead, sectionHead, liveSection, dialog, radioCards, switchField, toast, errorText, chip, table, errorBox, confirmDialog, copyBox, dl } from "../lib/ui.js";
import { mcpSnippet } from "../lib/fix.js";
import { exampleFromSchema } from "../lib/data.js";

/** @param {import("../app.js").ViewCtx} ctx */
export async function render(ctx) {
  ctx.setTitle(t("nav.agents"));
  const list = h("div", { class: "cli-list" });
  const mapBox = h("div", { class: "stack" });
  const origin = location.origin;

  const live = liveSection(
    list,
    () => api.get("/clients", undefined, ctx.signal),
    (r) => {
      const detected = r.items.filter((/** @type {any} */ c) => c.detected);
      const others = r.items.filter((/** @type {any} */ c) => !c.detected);
      return [
        detected.length ? detected.map((/** @type {any} */ c) => clientRow(c, live.refresh)) : h("p", { class: "muted", text: t("agents.noneDetected") }),
        others.length ? h("details", { class: "fold" }, h("summary", null, icon("i-chevron"), h("span", { text: t("agents.notDetected", { n: others.length }) })), h("ul", { class: "row row--wrap" }, others.map((/** @type {any} */ c) => h("li", { class: "chip", text: c.name })))) : null,
      ];
    },
    { skeleton: "list", signal: ctx.signal },
  );

  async function loadMap() {
    try {
      const d = await api.get("/mcp/describe", undefined, ctx.signal);
      mount(mapBox, mcpMap(d));
    } catch (e) {
      mount(mapBox, errorBox(e, loadMap));
    }
  }

  const manual = h(
    "section",
    { class: "panel stack", "aria-labelledby": "ag-manual" },
    sectionHead(t("agents.manual"), [], "ag-manual"),
    h("p", { class: "muted", text: t("agents.manualText") }),
    h("div", { class: "grid-2" }, snippetBlock(t("agents.stdio"), mcpSnippet("stdio", origin), t("agents.stdioHelp")), snippetBlock(t("agents.http"), mcpSnippet("http", origin), t("agents.httpHelp"))),
  );
  const verify = h("section", { class: "panel stack", "aria-labelledby": "ag-verify" }, sectionHead(t("agents.verifyTitle"), [], "ag-verify"), verifyBlock());

  mount(
    ctx.el,
    h(
      "div",
      { class: "stack stack--lg" },
      pageHead({ kicker: t("nav.group.setup"), title: t("nav.agents"), lead: t("agents.lead") }),
      h("section", { class: "section", "aria-labelledby": "ag-list" }, sectionHead(t("agents.clients"), [], "ag-list"), list),
      verify,
      manual,
      h("section", { class: "section", "aria-labelledby": "ag-map" }, sectionHead(t("agents.map"), [], "ag-map"), h("p", { class: "muted", text: t("agents.mapText") }), mapBox),
    ),
  );
  loadMap();
  return {};
}

/** How to check the connection: one sentence to paste to the agent. */
function verifyBlock() {
  return h("div", { class: "stack stack--sm" }, h("p", { class: "small muted", text: t("agents.verifyText") }), copyBox(t("agents.verifyPrompt"), t("agents.verifyTitle")), h("p", { class: "small subtle", text: t("agents.verifyExpect") }));
}

/**
 * The client's file cannot be changed safely: show the snippet to paste and the file it belongs in.
 * @param {any} c
 * @param {Record<string, any>} data error data of client.manual: { reason, file, snippet }
 */
function manualDialog(c, data) {
  const file = typeof data.file === "string" ? data.file : c.configFile ?? "";
  const snippet = typeof data.snippet === "string" ? data.snippet : "";
  const d = dialog({
    title: t("agents.manualTitle", { name: c.name }),
    size: "wide",
    body: h(
      "div",
      { class: "stack" },
      h("p", { text: t("agents.manualIntro") }),
      typeof data.reason === "string" ? h("p", { class: "small muted", text: tCode("error.", data.reason) }) : null,
      file ? h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("agents.manualFile") }), copyBox(file, t("agents.manualFile"))) : null,
      snippet ? h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("agents.manualSnippet") }), h("pre", { class: "code", tabindex: "0", text: snippet }), btn(t("action.copy"), { variant: "secondary", size: "sm", icon: "i-copy", onClick: () => navigator.clipboard?.writeText(snippet).then(() => toast(t("toast.copied"), { kind: "ok" }), () => toast(t("toast.copyFailed"), { kind: "error" })) })) : null,
      // U-02: the panel never holds the token; the snippet has a placeholder and the CLI prints the real one
      typeof data.tokenPlaceholder === "string" ? h("p", { class: "small", text: t("agents.placeholderText", { placeholder: data.tokenPlaceholder }) }) : null,
      typeof data.tokenPlaceholder === "string" && typeof data.command === "string" ? commandBlock(data.command) : null,
      h("p", { class: "small subtle", text: t("agents.restart") }),
      verifyBlock(),
    ),
    foot: [btn(t("action.close"), { variant: "ghost", onClick: () => d.close() })],
  });
}

/** The terminal command that finishes an HTTP connection with the real token. @param {string} command */
function commandBlock(command) {
  return h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("agents.tokenCommand") }), copyBox(command, t("agents.tokenCommand")), h("p", { class: "small subtle", text: t("agents.tokenCommandHelp") }));
}

/**
 * HTTP connection of a known client from the panel (U-02): the server refuses with client.token_required, because
 * the entry would carry the token and a panel session never gets it. One command in a terminal does it.
 * @param {Record<string, any>} data error data: { id, transport, command }
 */
function tokenRequired(data) {
  return h(
    "div",
    { class: "panel stack stack--sm" },
    h("p", { class: "row banner__text" }, shape("warn"), h("span", { text: t("agents.tokenRequired") })),
    typeof data.command === "string" ? commandBlock(data.command) : null,
    h("p", { class: "small subtle", text: t("agents.tokenRequiredStdio") }),
  );
}

/** @param {string} title @param {string} code @param {string} help */
function snippetBlock(title, code, help) {
  return h("div", { class: "stack stack--sm" }, h("h3", { class: "hx-label", text: title }), h("pre", { class: "code", tabindex: "0", text: code }), h("p", { class: "small subtle", text: help }), btn(t("action.copy"), { variant: "ghost", size: "sm", icon: "i-copy", onClick: () => navigator.clipboard?.writeText(code).then(() => toast(t("toast.copied"), { kind: "ok" }), () => toast(t("toast.copyFailed"), { kind: "error" })) }));
}

/** @param {any} c @param {() => void} refresh */
function clientRow(c, refresh) {
  const tone = c.connected ? "ok" : "unknown";
  const action = c.connected
    ? btn(t("agents.disconnect"), { variant: "ghost", size: "sm", onClick: (e) => disconnect(/** @type {HTMLButtonElement} */ (e.currentTarget), c, refresh) })
    : btn(t("agents.connect"), { size: "sm", icon: "i-plug", onClick: () => connectDialog(c, refresh) });
  return h(
    "article",
    { class: "client", "aria-label": c.name },
    h(
      "div",
      { class: "stack stack--sm" },
      h("span", { class: "row" }, shape(tone, "tone-" + tone), h("span", { class: "client__name", text: c.name }), h("span", { class: "chip", text: c.connected ? t("agents.connected", { transport: t("agents.transport." + c.transport) }) : t("agents.notConnected") })),
      c.configFile ? h("span", { class: "mono small subtle ellipsis", title: c.configFile, text: c.configFile }) : null,
    ),
    action,
  );
}

/** @param {HTMLButtonElement} b @param {any} c @param {() => void} refresh */
async function disconnect(b, c, refresh) {
  const ok = await confirmDialog({ title: t("agents.disconnectTitle", { name: c.name }), text: t("agents.disconnectText"), confirm: t("agents.disconnect") });
  if (!ok) return;
  await busy(b, async () => {
    try {
      await api.post("/clients/" + enc(c.id) + "/disconnect", {});
      toast(t("agents.disconnected", { name: c.name }), { kind: "ok" });
      refresh();
    } catch (e) {
      toast(errorText(e), { kind: "error" });
    }
  });
}

/** @param {any} c @param {() => void} refresh */
function connectDialog(c, refresh) {
  let transport = c.transport === "http" ? "http" : "stdio";
  let withInstructions = !!c.instructionsFile;
  const preview = h("pre", { class: "code", tabindex: "0" });
  // U-02: the panel does not know the token. Over HTTP it says so before the click, not after a refusal.
  const httpNote = h("p", { class: "small", role: "note" }, shape("warn"), " ", t("agents.httpNoToken"));
  const showPreview = () => {
    preview.textContent = mcpSnippet(/** @type {any} */ (transport), location.origin);
    httpNote.hidden = transport !== "http";
  };
  showPreview();
  const result = h("div", { role: "status" });
  const go = btn(t("agents.connectNow"), { icon: "i-plug" });
  const willChange = h("div");
  const showChanges = () =>
    mount(
      willChange,
      h(
        "div",
        { class: "stack stack--sm" },
        h("span", { class: "hx-label", text: t("agents.willChange") }),
        h("ul", { class: "mono small filelist" }, c.configFile ? h("li", { text: c.configFile }) : h("li", { class: "subtle", text: t("agents.noFile") }), withInstructions && c.instructionsFile ? h("li", { text: c.instructionsFile }) : null),
        h("p", { class: "small subtle", text: t("agents.backupNote") }),
      ),
    );
  showChanges();
  const d = dialog({
    title: t("agents.connectTitle", { name: c.name }),
    size: "wide",
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: t("agents.connectIntro", { file: c.configFile ?? "" }) }),
      radioCards("transport", [{ value: "stdio", title: t("agents.stdio"), desc: t("agents.stdioHelp") }, { value: "http", title: t("agents.http"), desc: t("agents.httpHelp") }], transport, (v) => { transport = v; showPreview(); go.hidden = false; mount(result); showChanges(); }, t("agents.transport")),
      httpNote,
      c.instructionsFile ? switchField(t("agents.instructions"), withInstructions, (v) => { withInstructions = v; showChanges(); }, t("agents.instructionsHelp", { file: c.instructionsFile })) : null,
      willChange,
      h("div", { class: "stack stack--sm" }, h("span", { class: "hx-label", text: t("agents.preview") }), preview),
      result,
    ),
    foot: [btn(t("action.close"), { variant: "ghost", onClick: () => d.close() }), go],
  });
  go.addEventListener("click", () =>
    busy(go, async () => {
      try {
        const r = await api.post("/clients/" + enc(c.id) + "/connect", { transport, withInstructions }, { timeout: 30_000 });
        const files = Array.isArray(r?.files) ? r.files : [];
        const backups = Array.isArray(r?.backups) ? r.backups : [];
        mount(willChange);
        mount(
          result,
          h(
            "div",
            { class: "panel stack stack--sm" },
            h("p", { class: "row banner__text" }, icon("hx-i-check"), h("span", { text: t("agents.done", { name: c.name }) })),
            dl([
              [t("agents.changed"), files.length ? h("ul", { class: "mono small filelist" }, files.map((/** @type {string} */ f) => h("li", { text: f }))) : h("span", { class: "small subtle", text: t("agents.nothingChanged") })],
              [t("agents.backups"), backups.length ? h("ul", { class: "mono small filelist" }, backups.map((/** @type {string} */ f) => h("li", { text: f }))) : h("span", { class: "small subtle", text: t("agents.noBackups") })],
            ]),
            h("p", { class: "small", text: t("agents.restart") }),
            verifyBlock(),
          ),
        );
        go.hidden = true;
        refresh();
      } catch (e) {
        if (e instanceof ApiError && e.code === "client.manual") {
          d.close();
          manualDialog(c, /** @type {Record<string, any>} */ (e.data ?? {}));
          return;
        }
        if (e instanceof ApiError && e.code === "client.token_required") {
          mount(willChange);
          mount(result, tokenRequired(/** @type {Record<string, any>} */ (e.data ?? {})));
          go.hidden = true;
          return;
        }
        mount(result, h("p", { class: "hx-error-text", text: errorText(e) }));
      }
    }, t("agents.connecting")),
  );
}

/** @param {any} d */
function mcpMap(d) {
  return [
    h("div", { class: "row row--wrap" }, chip(t("agents.server", { name: d.name, version: d.version })), d.protocolVersions.map((/** @type {string} */ v) => chip(v, { kind: "gold" }))),
    d.instructions ? h("blockquote", { class: "quote" }, h("div", { class: "quote__label", text: t("agents.instructionsForAgents") }), h("p", { class: "quote__text", lang: "en", text: d.instructions })) : null,
    h(
      "div",
      { class: "grid-2" },
      d.tools.map((/** @type {any} */ tool) =>
        h(
          "article",
          { class: "panel tool", "aria-labelledby": "tool-" + tool.name },
          h("div", { class: "row row--between row--wrap" }, h("h3", { class: "tool__name", id: "tool-" + tool.name, text: tool.name }), chip(tool.annotations?.readOnlyHint ? t("agents.readOnly") : t("agents.writes"), { kind: tool.annotations?.readOnlyHint ? "ok" : "warn" })),
          h("p", { class: "small", lang: "en", text: tool.description }),
          table({
            caption: t("agents.params", { tool: tool.name }),
            columns: [
              { label: t("agents.param"), cls: "mono", render: (r) => r.name },
              { label: t("agents.type"), cls: "mono", render: (r) => r.type },
              { label: t("agents.required"), render: (r) => (r.required ? t("bool.yes") : t("bool.no")) },
              { label: t("agents.desc"), render: (r) => h("span", { lang: "en", text: r.description }) },
            ],
            rows: Object.entries(tool.inputSchema?.properties ?? {}).map(([name, p]) => ({ name, type: /** @type {any} */ (p).type ?? "", description: /** @type {any} */ (p).description ?? "", required: (tool.inputSchema?.required ?? []).includes(name) })),
            empty: t("agents.noParams"),
          }),
          h("details", { class: "fold" }, h("summary", null, icon("i-chevron"), h("span", { text: t("agents.example") })), h("pre", { class: "code", tabindex: "0", text: JSON.stringify({ name: tool.name, arguments: exampleFromSchema(tool.inputSchema) }, null, 2) })),
        ),
      ),
    ),
    d.prompts?.length ? h("p", { class: "small muted" }, t("agents.prompts") + " ", h("span", { class: "mono", text: d.prompts.map((/** @type {any} */ p) => p.name).join(", ") })) : null,
    d.resources?.length ? h("p", { class: "small muted" }, t("agents.resources") + " ", h("span", { class: "mono", text: d.resources.map((/** @type {any} */ r) => r.uri).join(", ") })) : null,
  ];
}
