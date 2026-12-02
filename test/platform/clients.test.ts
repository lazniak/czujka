import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { CLIENTS, RULES_TEXT, createClients, findClient } from "../../src/platform/clients/index.ts";
import { parseJsonc, removeMember, setMember, toPlain, getAt } from "../../src/platform/clients/jsonc.ts";
import { tomlLooksValid, tomlRemove, tomlUpsert } from "../../src/platform/clients/toml.ts";
import { yamlRemove, yamlUpsert } from "../../src/platform/clients/yaml.ts";
import type { ClientDef } from "../../src/platform/clients/registry.ts";
import { fakeEnv, type PlatformEnv } from "../../src/platform/env.ts";
import { CzujkaError } from "../../src/core/types.ts";

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "czujka-clients-"));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

const TOKEN = "tok_0123456789abcdefghijklmnopqrstuvwxyzABCD";

function setup(os: PlatformEnv["os"] = "linux") {
  const env = fakeEnv(root, os, { self: { command: "/opt/czujka/czujka", args: [], compiled: true } });
  const clients = createClients({ env, runner: { which: () => null }, port: () => 47650, token: () => TOKEN, now: () => new Date(2026, 11, 2, 10, 0, 0) });
  return { env, clients };
}

function osFor(d: ClientDef): PlatformEnv["os"] {
  return d.id === "visual-studio" ? "win32" : "linux";
}

function nest(path: string[], leaf: unknown): unknown {
  let v = leaf;
  for (let k = path.length - 1; k >= 0; k--) v = { [path[k]!]: v };
  return v;
}

interface Fixture {
  other: string;
  otherMarker: string;
  ours: string;
  broken: string;
  brokenReason: string;
}

function fixture(d: ClientDef): Fixture {
  switch (d.format.kind) {
    case "json": {
      const path = d.format.path(undefined);
      const other = JSON.stringify(nest(path, { other: { command: "other-server", args: [] } }), null, 2);
      return {
        other: "// user comment, keep me\n" + other.replace("{", "{ /* inline */") + "\n",
        otherMarker: "other-server",
        ours: JSON.stringify(nest(path, { czujka: { command: "old-binary" } }), null, 2) + "\n",
        broken: '{ "' + path[0] + '": { "x": ',
        brokenReason: "client.config_invalid",
      };
    }
    case "toml":
      return {
        other: '# my codex\nmodel = "o3"\n\n[mcp_servers.other]\ncommand = "other-server"\nargs = ["x"]\n',
        otherMarker: "other-server",
        ours: '[mcp_servers.czujka]\ncommand = "old-binary"\n\n[mcp_servers.czujka.env]\nA = "1"\n',
        broken: '[mcp_servers.czujka\ncommand = "x"\n',
        brokenReason: "client.config_invalid",
      };
    case "yaml-map":
      return {
        other: "GOOSE_MODEL: gpt\nextensions:\n  developer:\n    enabled: true\n    name: other-server\n    type: builtin\n# tail comment\n",
        otherMarker: "other-server",
        ours: "extensions:\n  czujka:\n    cmd: old-binary\n    type: stdio\n",
        broken: "extensions:\n\tczujka:\n\t\tcmd: x\n",
        brokenReason: "client.config_invalid",
      };
    case "own-file":
      return {
        other: "",
        otherMarker: "",
        ours: "# czujka: managed by `czujka connect`; `czujka disconnect continue` removes this file.\nname: old-binary\n",
        broken: "name: someone else\n",
        brokenReason: "client.file_foreign",
      };
    case "crushrc":
      return {
        other: "mcp add other --command other-server\n",
        otherMarker: "other-server",
        ours: "# czujka:begin\nmcp add czujka --command 'old-binary'\n# czujka:end\n",
        broken: "# czujka:begin\nmcp add czujka --command old\n",
        brokenReason: "client.markers",
      };
    case "snippet":
      throw new Error("no fixture");
  }
}

const autoClients = CLIENTS.filter((d) => d.format.kind !== "snippet");

test("registry covers the clients the brief requires", () => {
  const ids = CLIENTS.map((c) => c.id);
  for (const id of ["claude-code", "claude-desktop", "codex", "opencode", "cursor", "vscode-copilot", "gemini-cli", "windsurf-devin", "zed", "cline", "roo-code", "kilo-code", "continue", "goose", "kiro", "amp", "qwen-code", "crush", "warp", "lm-studio", "copilot-cli", "antigravity", "visual-studio", "jetbrains-ai-assistant"]) {
    expect(ids).toContain(id);
  }
  expect(new Set(ids).size).toBe(ids.length);
  expect(findClient("windsurf")?.id).toBe("windsurf-devin");
  expect(findClient("JetBrains")?.id).toBe("jetbrains-ai-assistant");
});

describe.each(autoClients.map((d) => [d.id, d] as const))("client %s", (_id, d) => {
  test("empty: creates the file with our entry", async () => {
    const { env, clients } = setup(osFor(d));
    const file = d.configFile(env)!;
    expect(existsSync(file)).toBe(false);
    const r = await clients.connect(d.id);
    expect(r.files).toEqual([file]);
    expect(r.backups).toEqual([]);
    const text = readFileSync(file, "utf8");
    expect(text).toContain("/opt/czujka/czujka");
    expect(text).toContain("mcp");
    const info = clients.listDetailed().find((x) => x.id === d.id)!;
    expect(info.connected).toBe(true);
    expect(info.detected).toBe(true);
    if (d.format.kind === "json") {
      const path = d.format.path(toPlain(parseJsonc(text)));
      expect(toPlain(getAt(parseJsonc(text), [...path, "czujka"]) ?? null)).toEqual(d.entry({ transport: "stdio", command: "/opt/czujka/czujka", args: ["mcp"], url: "", token: null }, { file }));
    }
  });

  test("existing with other servers: keeps them, adds ours, disconnect removes only ours", async () => {
    const { env, clients } = setup(osFor(d));
    const file = d.configFile(env)!;
    const fx = fixture(d);
    mkdirSync(dirname(file), { recursive: true });
    let otherFile: string | null = null;
    if (d.format.kind === "own-file") {
      otherFile = join(dirname(file), "other.yaml");
      writeFileSync(otherFile, "name: other\n");
    } else writeFileSync(file, fx.other);
    const r = await clients.connect(d.id);
    expect(r.files).toEqual([file]);
    const text = readFileSync(file, "utf8");
    if (fx.otherMarker) expect(text).toContain(fx.otherMarker);
    if (d.format.kind === "json") {
      expect(text).toContain("// user comment, keep me");
      expect(text).toContain("/* inline */");
    }
    if (d.format.kind === "toml") expect(text).toContain('model = "o3"');
    if (d.format.kind === "yaml-map") {
      expect(text).toContain("GOOSE_MODEL: gpt");
      expect(text).toContain("# tail comment");
    }
    expect(clients.listDetailed().find((x) => x.id === d.id)!.connected).toBe(true);
    if (r.backups.length) expect(readFileSync(r.backups[0]!, "utf8")).toBe(fx.other);

    const dis = await clients.disconnect(d.id);
    expect(dis.files).toContain(file);
    expect(clients.listDetailed().find((x) => x.id === d.id)!.connected).toBe(false);
    if (d.format.kind === "own-file") {
      expect(existsSync(file)).toBe(false);
      expect(existsSync(otherFile!)).toBe(true);
    } else {
      const after = readFileSync(file, "utf8");
      expect(after).toContain(fx.otherMarker);
      expect(after).not.toContain("/opt/czujka/czujka");
      if (d.format.kind === "json") {
        expect(after).toContain("// user comment, keep me");
        expect(() => parseJsonc(after)).not.toThrow();
      }
      if (d.format.kind === "toml") expect(tomlLooksValid(after)).toBe(true);
    }
  });

  test("existing with our entry: updates it, then stays unchanged (idempotent)", async () => {
    const { env, clients } = setup(osFor(d));
    const file = d.configFile(env)!;
    const fx = fixture(d);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, fx.ours);
    const r1 = await clients.connect(d.id);
    expect(r1.files).toEqual([file]);
    expect(r1.backups.length).toBe(1);
    expect(readFileSync(r1.backups[0]!, "utf8")).toBe(fx.ours);
    expect(basename(r1.backups[0]!)).toMatch(/\.czujka-backup-20261202-100000$/);
    const text = readFileSync(file, "utf8");
    expect(text).not.toContain("old-binary");
    expect(text).toContain("/opt/czujka/czujka");
    if (d.format.kind === "toml") {
      expect(text).not.toContain("[mcp_servers.czujka.env]");
      expect(text.match(/\[mcp_servers\.czujka\]/g)?.length).toBe(1);
    }
    const r2 = await clients.connect(d.id);
    expect(r2.files).toEqual([]);
    expect(r2.backups).toEqual([]);
    expect(readFileSync(file, "utf8")).toBe(text);
    expect(clients.plan(d.id).mode).toBe("unchanged");
  });

  test("damaged file: refuses, leaves the file untouched, offers a snippet", async () => {
    const { env, clients } = setup(osFor(d));
    const file = d.configFile(env)!;
    const fx = fixture(d);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, fx.broken);
    const plan = clients.plan(d.id);
    expect(plan.mode).toBe("snippet");
    expect(plan.reason).toBe(fx.brokenReason);
    expect(plan.snippet).toContain("/opt/czujka/czujka");
    let err: unknown = null;
    try {
      await clients.connect(d.id);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(CzujkaError);
    expect((err as CzujkaError).code).toBe("client.manual");
    expect(readFileSync(file, "utf8")).toBe(fx.broken);
    expect(readdirSync(dirname(file)).filter((n) => n.includes("czujka-backup"))).toEqual([]);
  });
});

test("JetBrains is snippet only", async () => {
  const { clients } = setup();
  const p = clients.plan("jetbrains");
  expect(p.mode).toBe("snippet");
  expect(p.reason).toBe("client.manual_only");
  expect(JSON.parse(p.snippet)).toEqual({ mcpServers: { czujka: { command: "/opt/czujka/czujka", args: ["mcp"] } } });
  await expect(clients.connect("jetbrains")).rejects.toThrow("client.manual");
});

test("HTTP entries use each client's own keys and carry the bearer token", async () => {
  const { env, clients } = setup();
  await clients.connect("gemini-cli", { transport: "http" });
  const g = JSON.parse(readFileSync(join(env.home, ".gemini", "settings.json"), "utf8"));
  expect(g.mcpServers.czujka).toEqual({ httpUrl: "http://127.0.0.1:47650/mcp", headers: { Authorization: `Bearer ${TOKEN}` } });
  await clients.connect("cline", { transport: "http" });
  const cl = JSON.parse(readFileSync(findClient("cline")!.configFile(env)!, "utf8"));
  expect(cl.mcpServers.czujka.type).toBe("streamableHttp");
  await clients.connect("roo-code", { transport: "http" });
  expect(JSON.parse(readFileSync(findClient("roo-code")!.configFile(env)!, "utf8")).mcpServers.czujka.type).toBe("streamable-http");
  await clients.connect("antigravity", { transport: "http" });
  expect(JSON.parse(readFileSync(findClient("antigravity")!.configFile(env)!, "utf8")).mcpServers.czujka.serverUrl).toBe("http://127.0.0.1:47650/mcp");
  await clients.connect("codex", { transport: "http" });
  const toml = readFileSync(join(env.home, ".codex", "config.toml"), "utf8");
  expect(toml).toContain('url = "http://127.0.0.1:47650/mcp"');
  expect(toml).toContain(`http_headers = { Authorization = "Bearer ${TOKEN}" }`);
  expect(clients.listDetailed().find((c) => c.id === "codex")!.transport).toBe("http");
  await clients.connect("goose", { transport: "http" });
  expect(readFileSync(findClient("goose")!.configFile(env)!, "utf8")).toContain('type: "streamable_http"');
  expect(() => clients.plan("claude-desktop", { transport: "http" })).toThrow("client.transport_unsupported");
});

test("HTTP without a token is refused", () => {
  const env = fakeEnv(root, "linux");
  const clients = createClients({ env, runner: { which: () => null }, port: () => 47650, token: () => null });
  expect(() => clients.plan("cursor", { transport: "http" })).toThrow("token.missing");
});

test("standing rule goes between markers, is idempotent and removed on disconnect", async () => {
  const { env, clients } = setup();
  const md = join(env.home, ".claude", "CLAUDE.md");
  mkdirSync(dirname(md), { recursive: true });
  writeFileSync(md, "# My notes\n\nKeep this.\n");
  const r = await clients.connect("claude-code", { withInstructions: true });
  expect(r.files).toContain(md);
  const text = readFileSync(md, "utf8");
  expect(text.startsWith("# My notes\n\nKeep this.\n")).toBe(true);
  expect(text).toContain("<!-- czujka:begin -->");
  expect(text).toContain(RULES_TEXT.split("\n")[0]!);
  expect(text).not.toMatch(/ [–—-] /); // no dashes used as punctuation
  const r2 = await clients.connect("claude-code", { withInstructions: true });
  expect(r2.files).toEqual([]);
  await clients.disconnect("claude-code");
  expect(readFileSync(md, "utf8")).toBe("# My notes\n\nKeep this.\n");
});

test("rules are skipped when the client folder does not exist", () => {
  const { clients } = setup();
  const p = clients.plan("gemini-cli", { withInstructions: true });
  expect(p.instructions?.mode).toBe("skip");
});

test("detection by folder and by binary", () => {
  const env = fakeEnv(root, "linux");
  mkdirSync(join(env.home, ".cursor"), { recursive: true });
  const clients = createClients({ env, runner: { which: (b) => (b === "codex" ? "/usr/bin/codex" : null) }, port: () => 1, token: () => null });
  const list = clients.listDetailed();
  expect(list.find((c) => c.id === "cursor")!.detected).toBe(true);
  expect(list.find((c) => c.id === "codex")!.detected).toBe(true);
  expect(list.find((c) => c.id === "zed")!.detected).toBe(false);
});

test("opencode keeps the flat schema when the file already uses it", async () => {
  const { env, clients } = setup();
  const file = findClient("opencode")!.configFile(env)!;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify({ mcp: { other: { type: "local", command: ["x"] } } }, null, 2));
  await clients.connect("opencode");
  const j = JSON.parse(readFileSync(file, "utf8"));
  expect(j.mcp.czujka).toEqual({ type: "local", command: ["/opt/czujka/czujka", "mcp"] });
  expect(j.mcp.servers).toBeUndefined();
});

test("Windows paths for APPDATA clients come from the injected environment", () => {
  const env = fakeEnv(root, "win32");
  expect(findClient("claude-desktop")!.configFile(env)).toBe(join(env.appData, "Claude", "claude_desktop_config.json"));
  expect(findClient("goose")!.configFile(env)).toBe(join(env.appData, "Block", "goose", "config", "config.yaml"));
  expect(findClient("visual-studio")!.configFile(env)).toBe(join(env.home, ".mcp.json"));
  expect(findClient("visual-studio")!.configFile(fakeEnv(root, "linux"))).toBeNull();
});

// ---------------------------------------------------------------- editors in isolation

describe("jsonc editor", () => {
  test("preserves comments, trailing commas, CRLF and indentation", () => {
    const src = '{\r\n\t// c1\r\n\t"a": 1, // after a\r\n\t"mcpServers": {\r\n\t\t"x": { "command": "y" },\r\n\t},\r\n}\r\n';
    const out = setMember(src, ["mcpServers"], "czujka", { command: "z" });
    expect(out).toContain("// c1");
    expect(out).toContain("// after a");
    expect(out).toContain('\t\t"czujka": {\r\n\t\t\t"command": "z"\r\n\t\t}');
    expect(toPlain(parseJsonc(out))).toEqual({ a: 1, mcpServers: { x: { command: "y" }, czujka: { command: "z" } } });
    const back = removeMember(out, ["mcpServers"], "czujka")!;
    expect(toPlain(parseJsonc(back))).toEqual({ a: 1, mcpServers: { x: { command: "y" } } });
    expect(back).toContain("// after a");
  });

  test("inserts into an empty object and creates missing parents", () => {
    expect(toPlain(parseJsonc(setMember("{}", ["mcpServers"], "czujka", { a: 1 })))).toEqual({ mcpServers: { czujka: { a: 1 } } });
    expect(toPlain(parseJsonc(setMember('{ "mcp": {} }', ["mcp", "servers"], "czujka", { a: 1 })))).toEqual({ mcp: { servers: { czujka: { a: 1 } } } });
    expect(toPlain(parseJsonc(setMember('{"a":1}', ["s"], "czujka", { b: 2 })))).toEqual({ a: 1, s: { czujka: { b: 2 } } });
    expect(setMember("", ["mcpServers"], "czujka", { a: 1 })).toBe('{\n  "mcpServers": {\n    "czujka": {\n      "a": 1\n    }\n  }\n}\n');
  });

  test("a comment after the last member stays on its line", () => {
    const out = setMember('{\n  "s": {\n    "x": 1 // note\n  }\n}\n', ["s"], "czujka", 2);
    expect(out).toBe('{\n  "s": {\n    "x": 1, // note\n    "czujka": 2\n  }\n}\n');
  });

  test("removing the only member leaves an empty object", () => {
    const out = removeMember('{\n  "s": {\n    "czujka": { "a": 1 }\n  }\n}\n', ["s"], "czujka")!;
    expect(toPlain(parseJsonc(out))).toEqual({ s: {} });
  });

  test("refuses non-object roots and garbage", () => {
    expect(() => setMember("[1,2]", ["s"], "czujka", 1)).toThrow();
    expect(() => parseJsonc('{"a": 1} x')).toThrow();
    expect(() => parseJsonc('{"a": }')).toThrow();
  });

  test("hostile names stay data", () => {
    const out = setMember("{}", ["mcpServers"], "czujka", { command: 'C:\\a "b"\n$(rm)' });
    expect((toPlain(parseJsonc(out)) as { mcpServers: { czujka: { command: string } } }).mcpServers.czujka.command).toBe('C:\\a "b"\n$(rm)');
  });
});

describe("toml editor", () => {
  test("refuses an inline or dotted definition of our server", () => {
    expect(() => tomlUpsert('[mcp_servers]\nczujka = { command = "x" }\n', ["mcp_servers", "czujka"], { command: "y" })).toThrow("foreign_definition");
    expect(() => tomlUpsert('mcp_servers.czujka.command = "x"\n', ["mcp_servers", "czujka"], { command: "y" })).toThrow("foreign_definition");
  });
  test("keeps multi-line strings and arrays intact", () => {
    const src = 'notes = """\n[not a table]\n"""\narr = [\n  1,\n  2,\n]\n';
    const out = tomlUpsert(src, ["mcp_servers", "czujka"], { command: "c:\\x\\czujka.exe", args: ["mcp"] });
    expect(out.startsWith(src)).toBe(true);
    expect(out).toContain('command = "c:\\\\x\\\\czujka.exe"');
    expect(tomlRemove(out, ["mcp_servers", "czujka"])).toBe(src);
  });
  test("quoted table names are recognised", () => {
    const out = tomlUpsert('[mcp_servers."czujka"]\ncommand = "old"\n', ["mcp_servers", "czujka"], { command: "new" });
    expect(out).toBe('[mcp_servers.czujka]\ncommand = "new"\n');
  });
});

describe("yaml editor", () => {
  test("respects the existing child indentation", () => {
    const out = yamlUpsert("extensions:\n    dev:\n        enabled: true\n", "extensions", "czujka", { cmd: "x", args: ["mcp"] });
    expect(out).toBe('extensions:\n    dev:\n        enabled: true\n    czujka:\n      cmd: "x"\n      args:\n        - "mcp"\n');
  });
  test("refuses flow style and turns an emptied map into {}", () => {
    expect(() => yamlUpsert("extensions: {dev: 1}\n", "extensions", "czujka", { a: 1 })).toThrow();
    expect(() => yamlUpsert("extensions:\n  czujka: {cmd: x}\n", "extensions", "czujka", { a: 1 })).toThrow();
    const added = yamlUpsert("extensions: {}\n", "extensions", "czujka", { a: 1 });
    expect(added).toBe("extensions:\n  czujka:\n    a: 1\n");
    expect(yamlRemove(added, "extensions", "czujka")).toBe("extensions: {}\n");
  });
});

test("S-10: a config holding the token is owner-only, the result warns, disconnect drops backups with the token", async () => {
  const { env, clients } = setup();
  const file = findClient("cursor")!.configFile(env)!;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify({ mcpServers: { other: { command: "x" } } }));
  const a = await clients.connect("cursor", { transport: "http" });
  expect(a.warnings).toEqual([{ code: "client.token_in_config", file }]);
  if (process.platform !== "win32") {
    const { statSync } = await import("node:fs");
    expect(statSync(file).mode & 0o777).toBe(0o600);
  }
  // The first backup is the user's original file (no token): it stays.
  expect(a.backups.length).toBe(1);
  const original = a.backups[0]!;
  expect(readFileSync(original, "utf8")).not.toContain(TOKEN);
  // Switching to stdio backs up the file that holds the token.
  const b = await clients.connect("cursor", { transport: "stdio" });
  expect(b.warnings).toEqual([]);
  const withToken = b.backups.find((x) => readFileSync(x, "utf8").includes(TOKEN))!;
  expect(withToken).toBeDefined();
  if (process.platform !== "win32") {
    const { statSync } = await import("node:fs");
    expect(statSync(withToken).mode & 0o777).toBe(0o600);
  }
  const d = await clients.disconnect("cursor");
  expect(d.removedBackups).toEqual([withToken]);
  expect(existsSync(withToken)).toBe(false);
  expect(existsSync(original)).toBe(true);
  for (const n of readdirSync(dirname(file))) expect(readFileSync(join(dirname(file), n), "utf8")).not.toContain(TOKEN);
});
