// MCP clients Czujka can connect to. Derived from docs/research/klienci-mcp.json (kept as code so the binary does
// not read docs). Paths marked "unverified" in the research are used only when the folder already exists.

import { existsSync } from "node:fs";
import { join } from "node:path";
import type { PlatformEnv } from "../env.ts";

export const SERVER_NAME = "czujka";

export interface Target {
  transport: "stdio" | "http";
  command: string;
  args: string[];
  url: string;
  token: string | null;
}

export type Format =
  | { kind: "json"; path: (existing: unknown) => string[] }
  | { kind: "toml"; table: string[] }
  | { kind: "yaml-map"; topKey: string }
  | { kind: "own-file" }
  | { kind: "crushrc" }
  | { kind: "snippet" };

export interface ClientDef {
  id: string;
  name: string;
  aliases?: string[];
  transports: Array<"stdio" | "http">;
  format: Format;
  configFile(env: PlatformEnv): string | null;
  detect(env: PlatformEnv): string[];
  binaries?: string[];
  instructionsFile?(env: PlatformEnv): string | null;
  /** Our entry for this client (JSON value, TOML table, YAML map, or file content source). */
  entry(t: Target, ctx: { file: string | null }): Record<string, unknown>;
}

const bearer = (t: Target): Record<string, string> => (t.token ? { Authorization: `Bearer ${t.token}` } : {});

function byOs<T>(env: PlatformEnv, v: { win: T; mac: T; linux: T }): T {
  return env.os === "win32" ? v.win : env.os === "darwin" ? v.mac : v.linux;
}

/** VS Code user folder (Code/User). */
export function vscodeUser(env: PlatformEnv): string {
  return byOs(env, {
    win: join(env.appData, "Code", "User"),
    mac: join(env.home, "Library", "Application Support", "Code", "User"),
    linux: join(env.configHome, "Code", "User"),
  });
}

/** ~/.config on every OS (tools that follow XDG even on Windows). */
const xdg = (env: PlatformEnv) => (env.os === "win32" ? join(env.home, ".config") : env.configHome);
const codexHome = (env: PlatformEnv) => env.vars.CODEX_HOME || join(env.home, ".codex");
const copilotHome = (env: PlatformEnv) => env.vars.COPILOT_HOME || join(env.home, ".copilot");

const stdioPlain = (t: Target) => ({ command: t.command, args: t.args });
const httpPlain = (t: Target) => ({ url: t.url, headers: bearer(t) });
const plain = (t: Target) => (t.transport === "http" ? httpPlain(t) : stdioPlain(t));
const mcpServers = { kind: "json" as const, path: () => ["mcpServers"] };

function opencodePath(existing: unknown): string[] {
  const mcp = (existing as { mcp?: Record<string, unknown> } | undefined)?.mcp;
  if (mcp && typeof mcp === "object") {
    if (mcp.servers && typeof mcp.servers === "object") return ["mcp", "servers"];
    // Older schema (and Kilo Code): server entries directly under "mcp".
    if (Object.values(mcp).some((v) => v && typeof v === "object" && "type" in (v as object))) return ["mcp"];
  }
  return ["mcp", "servers"];
}

export const CLIENTS: readonly ClientDef[] = [
  {
    id: "claude-code",
    name: "Claude Code",
    aliases: ["claude"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".claude.json"),
    detect: (env) => [join(env.home, ".claude.json"), join(env.home, ".claude")],
    binaries: ["claude"],
    instructionsFile: (env) => join(env.home, ".claude", "CLAUDE.md"),
    entry: (t) => (t.transport === "http" ? { type: "http", url: t.url, headers: bearer(t) } : { type: "stdio", command: t.command, args: t.args, env: {} }),
  },
  {
    id: "claude-desktop",
    name: "Claude Desktop",
    transports: ["stdio"],
    format: mcpServers,
    configFile: (env) => join(byOs(env, { win: env.appData, mac: join(env.home, "Library", "Application Support"), linux: env.configHome }), "Claude", "claude_desktop_config.json"),
    detect: (env) => [join(byOs(env, { win: env.appData, mac: join(env.home, "Library", "Application Support"), linux: env.configHome }), "Claude")],
    entry: stdioPlain,
  },
  {
    id: "codex",
    name: "OpenAI Codex",
    transports: ["stdio", "http"],
    format: { kind: "toml", table: ["mcp_servers", SERVER_NAME] },
    configFile: (env) => join(codexHome(env), "config.toml"),
    detect: (env) => [codexHome(env)],
    binaries: ["codex"],
    instructionsFile: (env) => join(codexHome(env), "AGENTS.md"),
    entry: (t) => (t.transport === "http" ? { url: t.url, http_headers: bearer(t) } : { command: t.command, args: t.args }),
  },
  {
    id: "opencode",
    name: "opencode",
    transports: ["stdio", "http"],
    format: { kind: "json", path: opencodePath },
    configFile: (env) => {
      const jsonc = join(xdg(env), "opencode", "opencode.jsonc");
      return existsSync(jsonc) ? jsonc : join(xdg(env), "opencode", "opencode.json");
    },
    detect: (env) => [join(xdg(env), "opencode")],
    binaries: ["opencode"],
    instructionsFile: (env) => join(xdg(env), "opencode", "AGENTS.md"),
    entry: (t) => (t.transport === "http" ? { type: "remote", url: t.url, headers: bearer(t) } : { type: "local", command: [t.command, ...t.args] }),
  },
  {
    id: "cursor",
    name: "Cursor",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".cursor", "mcp.json"),
    detect: (env) => [join(env.home, ".cursor")],
    binaries: ["cursor"],
    entry: plain,
  },
  {
    id: "vscode-copilot",
    name: "VS Code (GitHub Copilot)",
    aliases: ["vscode", "copilot-vscode"],
    transports: ["stdio", "http"],
    format: { kind: "json", path: () => ["servers"] },
    configFile: (env) => join(vscodeUser(env), "mcp.json"),
    detect: (env) => [vscodeUser(env)],
    binaries: ["code"],
    entry: (t) => (t.transport === "http" ? { type: "http", url: t.url, headers: bearer(t) } : { type: "stdio", command: t.command, args: t.args }),
  },
  {
    id: "gemini-cli",
    name: "Gemini CLI",
    aliases: ["gemini"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".gemini", "settings.json"),
    detect: (env) => [join(env.home, ".gemini", "settings.json")],
    binaries: ["gemini"],
    instructionsFile: (env) => join(env.home, ".gemini", "GEMINI.md"),
    entry: (t) => (t.transport === "http" ? { httpUrl: t.url, headers: bearer(t) } : stdioPlain(t)),
  },
  {
    id: "windsurf-devin",
    name: "Windsurf (Devin Desktop)",
    aliases: ["windsurf", "devin"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => {
      const current = env.os === "win32" ? join(env.appData, "devin", "mcp_config.json") : join(env.configHome, "devin", "mcp_config.json");
      const legacy = join(env.home, ".codeium", "windsurf", "mcp_config.json");
      return !existsSync(join(current, "..")) && existsSync(legacy) ? legacy : current;
    },
    detect: (env) => [env.os === "win32" ? join(env.appData, "devin") : join(env.configHome, "devin"), join(env.home, ".codeium", "windsurf")],
    binaries: ["windsurf", "devin"],
    entry: (t, ctx) => {
      if (t.transport !== "http") return stdioPlain(t);
      return ctx.file?.includes(".codeium") ? { serverUrl: t.url, headers: bearer(t) } : { url: t.url, transport: "http", headers: bearer(t) };
    },
  },
  {
    id: "zed",
    name: "Zed",
    transports: ["stdio", "http"],
    format: { kind: "json", path: () => ["context_servers"] },
    configFile: (env) => (env.os === "win32" ? join(env.appData, "Zed", "settings.json") : join(xdg(env), "zed", "settings.json")),
    detect: (env) => [env.os === "win32" ? join(env.appData, "Zed") : join(xdg(env), "zed")],
    binaries: ["zed"],
    entry: (t) => (t.transport === "http" ? httpPlain(t) : { command: t.command, args: t.args, env: {} }),
  },
  {
    id: "cline",
    name: "Cline",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => {
      if (env.vars.CLINE_MCP_SETTINGS_PATH) return env.vars.CLINE_MCP_SETTINGS_PATH;
      const ext = join(vscodeUser(env), "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json");
      const cli = join(env.home, ".cline", "data", "settings", "cline_mcp_settings.json");
      return existsSync(join(vscodeUser(env), "globalStorage", "saoudrizwan.claude-dev")) || !existsSync(join(env.home, ".cline")) ? ext : cli;
    },
    detect: (env) => [join(vscodeUser(env), "globalStorage", "saoudrizwan.claude-dev"), join(env.home, ".cline")],
    binaries: ["cline"],
    entry: (t) =>
      t.transport === "http"
        ? { type: "streamableHttp", url: t.url, headers: bearer(t), disabled: false, autoApprove: [] }
        : { command: t.command, args: t.args, disabled: false, autoApprove: [] },
  },
  {
    id: "roo-code",
    name: "Roo Code",
    aliases: ["roo"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(vscodeUser(env), "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"),
    detect: (env) => [join(vscodeUser(env), "globalStorage", "rooveterinaryinc.roo-cline")],
    entry: (t) => (t.transport === "http" ? { type: "streamable-http", url: t.url, headers: bearer(t) } : stdioPlain(t)),
  },
  {
    id: "kilo-code",
    name: "Kilo Code",
    aliases: ["kilo"],
    transports: ["stdio", "http"],
    format: { kind: "json", path: () => ["mcp"] },
    configFile: (env) => {
      const jsonc = join(xdg(env), "kilo", "kilo.jsonc");
      const json = join(xdg(env), "kilo", "kilo.json");
      return existsSync(jsonc) || !existsSync(json) ? jsonc : json;
    },
    detect: (env) => [join(xdg(env), "kilo")],
    binaries: ["kilo"],
    entry: (t) => (t.transport === "http" ? { type: "remote", url: t.url, headers: bearer(t), enabled: true } : { type: "local", command: [t.command, ...t.args], enabled: true }),
  },
  {
    id: "continue",
    name: "Continue",
    transports: ["stdio", "http"],
    format: { kind: "own-file" },
    configFile: (env) => join(env.home, ".continue", "mcpServers", "czujka.yaml"),
    detect: (env) => [join(env.home, ".continue")],
    entry: (t) => ({
      name: "Czujka",
      version: "0.0.1",
      schema: "v1",
      mcpServers: [t.transport === "http" ? { name: SERVER_NAME, type: "streamable-http", url: t.url, requestOptions: { headers: bearer(t) } } : { name: SERVER_NAME, type: "stdio", command: t.command, args: t.args }],
    }),
  },
  {
    id: "goose",
    name: "Goose",
    transports: ["stdio", "http"],
    format: { kind: "yaml-map", topKey: "extensions" },
    configFile: (env) => (env.os === "win32" ? join(env.appData, "Block", "goose", "config", "config.yaml") : join(xdg(env), "goose", "config.yaml")),
    detect: (env) => [env.os === "win32" ? join(env.appData, "Block", "goose") : join(xdg(env), "goose")],
    binaries: ["goose"],
    entry: (t) =>
      t.transport === "http"
        ? { name: SERVER_NAME, type: "streamable_http", uri: t.url, headers: bearer(t), enabled: true, timeout: 300, description: "Czujka: local vulnerability check", envs: {}, env_keys: [] }
        : { name: SERVER_NAME, type: "stdio", cmd: t.command, args: t.args, enabled: true, timeout: 300, description: "Czujka: local vulnerability check", envs: {}, env_keys: [] },
  },
  {
    id: "kiro",
    name: "Kiro",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".kiro", "settings", "mcp.json"),
    detect: (env) => [join(env.home, ".kiro")],
    binaries: ["kiro", "kiro-cli"],
    entry: plain,
  },
  {
    id: "amp",
    name: "Amp",
    transports: ["stdio", "http"],
    format: { kind: "json", path: () => ["amp.mcpServers"] },
    configFile: (env) => join(xdg(env), "amp", "settings.json"),
    detect: (env) => [join(xdg(env), "amp")],
    binaries: ["amp"],
    entry: plain,
  },
  {
    id: "qwen-code",
    name: "Qwen Code",
    aliases: ["qwen"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".qwen", "settings.json"),
    detect: (env) => [join(env.home, ".qwen")],
    binaries: ["qwen"],
    instructionsFile: (env) => join(env.home, ".qwen", "QWEN.md"),
    entry: (t) => (t.transport === "http" ? { httpUrl: t.url, headers: bearer(t) } : stdioPlain(t)),
  },
  {
    id: "crush",
    name: "Crush",
    transports: ["stdio"],
    format: { kind: "crushrc" },
    configFile: (env) => join(xdg(env), "crush", "crushrc"),
    detect: (env) => [join(xdg(env), "crush")],
    binaries: ["crush"],
    instructionsFile: (env) => join(xdg(env), "crush", "CRUSH.md"),
    entry: stdioPlain,
  },
  {
    id: "warp",
    name: "Warp",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".warp", ".mcp.json"),
    detect: (env) => [join(env.home, ".warp")],
    entry: plain,
  },
  {
    id: "lm-studio",
    name: "LM Studio",
    aliases: ["lmstudio"],
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".lmstudio", "mcp.json"),
    detect: (env) => [join(env.home, ".lmstudio")],
    binaries: ["lms"],
    entry: plain,
  },
  {
    id: "copilot-cli",
    name: "GitHub Copilot CLI",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(copilotHome(env), "mcp-config.json"),
    detect: (env) => [copilotHome(env)],
    binaries: ["copilot"],
    instructionsFile: (env) => join(copilotHome(env), "copilot-instructions.md"),
    entry: (t) => (t.transport === "http" ? { type: "http", url: t.url, headers: bearer(t), tools: ["*"] } : { type: "local", command: t.command, args: t.args, tools: ["*"] }),
  },
  {
    id: "antigravity",
    name: "Antigravity",
    transports: ["stdio", "http"],
    format: mcpServers,
    configFile: (env) => join(env.home, ".gemini", "config", "mcp_config.json"),
    detect: (env) => [join(env.home, ".gemini", "config"), join(env.home, ".gemini", "antigravity")],
    binaries: ["antigravity"],
    entry: (t) => (t.transport === "http" ? { serverUrl: t.url, headers: bearer(t) } : stdioPlain(t)),
  },
  {
    id: "visual-studio",
    name: "Visual Studio",
    aliases: ["vs"],
    transports: ["stdio", "http"],
    format: { kind: "json", path: () => ["servers"] },
    configFile: (env) => (env.os === "win32" ? join(env.home, ".mcp.json") : null),
    detect: (env) => (env.os === "win32" ? [join(env.localAppData, "Microsoft", "VisualStudio")] : []),
    entry: (t) => (t.transport === "http" ? { type: "http", url: t.url, headers: bearer(t) } : { type: "stdio", command: t.command, args: t.args }),
  },
  {
    id: "jetbrains-ai-assistant",
    name: "JetBrains AI Assistant",
    aliases: ["jetbrains", "intellij"],
    transports: ["stdio", "http"],
    format: { kind: "snippet" },
    configFile: () => null,
    detect: (env) => [byOs(env, { win: join(env.appData, "JetBrains"), mac: join(env.home, "Library", "Application Support", "JetBrains"), linux: join(env.configHome, "JetBrains") })],
    entry: plain,
  },
];

export function findClient(idOrAlias: string): ClientDef | null {
  const k = idOrAlias.trim().toLowerCase();
  return CLIENTS.find((c) => c.id === k || c.aliases?.includes(k)) ?? null;
}
