// Protocol versions and JSON-RPC constants for both MCP eras.
// core/config.ts lists only the legacy (initialize-based) versions; the full list lives here.

import { MCP_PROTOCOL_VERSIONS } from "../core/config.ts";

/** Stateless versions: version, identity and capabilities travel in every request's _meta. */
export const MODERN_VERSIONS = ["2026-07-28"] as const;
/** initialize-based versions, newest first. */
export const LEGACY_VERSIONS: readonly string[] = MCP_PROTOCOL_VERSIONS;
/** Everything the server speaks, newest first. */
export const ALL_VERSIONS: readonly string[] = [...MODERN_VERSIONS, ...LEGACY_VERSIONS];
export const LATEST_LEGACY = LEGACY_VERSIONS[0] ?? "2025-11-25";

export const META_VERSION = "io.modelcontextprotocol/protocolVersion";
export const META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo";
export const META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities";
export const META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";

export const ERR = {
  PARSE: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL: -32603,
  /** 2026-07-28: headers missing or not matching the body. */
  HEADER_MISMATCH: -32020,
  MISSING_CLIENT_CAPABILITY: -32021,
  UNSUPPORTED_VERSION: -32022,
  /** Legacy (<= 2025-11-25) resource-not-found; 2026-07-28 uses -32602 instead. */
  LEGACY_RESOURCE_NOT_FOUND: -32002,
  /** Application codes, outside the JSON-RPC reserved range (-32768..-32000) as the 2026-07-28 allocation policy asks. */
  UNAUTHORIZED: -31001,
  DAEMON_UNAVAILABLE: -31002,
  BAD_ORIGIN: -31003,
} as const;

export function isModernVersion(v: unknown): boolean {
  return typeof v === "string" && (MODERN_VERSIONS as readonly string[]).includes(v);
}

export function isKnownVersion(v: unknown): boolean {
  return typeof v === "string" && ALL_VERSIONS.includes(v);
}

/** Structured content (and outputSchema) exists from 2025-06-18 on. Older clients get the JSON as text only. */
export function hasStructuredContent(version: string | undefined): boolean {
  if (!version) return true;
  return version >= "2025-06-18";
}

/** JSON-RPC batches exist only in 2025-03-26 (added there, removed in 2025-06-18). */
export function allowsBatch(version: string | undefined): boolean {
  return version === "2025-03-26";
}
