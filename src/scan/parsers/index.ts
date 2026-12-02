// Registry of manifest and lockfile parsers.

import { basename, type ParserDef } from "./common.ts";
import { infraParsers } from "./infra.ts";
import { javaParsers } from "./java.ts";
import { npmParsers } from "./npm.ts";
import { otherParsers } from "./other.ts";
import { pythonParsers } from "./python.ts";
import { rustGoParsers } from "./rust-go.ts";

export type { ParseContext, ParseOutput, ParserDef } from "./common.ts";
export { IMAGE_ECOSYSTEM, RUNTIME_ECOSYSTEM, purlOf } from "./common.ts";

export const PARSERS: readonly ParserDef[] = [...npmParsers, ...pythonParsers, ...rustGoParsers, ...javaParsers, ...otherParsers, ...infraParsers];

/**
 * Parser for a file (relative path with forward slashes), or null. Names are matched in lower case on every system
 * (N-02 a): package managers open "package-lock.json" as "Package-Lock.json" on NTFS and APFS, and a repository
 * cloned on Linux may be used on Windows. Every ParserDef.match receives the lower-cased name and path.
 */
export function findParser(rel: string): ParserDef | null {
  const low = rel.toLowerCase();
  const b = basename(low);
  for (const p of PARSERS) if (p.match(b, low)) return p;
  return null;
}

export * from "./npm.ts";
export * from "./python.ts";
export * from "./rust-go.ts";
export * from "./java.ts";
export * from "./other.ts";
export * from "./infra.ts";
export { parseImageRef, deriveFromImage } from "./images.ts";
