// Scanner module (ARCHITEKTURA §6): manifests and lockfiles, version schemes, OSV range evaluation,
// config rules and system inventory. Read-only: never runs project code or package managers (Z6).

import type { Core, ScannerModule, VersionScheme } from "../core/contracts.ts";
import { isAffected } from "./affected.ts";
import { inventory, type InventoryOptions } from "./inventory.ts";
import { ruleInfos } from "./rules/index.ts";
import { checkConfigFile, scanPath } from "./scan.ts";
import { supportedFiles } from "./supported.ts";
import { schemeForEcosystem } from "./versions/index.ts";

export function createScanner(core: Core): ScannerModule {
  const log = core.log.child("scan");
  return {
    async scanPath(root, opts = {}) {
      const r = await scanPath(root, opts);
      log.debug("scan.finished", { components: r.components.length, hits: r.configHits.length, warnings: r.warnings.length, ms: r.durationMs });
      return r;
    },
    checkConfig: (file, content, onError) => checkConfigFile(file, content, undefined, onError),
    rules: () => ruleInfos(),
    async inventory(opts: InventoryOptions = {}) {
      // N-05: inventory programs run in a folder under Czujka's own run folder (user-only), never in the system temp
      const r = await inventory({ ...opts, neutralDirBase: opts.neutralDirBase ?? core.paths.run });
      log.debug("inventory.finished", { items: r.items.length, warnings: r.warnings.length, ms: r.durationMs });
      return r;
    },
    scheme: (ecosystem: string): VersionScheme => schemeForEcosystem(ecosystem),
    isAffected,
    supported: () => supportedFiles(),
  };
}

// pure functions for other modules and tests
export { isAffected, rangeLowerBound } from "./affected.ts";
export { inventory, neutralEnv, parseOsRelease, parseRegValues, TOOLCHAIN_FILES, toolchainOverrides, type InventoryOptions } from "./inventory.ts";
export { checkConfigFile, decodeText, dedupe, DEFAULT_SCAN_TIMEOUT_MS, mergeParsed, scanPath } from "./scan.ts";
export { INCOMPLETE_WARNING_CODES, isIncomplete } from "./incomplete.ts";
export { DEPENDENCY_FILE_TABLE, isKnownDependencyFile, KNOWN_DEPENDENCY_FILES, unreadDependencyFile, type DependencyFileInfo } from "./known.ts";
export { supportedFiles } from "./supported.ts";
export { ALWAYS_SKIP_DIRS, PROBE_LEVELS, PROBE_MAX_ENTRIES, resolveRoot, SKIP_DIRS, YIELD_EVERY_MS } from "./walk.ts";
export { compileGlob, GLOB_LIMITS, isIgnored, parseGitignore, wildmatch } from "./glob.ts";
export { ruleInfos, runRules, wantsFile } from "./rules/index.ts";
export * from "./versions/index.ts";
export { findParser, PARSERS, IMAGE_ECOSYSTEM, RUNTIME_ECOSYSTEM, purlOf } from "./parsers/index.ts";
export { parseJsonc, FormatError } from "./formats/jsonc.ts";
export { parseYaml, parseYamlAll } from "./formats/yaml.ts";
export { parseToml } from "./formats/toml.ts";
export { parseXml } from "./formats/xml.ts";
