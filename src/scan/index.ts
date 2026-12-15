// Scanner module (ARCHITEKTURA §6): manifests and lockfiles, version schemes, OSV range evaluation,
// config rules and system inventory. Read-only: never runs project code or package managers (Z6).

import type { Core, ScannerModule, VersionScheme } from "../core/contracts.ts";
import { logEvent } from "../core/db.ts";
import { isAffected } from "./affected.ts";
import { inventory, type InventoryOptions } from "./inventory.ts";
import { checkConfigOffThread, offThreadStatus, scanOffThread } from "./offthread.ts";
import { ruleInfos } from "./rules/index.ts";
import { verifyRoot } from "./scan.ts";
import { supportedFiles } from "./supported.ts";
import { schemeForEcosystem } from "./versions/index.ts";
import { resolveRoot } from "./walk.ts";

export function createScanner(core: Core): ScannerModule {
  const log = core.log.child("scan");
  let unavailableLogged = false;
  // U-22: no worker could be started, so this job runs on the main thread. Said once per daemon run, in the log and
  // the event list (the panel shows it); every job still tries a worker first.
  const hooks = {
    onUnavailable(reason: string, message: string) {
      log.warn("scan.worker_unavailable", { reason, message });
      if (unavailableLogged) return;
      unavailableLogged = true;
      try {
        logEvent(core.db, "scan", "scan.worker_unavailable", { reason }, { level: "warn", actor: "daemon" });
      } catch {
        // the log line above is enough when the database is not there
      }
    },
  };
  return {
    async scanPath(root, opts = {}) {
      // The root is resolved and checked here too, and its handle held for the whole scan (S-13): on Windows neither
      // the root nor a folder above it can be renamed until the scan ends, so the path the worker walks stays the
      // folder that was checked. Errors about the root come from here, before any worker starts.
      const pin = verifyRoot(await resolveRoot(root), { pin: true });
      try {
        const r = await scanOffThread(root, opts, hooks);
        log.debug("scan.finished", { components: r.components.length, hits: r.configHits.length, warnings: r.warnings.length, ms: r.durationMs, thread: offThreadStatus().last });
        return r;
      } finally {
        pin.close();
      }
    },
    checkConfig: (file, content, onError) => checkConfigOffThread(file, content, undefined, onError, hooks),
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
export { checkConfigFile, decodeText, dedupe, DEFAULT_SCAN_TIMEOUT_MS, mergeParsed, scanPath, verifyRoot } from "./scan.ts";
export { checkConfigOffThread, CHECK_TIMEOUT_MS, KILL_GRACE_MS, offThreadStatus, scanOffThread, setWorkerUrlForTest, workerUrl } from "./offthread.ts";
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
