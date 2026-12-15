// Builds single-file binaries with `bun build --compile`.
//   bun scripts/build.ts                       all targets
//   bun scripts/build.ts --target bun-windows-x64
// The scan worker (src/scan/worker.ts) is a second entry point of the same compile (U-22).
// Embedded at compile time through imports: panel files (scripts/embed-ui.ts output), package.json (self-check
// deps.own), icons and the Windows tray/toast scripts (src/platform/app-files.ts, notify.ts).
// Output: dist/czujka-<os>-<arch>[.exe] and dist/SHA256SUMS.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import pkg from "../package.json" with { type: "json" };

const ROOT = dirname(import.meta.dir);
const DIST = join(ROOT, "dist");
const TARGETS = ["bun-windows-x64", "bun-linux-x64", "bun-linux-arm64", "bun-darwin-x64", "bun-darwin-arm64"] as const;
type Target = (typeof TARGETS)[number];
/** Entry point of the scan worker, bundled next to src/cli/main.ts (see main()). */
const WORKER_ENTRY = "src/scan/worker.ts";

function outName(t: Target): string {
  const [, os, arch] = t.split("-") as [string, string, string];
  return `czujka-${os}-${arch}${os === "windows" ? ".exe" : ""}`;
}

function run(cmd: string[], label: string): void {
  const r = Bun.spawnSync(cmd, { cwd: ROOT, stdout: "inherit", stderr: "inherit" });
  if (r.exitCode !== 0) {
    console.error(`[build] ${label} failed (exit ${r.exitCode})`);
    process.exit(r.exitCode ?? 1);
  }
}

function parseTargets(argv: string[]): Target[] {
  const i = argv.indexOf("--target");
  const eq = argv.find((a) => a.startsWith("--target="));
  const want = eq ? eq.slice(9) : i >= 0 ? argv[i + 1] : null;
  if (!want) return [...TARGETS];
  if (!(TARGETS as readonly string[]).includes(want)) {
    console.error(`[build] unknown target ${want}. Known: ${TARGETS.join(", ")}`);
    process.exit(2);
  }
  return [want as Target];
}

function main(): void {
  const targets = parseTargets(process.argv.slice(2));
  if (Object.keys((pkg as { dependencies?: Record<string, string> }).dependencies ?? {}).length) {
    console.error("[build] package.json has runtime dependencies; Czujka must have none (Z3).");
    process.exit(1);
  }
  // 1. Panel files into the source tree (written by the panel module's own script).
  const embedUi = join(ROOT, "scripts", "embed-ui.ts");
  if (existsSync(embedUi)) run([process.execPath, embedUi], "embed-ui");
  else console.warn("[build] scripts/embed-ui.ts missing: the panel is not embedded in this build.");
  // 2. Icons (committed; regenerated only when missing).
  if (!existsSync(join(ROOT, "assets", "icon", "icon.ico"))) run([process.execPath, join(ROOT, "scripts", "make-icons.ts")], "make-icons");

  mkdirSync(DIST, { recursive: true });
  for (const t of targets) {
    const out = join(DIST, outName(t));
    // src/scan/worker.ts is a second entry point: the scan worker (U-22) is embedded at scan/worker.ts inside the
    // executable, where src/scan/offthread.ts workerUrl() looks for it. Without it every scan would run on the main
    // thread (event scan.worker_unavailable).
    const cmd = [process.execPath, "build", "src/cli/main.ts", WORKER_ENTRY, "--compile", "--minify", "--sourcemap=none", `--target=${t}`, `--outfile=${out}`];
    // Windows resource metadata can only be written by a Windows host.
    if (t === "bun-windows-x64" && process.platform === "win32") {
      cmd.push(
        `--windows-icon=${join(ROOT, "assets", "icon", "icon.ico")}`,
        "--windows-title=Czujka",
        "--windows-publisher=HEXART Sp. z o.o.",
        // Windows version resources are numeric only: 0.0.1.0 for the displayed 0.0.1a.
        "--windows-version=0.0.1.0",
        "--windows-description=Czujka: local vulnerability sentinel",
        "--windows-copyright=HEXART Sp. z o.o., MIT",
      );
    }
    console.error(`[build] ${t} -> ${out}`);
    run(cmd, t);
  }

  // 3. Checksums of everything in dist/ (all targets built so far, not only this run).
  const lines = readdirSync(DIST)
    .filter((n) => n.startsWith("czujka-"))
    .sort()
    .map((n) => `${createHash("sha256").update(readFileSync(join(DIST, n))).digest("hex")}  ${n}`);
  writeFileSync(join(DIST, "SHA256SUMS"), lines.join("\n") + "\n");
  console.error(`[build] dist/SHA256SUMS: ${lines.length} files`);
}

main();
