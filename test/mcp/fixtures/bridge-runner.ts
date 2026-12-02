// Runs the stdio bridge as `czujka mcp` would, for the subprocess test. Logs go to stderr only.

import { createLogger } from "../../../src/core/log.ts";
import { runStdioBridge } from "../../../src/mcp/stdio.ts";
import { verifyDaemon } from "../../../src/platform/daemon-info.ts";

const log = createLogger({ stderr: true, level: "warn" }, "bridge");
try {
  const url = process.env.CZUJKA_TEST_URL ?? "";
  const token = process.env.CZUJKA_TEST_TOKEN ?? "";
  // CZUJKA_TEST_VERIFY=1: proof check like `czujka mcp` (S-05).
  const verify = process.env.CZUJKA_TEST_VERIFY === "1" ? () => verifyDaemon(Number(new URL(url).port), token) : undefined;
  await runStdioBridge({ url, token, log, verify });
  process.exit(0);
} catch (e) {
  process.stderr.write(`bridge refused: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(3);
}
