import { defineConfig } from "@playwright/test";
import { fullMode } from "./e2e/latency";
import { baseURL, frontendRoot, statePath } from "./e2e/settings.mjs";

// Avoid automatic DOM dumps on a privacy failure. Traces also contain session cookies and API bodies.

// In-cluster the root filesystem is read-only: the runner points NEXUS_E2E_OUTPUT_DIR at a writable tmpfs subdirectory
// (Playwright removes and recreates outputDir, so it must not be a mount point).
const outputRoot = process.env.NEXUS_E2E_OUTPUT_DIR ?? frontendRoot;

// A ship narrows the quick set by module tag (module independence phase 2, step 2): NEXUS_E2E_GREP is a regular expression built by
// tools/delivery/module_affinity.py (smoke tests, untagged tests and the tests of the touched modules). It never widens the
// set, and the full suite ignores it, so the nightly run stays whole. An invalid expression throws here and fails the run.
function selectionGrep(): RegExp | undefined {
  const source = process.env.NEXUS_E2E_GREP;
  return source && !fullMode() ? new RegExp(source) : undefined;
}

export default defineConfig({
  testDir: "./e2e",
  testMatch: fullMode() ? "**/*.spec.ts" : ["**/screens.spec.ts", "**/key-views.spec.ts"],
  grep: selectionGrep(),
  // Offline synthetic proofs, each run with its own local config (chassis, log findings).
  testIgnore: ["**/chassis-failover.spec.ts", "**/log-findings.spec.ts"],
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 30_000 },
  outputDir: `${outputRoot}/e2e-results`,
  reporter: process.env.NEXUS_E2E_MACHINE_TOKEN ? [["list"]] : [["list"], ["html", { outputFolder: `${outputRoot}/e2e-report`, open: "never" }]],
  use: {
    baseURL: baseURL(),
    storageState: statePath(),
    channel: process.env.NEXUS_E2E_MACHINE_TOKEN ? undefined : "chrome",
    serviceWorkers: "block",
    acceptDownloads: false,
    actionTimeout: 30_000,
    navigationTimeout: 45_000,
    screenshot: "off",
    trace: "off",
    video: "off",
  },
});
