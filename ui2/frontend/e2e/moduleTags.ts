import type { ScreenId } from "../src/contracts/screens";

// Module tags of the e2e specs (module independence phase 2, step 2; PO decision D6, 2026-12-07;
// OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 8.4). A ship runs the smoke tests, the tests tagged with a module its
// change touches and every test with no known tag; the nightly run is the full suite.
// The selection lives in tools/delivery/module_affinity.py (it builds the grep that playwright.config.ts reads from
// NEXUS_E2E_GREP); tools/tests/test_module_affinity.py pins the @module-* names to the module map and checks every literal in e2e/.
// Product-module tags (@mod-inventory, @mod-policy, @mod-operations, @mod-recovery, @shell) enable product-module Playwright runs.
export type ProductModuleE2eTag =
  | "@mod-inventory"
  | "@mod-policy"
  | "@mod-operations"
  | "@mod-recovery"
  | "@shell";

export type E2eTag =
  | "@smoke"
  | ProductModuleE2eTag
  | "@module-policy" | "@module-backup" | "@module-devices" | "@module-configuration" | "@module-compliance"
  | "@module-operations" | "@module-tools" | "@module-sanitizer" | "@module-reporting" | "@module-change" | "@module-platform-shared";

/** The module(s) whose code a screen shows; carries both backend code-module tags and product-module tags (§8.4). */
export const SCREEN_TAGS: Record<ScreenId, readonly E2eTag[]> = {
  overview: ["@shell", "@module-platform-shared"],
  reports: ["@shell", "@module-reporting"],
  administration: ["@shell", "@module-platform-shared", "@module-devices"],
  inventory: ["@mod-inventory", "@module-devices"],
  configuration: ["@mod-inventory", "@module-devices", "@module-configuration"],
  compliance: ["@mod-inventory", "@module-compliance"],
  policy: ["@mod-policy", "@module-policy"],
  trace: ["@mod-policy", "@module-policy"],
  changes: ["@mod-policy", "@module-policy"],
  rule_usage: ["@mod-policy", "@module-policy"],
  rule_activity: ["@mod-policy", "@module-policy"],
  zone_matrix: ["@mod-policy", "@module-policy"],
  cutover: ["@mod-policy", "@module-policy"],
  backups: ["@mod-recovery", "@module-backup"],
  operations: ["@mod-operations", "@module-operations"],
  diagnostics: ["@mod-operations", "@module-operations"],
  support_bundles: ["@mod-operations", "@module-operations"],
  packet_analysis: ["@mod-operations", "@module-tools"],
  sanitizer: ["@mod-operations", "@module-sanitizer"],
  rule_changes: ["@mod-operations", "@module-change"],
};
// The smoke set: login (the machine session every test starts from) and navigation through the shell, plus one read screen
// per live pod -- service (overview), devices and configuration (inventory), policy, compliance, backup, the general worker
// (operations) and packet analysis. Only the first test of each of these screens in screens.spec.ts carries it.
export const SMOKE_SCREENS: readonly ScreenId[] = ["overview", "inventory", "policy", "compliance", "backups", "operations", "packet_analysis"];
/** The tag option of a screen's test: its module tags, plus the smoke tag for the first test of a smoke screen. */
export function screenTag(screen: ScreenId, smoke = false): { tag: E2eTag[] } {
  return { tag: [...(smoke && SMOKE_SCREENS.includes(screen) ? ["@smoke" as const] : []), ...SCREEN_TAGS[screen]] };
}
