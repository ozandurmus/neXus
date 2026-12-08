import type { ScreenId } from "../src/ui-kit/types";

// Module tags of the e2e specs (module independence phase 2, step 2; PO decision D6, 2026-12-07). A ship runs the smoke tests,
// the tests tagged with a module its change touches and every test with no known tag; the nightly run is the full suite.
// The selection lives in tools/delivery/module_affinity.py (it builds the grep that playwright.config.ts reads from
// NEXUS_E2E_GREP); tools/tests/test_module_affinity.py pins these names to the module map and checks every literal in e2e/.
// Tags are plain labels: they change which tests a ship runs, never what a test does.
export type E2eTag =
  | "@smoke"
  | "@module-policy" | "@module-backup" | "@module-devices" | "@module-configuration" | "@module-compliance"
  | "@module-operations" | "@module-tools" | "@module-sanitizer" | "@module-reporting" | "@module-platform-shared";

/** The module(s) whose code a screen shows; a screen reading two pods carries both tags. */
export const SCREEN_TAGS: Record<ScreenId, readonly E2eTag[]> = {
  overview: ["@module-platform-shared"], reports: ["@module-reporting"], inventory: ["@module-devices"],
  configuration: ["@module-devices", "@module-configuration"], policy: ["@module-policy"], trace: ["@module-policy"],
  changes: ["@module-policy"], compliance: ["@module-compliance"], backups: ["@module-backup"],
  operations: ["@module-operations"], administration: ["@module-platform-shared", "@module-devices"],
  diagnostics: ["@module-operations"], rule_usage: ["@module-policy"], zone_matrix: ["@module-policy"],
  cutover: ["@module-policy"], packet_analysis: ["@module-tools"], sanitizer: ["@module-sanitizer"],
  support_bundles: ["@module-operations"],
};
// The smoke set: login (the machine session every test starts from) and navigation through the shell, plus one read screen
// per live pod -- service (overview), devices and configuration (inventory), policy, compliance, backup, the general worker
// (operations) and packet analysis. Only the first test of each of these screens in screens.spec.ts carries it.
export const SMOKE_SCREENS: readonly ScreenId[] = ["overview", "inventory", "policy", "compliance", "backups", "operations", "packet_analysis"];
/** The tag option of a screen's test: its module tags, plus the smoke tag for the first test of a smoke screen. */
export function screenTag(screen: ScreenId, smoke = false): { tag: E2eTag[] } {
  return { tag: [...(smoke && SMOKE_SCREENS.includes(screen) ? ["@smoke" as const] : []), ...SCREEN_TAGS[screen]] };
}
