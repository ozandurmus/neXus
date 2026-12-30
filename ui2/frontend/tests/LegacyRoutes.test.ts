import { afterEach, describe, expect, it } from "vitest";
import { screenFromSearch } from "../src/App";
import {
  LEGACY_ADMIN_TABS,
  changesHref,
  lookupInPolicyHref,
  rewriteLegacyRoute,
  rewriteToCanonicalUrl,
} from "../src/app-shell/legacyRoutes";
import { NAV_LEAVES, activeLeafId, activeRailItemId, resolveRouteOwner } from "../src/app-shell/navModel";
import { canonicalizeAppUrl } from "../src/app-shell/urlParams";
import {
  ROUTE_SCHEMA_V1,
  canonicalAdminHref,
  canonicalHomeHref,
  canonicalInventoryDevicesHref,
  canonicalInventoryEntryHref,
  canonicalOperationsEntryHref,
  canonicalPolicyEntryHref,
  canonicalRecoveryEntryHref,
  canonicalReportsHref,
  changesForDeviceHref,
  inventoryConfigChangesHref,
  inventoryDeviceHref,
  inventoryDeviceLogsHref,
  moduleEntryHref,
  operationsClusterReadinessHref,
  operationsJobsHref,
  policyForDeviceHref,
  recoveryBackupsHref,
  shellAdminHref,
  shellReportsHref,
  validateCanonicalDeepLink,
} from "../src/contracts/links";
import type { ProductModuleId } from "../src/contracts/modules";
import type { ScreenId } from "../src/contracts/screens";

/**
 * Permanent legacy route compatibility across every historical Overwatch address
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §2.1 U1-U6, §6.3, §9 row 6).
 */
const to = (search: string) => {
  const out = rewriteLegacyRoute(search);
  return out === null ? null : Object.fromEntries(new URLSearchParams(out));
};

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

describe("legacy route rewrites", () => {
  it("Path analysis is Trace in path mode", () => {
    expect(to("?screen=path_analysis")).toEqual({ screen: "trace", mode: "path" });
    expect(to("?preview=path_analysis")).toEqual({ preview: "trace", mode: "path" });
  });

  it("Policy > Lookup is Trace in lookup mode, its policy kept", () => {
    expect(to("?screen=policy&tab=lookup&policy_id=p1")).toEqual({ screen: "trace", mode: "lookup", policy_id: "p1" });
  });

  it("Offline analysis is Rule object usage in Whole policy mode, its parameters kept", () => {
    expect(to("?screen=offline_analysis")).toEqual({ screen: "rule_usage", mode: "policy" });
    expect(to("?screen=offline_analysis&policy_id=p1")).toEqual({ screen: "rule_usage", mode: "policy", policy_id: "p1" });
    expect(to("?screen=policy&tab=offline&policy_id=p1")).toEqual({ screen: "rule_usage", mode: "policy", policy_id: "p1" });
    expect(to("?screen=policy&tab=offline-analysis&policy_id=p1&display=wall")).toEqual({
      screen: "rule_usage",
      mode: "policy",
      policy_id: "p1",
      display: "wall",
    });
    expect(to("?preview=offline_analysis")).toEqual({ preview: "rule_usage", mode: "policy" });
    expect(to("?screen=offline_analysis&mode=rule")).toEqual({ screen: "rule_usage", mode: "rule" });
    for (const search of ["?screen=rule_usage", "?screen=rule_usage&mode=policy&policy_id=p1", "?screen=rule_usage&mode=rule"]) {
      expect(rewriteLegacyRoute(search)).toBeNull();
    }
  });

  it("Policy > Installation is the Rules & Containers tab", () => {
    expect(to("?screen=policy&tab=installation")).toEqual({ screen: "policy", tab: "rules" });
  });

  it("Policy > Changes is Changes and install > Policy rule revisions, its policy kept; Operations > Policy installation is the install view", () => {
    expect(to("?screen=policy&tab=changes&policy_id=p1")).toEqual({ screen: "changes", view: "policy", policy_id: "p1" });
    expect(to("?screen=operations&tab=policy-install")).toEqual({ screen: "changes", view: "install" });
    for (const search of ["?screen=changes&view=install", "?screen=changes&view=policy&policy_id=p1"]) expect(rewriteLegacyRoute(search)).toBeNull();
  });

  it("Operations > Change feed is Changes (timeline), its device filter kept; Operations > Diagnostics is Diagnostics", () => {
    expect(to("?screen=operations&tab=changes&device_id=d1")).toEqual({ screen: "changes", view: "feed", device_id: "d1" });
    expect(to("?screen=operations&tab=diagnostics")).toEqual({ screen: "diagnostics" });
  });

  it("Administration > Job Logs is Operations > Jobs, with or without a tab, its job kept", () => {
    expect(to("?screen=administration&tab=job-logs")).toEqual({ screen: "operations", tab: "jobs" });
    expect(to("?screen=administration&job=j1")).toEqual({ screen: "operations", tab: "jobs", job: "j1" });
  });

  it("every former Administration tab lands on its group with that section named", () => {
    for (const [slug, home] of Object.entries(LEGACY_ADMIN_TABS)) {
      expect(to(`?screen=administration&tab=${slug}`)).toEqual({
        screen: "administration",
        tab: home.group,
        section: home.section,
      });
    }
    expect(Object.keys(LEGACY_ADMIN_TABS)).toHaveLength(12);
  });

  it("Administration > Platform > System and Operations > Platform status are the Platform status page", () => {
    const home = { screen: "administration", tab: "platform-status" };
    expect(to("?screen=administration&tab=platform&section=system")).toEqual(home);
    expect(to("?screen=administration&tab=system")).toEqual(home);
    expect(to("?screen=operations&tab=platform-status")).toEqual(home);
    expect(to("?screen=operations&tab=health&focus=platform")).toEqual(home);
    expect(LEGACY_ADMIN_TABS.system).toBeUndefined();
  });

  it("Administration > Platform > Scheduled jobs and Operations > Scheduled jobs are the Scheduled jobs page", () => {
    const home = { screen: "administration", tab: "scheduled-jobs" };
    expect(to("?screen=administration&tab=platform&section=scheduled-jobs")).toEqual(home);
    expect(to("?screen=operations&tab=schedules")).toEqual(home);
  });

  it("keeps an old address's own parameters (including &from=), and a rewritten address is current", () => {
    expect(to("?screen=operations&tab=schedules&q=x&from=operations")).toEqual({
      screen: "administration",
      tab: "scheduled-jobs",
      q: "x",
      from: "operations",
    });
    for (const search of ["?screen=operations&tab=schedules", "?screen=operations&tab=platform-status", "?screen=administration&tab=system"]) {
      expect(rewriteLegacyRoute(rewriteLegacyRoute(search)!), search).toBeNull();
    }
  });

  it("leaves Notifications and logging and current addresses alone", () => {
    for (const search of [
      "",
      "?screen=overview",
      "?screen=trace&mode=lookup",
      "?screen=changes&view=policy",
      "?screen=administration&tab=registry&section=ssh-trust",
      "?screen=administration&tab=platform",
      "?screen=administration&tab=platform&section=notifications",
      "?screen=administration&tab=platform&section=system-logs",
      "?screen=administration&tab=scheduled-jobs",
      "?screen=administration&tab=platform-status",
      "?screen=operations&tab=jobs",
      "?screen=operations&tab=health",
      "?screen=policy&tab=objects",
      "?screen=inventory&tab=configuration",
    ]) {
      expect(rewriteLegacyRoute(search), search).toBeNull();
    }
    expect(to("?screen=administration&tab=system-logs")).toEqual({
      screen: "administration",
      tab: "platform",
      section: "system-logs",
    });
  });

  it("builds canonical Search in this policy and Changes view links", () => {
    expect(lookupInPolicyHref("a b")).toBe("/m/policy/trace?mode=lookup&policy_id=a%20b");
    expect(changesHref("feed")).toBe("/m/policy/changes?view=feed");
    expect(changesHref("policy")).toBe("/m/policy/changes?view=policy");
  });

  /**
   * Exhaustive legacy URL rewrite table (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §2.1, §6.3, §9 row 7):
   * tests every single legacy query-string address and legacy path address, verifying its exact canonical
   * Schema v1 href, screen, owner, leafId, railId, idempotence, and `validateCanonicalDeepLink` compliance.
   */
  const EXHAUSTIVE_LEGACY_REWRITE_TABLE: ReadonlyArray<
    readonly [string, string, ScreenId, ProductModuleId, string, string]
  > = [
    // Shell & Home & Reports
    ["/", "/home", "overview", "shell", "overview", "overview"],
    ["?screen=overview", "/home", "overview", "shell", "overview", "overview"],
    ["?screen=overview&wall=1", "/home?wall=1", "overview", "shell", "overview", "overview"],
    ["?screen=reports", "/reports", "reports", "shell", "reports", "reports"],
    ["?screen=reports&tab=tufin", "/reports?tab=tufin", "reports", "shell", "tufin-query", "reports"],
    ["?screen=reports&template=LIC-01&run=run-7", "/reports?template=LIC-01&run=run-7", "reports", "shell", "reports", "reports"],
    // Administration canonical groups & historical aliases
    ["?screen=administration", "/admin/registry", "administration", "shell", "admin-registry", "admin-registry"],
    ["?screen=administration&tab=registry", "/admin/registry", "administration", "shell", "admin-registry", "admin-registry"],
    ["?screen=administration&tab=registry&section=snmp-polling", "/admin/registry?section=snmp-polling", "administration", "shell", "admin-registry", "admin-registry"],
    ["?screen=administration&tab=scheduled-jobs", "/admin/collection", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=collection", "/admin/collection", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=collection&section=scheduled-jobs", "/admin/collection?section=scheduled-jobs", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=collection&section=event-trigger", "/admin/collection?section=event-trigger", "operations", "shell", "operations-event-trigger", "admin-collection"],
    ["?screen=operations&tab=event-trigger", "/admin/collection?section=event-trigger", "operations", "shell", "operations-event-trigger", "admin-collection"],
    ["?screen=operations&tab=schedules", "/admin/collection", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=operations&tab=platform-status", "/admin/platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=operations&tab=health&focus=platform", "/admin/platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=system", "/admin/platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=platform&section=system", "/admin/platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=platform&section=scheduled-jobs", "/admin/collection", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=access", "/admin/access", "administration", "shell", "admin-access", "admin-access"],
    ["?screen=administration&tab=platform", "/admin/platform", "administration", "shell", "admin-platform", "admin-platform"],
    ["?screen=administration&tab=platform-status", "/admin/platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=audit", "/admin/audit", "administration", "shell", "admin-audit", "admin-audit"],
    ["?screen=administration&tab=product", "/admin/product", "administration", "shell", "admin-product", "admin-product"],
    // Inventory (query & legacy paths)
    ["?screen=inventory", "/m/inventory/devices", "inventory", "inventory", "devices", "devices"],
    ["?screen=inventory&device_id=dev-1&tab=logs", "/m/inventory/devices?device_id=dev-1&tab=logs", "inventory", "inventory", "devices", "devices"],
    ["?screen=inventory&cluster_ref=CLS-ROMEO-01", "/m/inventory/devices?cluster_ref=CLS-ROMEO-01", "inventory", "inventory", "devices", "devices"],
    ["?screen=devices", "/m/inventory/devices", "inventory", "inventory", "devices", "devices"],
    ["?screen=devices&vendor=check_point", "/m/inventory/devices?vendor=check_point", "inventory", "inventory", "devices", "devices"],
    ["/devices/dev-opaque-9", "/m/inventory/devices/dev-opaque-9", "inventory", "inventory", "devices", "devices"],
    ["?screen=configuration", "/m/inventory/devices", "inventory", "inventory", "devices", "devices"],
    ["?screen=configuration&device_id=dev-1", "/m/inventory/devices?device_id=dev-1&tab=configuration", "inventory", "inventory", "devices", "devices"],
    ["?screen=inventory&view=lifecycle", "/m/inventory/lifecycle", "inventory", "inventory", "lifecycle", "lifecycle"],
    ["?screen=inventory&view=lifecycle&lifecycle_device=dev-1", "/m/inventory/lifecycle?lifecycle_device=dev-1", "inventory", "inventory", "lifecycle", "lifecycle"],
    ["?screen=inventory&view=labels", "/m/inventory/labels", "inventory", "inventory", "labels", "labels"],
    ["?screen=compliance", "/m/inventory/compliance", "compliance", "inventory", "compliance", "compliance"],
    ["/compliance", "/m/inventory/compliance", "compliance", "inventory", "compliance", "compliance"],
    // Policy Manager
    ["?screen=policy", "/m/policy/rules", "policy", "policy", "policy", "policy"],
    ["?screen=policy&tab=changes", "/m/policy/changes?view=policy", "changes", "policy", "changes", "changes"],
    ["?screen=policy&policy_id=pol-1&tab=changes", "/m/policy/changes?policy_id=pol-1&view=policy", "changes", "policy", "changes", "changes"],
    ["/m/policy/rules?tab=changes", "/m/policy/changes?view=policy", "changes", "policy", "changes", "changes"],
    ["/m/policy/rules?policy_id=pol-1&tab=changes", "/m/policy/changes?policy_id=pol-1&view=policy", "changes", "policy", "changes", "changes"],
    ["?screen=policy&tab=lookup", "/m/policy/trace?mode=lookup", "trace", "policy", "trace", "trace"],
    ["?screen=policy&tab=lookup&policy_id=pol-1", "/m/policy/trace?policy_id=pol-1&mode=lookup", "trace", "policy", "trace", "trace"],
    ["?screen=policy&tab=offline", "/m/policy/rule-usage?mode=policy", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=policy&tab=offline-analysis", "/m/policy/rule-usage?mode=policy", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=policy&tab=installation", "/m/policy/rules?tab=rules", "policy", "policy", "policy", "policy"],
    ["?screen=trace", "/m/policy/trace", "trace", "policy", "trace", "trace"],
    ["?screen=path_analysis", "/m/policy/trace?mode=path", "trace", "policy", "trace", "trace"],
    ["?screen=changes", "/m/policy/changes", "changes", "policy", "changes", "changes"],
    ["?screen=changes&view=policy", "/m/policy/changes?view=policy", "changes", "policy", "changes", "changes"],
    ["?screen=operations&tab=changes", "/m/policy/changes?view=feed", "changes", "policy", "changes", "changes"],
    ["?screen=operations&tab=changes&device_id=dev-1", "/m/policy/changes?device_id=dev-1&view=feed", "changes", "policy", "changes", "changes"],
    ["?screen=operations&tab=policy-install", "/m/policy/changes?view=install", "changes", "policy", "operations-policy-install", "changes"],
    ["?screen=changes&view=install", "/m/policy/changes?view=install", "changes", "policy", "operations-policy-install", "changes"],
    ["/m/policy/changes?view=install", "/m/policy/changes?view=install", "changes", "policy", "operations-policy-install", "changes"],
    ["?screen=rule_usage", "/m/policy/rule-usage", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=rule_activity", "/m/policy/rule-activity", "rule_activity", "policy", "rule-activity", "rule-activity"],
    ["?screen=offline_analysis", "/m/policy/rule-usage?mode=policy", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=zone_matrix", "/m/policy/zone-matrix", "zone_matrix", "policy", "zone-matrix", "zone-matrix"],
    ["?screen=cutover", "/m/policy/cutover", "cutover", "policy", "cutover", "cutover"],
    // Rule changes (Operations rail, canonical under /m/change)
    ["?screen=rule_changes", "/m/change/rule-jobs", "rule_changes", "operations", "rule-changes", "operations-rule-changes"],
    // Recovery
    ["?screen=backups", "/m/recovery/fleet", "backups", "recovery", "backups", "recovery-fleet"],
    ["/backups", "/m/recovery/fleet", "backups", "recovery", "backups", "recovery-fleet"],
    ["?screen=backups&section=deviations", "/m/recovery/deviations", "backups", "recovery", "backups", "recovery-deviations"],
    ["?screen=backups&section=retention", "/m/recovery/retention", "backups", "recovery", "backups", "recovery-retention"],
    ["?screen=backups&section=jobs", "/m/recovery/jobs", "backups", "recovery", "backups", "recovery-jobs"],
    // Operations
    ["?screen=operations", "/m/operations/ha", "operations", "operations", "operations-ha", "operations-ha"],
    ["?screen=operations&tab=ha", "/m/operations/ha", "operations", "operations", "operations-ha", "operations-ha"],
    ["?screen=operations&tab=jobs", "/m/operations/jobs", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=queue", "/m/operations/jobs?tab=queue", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=history", "/m/operations/jobs?tab=history", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?job=job-42", "/m/operations/jobs?job=job-42", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=administration&job=job-42", "/m/operations/jobs?job=job-42", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=administration&tab=job-logs", "/m/operations/jobs", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=health", "/m/operations/health", "operations", "operations", "operations-health", "operations-health"],
    ["?screen=operations&tab=routes", "/m/operations/automation?tab=routes", "operations", "operations", "operations-routes", "operations-automation"],
    ["?screen=operations&tab=script-execution", "/m/operations/automation?tab=scripts", "operations", "operations", "operations-script-execution", "operations-automation"],
    ["?screen=operations&tab=diagnostics", "/m/operations/diagnostics", "diagnostics", "operations", "diagnostics", "operations-diagnostics"],
    ["?screen=diagnostics", "/m/operations/diagnostics", "diagnostics", "operations", "diagnostics", "operations-diagnostics"],
    ["?screen=support_bundles", "/m/operations/diagnostics?tab=support-bundles", "support_bundles", "operations", "support-bundles", "operations-diagnostics"],
    ["?screen=packet_analysis", "/m/operations/forensics", "packet_analysis", "operations", "packet-analysis", "operations-forensics"],
    ["?screen=sanitizer", "/m/operations/forensics?tab=sanitizer", "sanitizer", "operations", "sanitizer", "operations-forensics"],
    ["?screen=administration&tab=platform&section=log-fleet-findings", "/m/operations/health?tab=log-fleet-findings", "operations", "operations", "operations-health", "operations-health"],
    ["?screen=administration&tab=platform&section=log-rare-events", "/m/operations/health?tab=log-rare-events", "operations", "operations", "operations-health", "operations-health"],
    // All 12 former Administration single-panel tabs
    ...Object.entries(LEGACY_ADMIN_TABS).map(
      ([slug, home]): [string, string, ScreenId, ProductModuleId, string, string] => {
        const canonicalGroup = home.group === "scheduled-jobs" ? "collection" : home.group;
        return [
          `?screen=administration&tab=${slug}`,
          `/admin/${canonicalGroup}?section=${home.section}`,
          "administration",
          "shell",
          `admin-${home.group}`,
          `admin-${canonicalGroup}`,
        ];
      },
    ),
  ];

  it.each(EXHAUSTIVE_LEGACY_REWRITE_TABLE)(
    "rewrites legacy URL %s -> %s (screen=%s, owner=%s, leaf=%s, rail=%s)",
    (rawUrl, expectedCanonicalHref, expectedScreen, expectedOwner, expectedLeaf, expectedRail) => {
      const parsed = new URL(rawUrl, "http://overwatch.local/");
      window.history.replaceState(null, "", `${parsed.pathname}${parsed.search}${parsed.hash}`);
      const canonical = canonicalizeAppUrl(rawUrl);
      expect(`${canonical.pathname}${canonical.search}${canonical.hash}`).toBe(expectedCanonicalHref);

      const { screen } = screenFromSearch(parsed.search, parsed.pathname);
      expect(screen).toBe(expectedScreen);
      expect(`${window.location.pathname}${window.location.search}`).toBe(expectedCanonicalHref);

      expect(resolveRouteOwner(screen, window.location.search, window.location.pathname)).toBe(expectedOwner);
      expect(activeLeafId(screen, window.location.search, window.location.pathname)).toBe(expectedLeaf);
      expect(
        activeRailItemId(
          screen,
          window.location.search,
          { canViewEngineeringSurfaces: true },
          window.location.pathname,
        ),
      ).toBe(expectedRail);

      // Idempotence: rewriting the canonical output a second time yields rewritten=false and the exact same href.
      const secondPass = rewriteToCanonicalUrl(canonical.pathname, canonical.search, canonical.hash);
      expect(secondPass.rewritten).toBe(false);
      expect(secondPass.href).toBe(expectedCanonicalHref);

      // Schema v1 validation on the rewritten canonical URL.
      const validation = validateCanonicalDeepLink(expectedCanonicalHref);
      expect(validation.valid, `${expectedCanonicalHref}: ${validation.errors.join(", ")}`).toBe(true);
      expect(validation.owner).toBe(expectedOwner);
    },
  );

  it("covers 100% of ROUTE_SCHEMA_V1.legacyAddresses and NAV_LEAVES.legacyHref in the rewrite table", () => {
    const testedInputs = new Set(EXHAUSTIVE_LEGACY_REWRITE_TABLE.map(([raw]) => raw));
    for (const entry of ROUTE_SCHEMA_V1) {
      for (const legacyAddr of entry.legacyAddresses) {
        const sample = legacyAddr === "/devices/:id" ? "/devices/dev-opaque-9" : legacyAddr.replace(":id", "job-42");
        expect(testedInputs.has(sample), `missing ROUTE_SCHEMA_V1 legacyAddress "${legacyAddr}" (sample "${sample}")`).toBe(true);
      }
    }
    for (const leaf of NAV_LEAVES) {
      expect(testedInputs.has(leaf.legacyHref), `missing NAV_LEAVES legacyHref "${leaf.legacyHref}"`).toBe(true);
    }
  });

  it("preserves fragments (#tuple=...), &from=, and &correlation_id= while stripping untrusted query target_ref across rewrites (§6.1-§6.2)", () => {
    const uuid = "11111111-2222-4333-8444-555555555555";
    const resolved = rewriteToCanonicalUrl(
      "/",
      `?screen=path_analysis&from=cutover_invalid&target_ref=forged-device&correlation_id=${uuid}`,
      "#tuple=192.0.2.10,198.51.100.20,tcp,443",
    );
    expect(resolved.pathname).toBe("/m/policy/trace");
    expect(resolved.hash).toBe("#tuple=192.0.2.10,198.51.100.20,tcp,443");
    expect(new URLSearchParams(resolved.search).has("target_ref")).toBe(false);
    expect(new URLSearchParams(resolved.search).get("correlation_id")).toBe(uuid);

    // Even on an already-canonical path, an injected `target_ref` query parameter is stripped fail-closed.
    const canonicalWithTargetRef = rewriteToCanonicalUrl(
      "/m/policy/rules",
      `?device_id=dev-1&from=recovery&target_ref=forged-target&correlation_id=${uuid}`,
      "",
    );
    expect(canonicalWithTargetRef.rewritten).toBe(true);
    expect(canonicalWithTargetRef.href).toBe(
      `/m/policy/rules?device_id=dev-1&from=recovery&correlation_id=${uuid}`,
    );
    expect(validateCanonicalDeepLink(canonicalWithTargetRef.href).valid).toBe(true);
  });

  it("validates every canonical Schema v1 builder output and refuses raw IP literals or forbidden target_ref params (§6.1)", () => {
    const uuid = "22222222-3333-4444-8555-666666666666";
    const validLinks = [
      canonicalHomeHref({ from: "inventory", correlationId: uuid }),
      canonicalReportsHref({ template: "LIC-01", run: "run-1", assessmentId: "assm-1" }, { from: "policy" }),
      canonicalAdminHref("registry", "credentials", { from: "recovery" }),
      canonicalAdminHref("collection", "event-trigger"),
      canonicalInventoryDevicesHref("dev-opaque-1", { from: "policy" }),
      canonicalInventoryEntryHref("lifecycle"),
      canonicalInventoryEntryHref("compliance"),
      canonicalPolicyEntryHref("rules"),
      canonicalPolicyEntryHref("trace"),
      canonicalPolicyEntryHref("changes"),
      canonicalPolicyEntryHref("rule-usage"),
      canonicalPolicyEntryHref("rule-activity"),
      canonicalPolicyEntryHref("zone-matrix"),
      canonicalPolicyEntryHref("cutover"),
      canonicalOperationsEntryHref("ha"),
      canonicalOperationsEntryHref("jobs"),
      canonicalOperationsEntryHref("health"),
      canonicalOperationsEntryHref("automation"),
      canonicalOperationsEntryHref("diagnostics"),
      canonicalOperationsEntryHref("forensics"),
      canonicalRecoveryEntryHref("fleet"),
      canonicalRecoveryEntryHref("deviations"),
      canonicalRecoveryEntryHref("retention"),
      canonicalRecoveryEntryHref("jobs"),
      moduleEntryHref("inventory"),
      moduleEntryHref("policy"),
      moduleEntryHref("operations"),
      moduleEntryHref("recovery"),
      moduleEntryHref("shell"),
      inventoryDeviceHref("dev-opaque-1", { tab: "logs", handoff: { from: "operations" } }),
      inventoryConfigChangesHref("dev-opaque-1", { from: "recovery" }),
      inventoryDeviceLogsHref("dev-opaque-1", { logDay: "2026-12-07", handoff: { from: "operations" } }),
      policyForDeviceHref("dev-opaque-1", { standard: true, handoff: { from: "inventory" } }),
      changesForDeviceHref("dev-opaque-1", { standard: true, handoff: { from: "operations" } }),
      operationsClusterReadinessHref("CLS-ROMEO-01", { from: "inventory" }),
      operationsJobsHref({ jobId: "job-1", jobType: "backup", scriptId: "scr-1" }, { from: "recovery" }),
      recoveryBackupsHref({ deviceId: "dev-opaque-1", clusterRef: "CLS-ROMEO-01" }, { from: "inventory" }),
      shellReportsHref({ template: "ACI-01", run: "run-9", assessmentId: "assm-9" }),
      shellAdminHref({ tab: "ssh-trust" }),
    ];

    for (const href of validLinks) {
      const check = validateCanonicalDeepLink(href);
      expect(check.valid, `${href}: ${check.errors.join(", ")}`).toBe(true);
    }

    // §6.1 Opaque Identifier Law: raw IPv4 / IPv6 literals are refused by builders and validator
    expect(() => inventoryDeviceHref("192.0.2.10")).toThrow(/Invalid opaque identifier/);
    expect(() => policyForDeviceHref("2001:db8::1")).toThrow(/Invalid opaque identifier/);
    expect(() => canonicalInventoryDevicesHref("198.51.100.4/24")).toThrow(/Invalid opaque identifier/);
    expect(() => recoveryBackupsHref({ deviceId: "192.0.2.44" })).toThrow(/Invalid opaque identifier/);

    expect(validateCanonicalDeepLink("/m/inventory/devices/192.0.2.10").valid).toBe(false);
    expect(validateCanonicalDeepLink("/m/policy/rules?device_id=192.0.2.10").valid).toBe(false);
    expect(validateCanonicalDeepLink("/m/policy/rules?device_id=dev-1&target_ref=dev-1").valid).toBe(false);
    expect(validateCanonicalDeepLink("/m/policy/rules?hostname=FW-TANGO-04").valid).toBe(false);
    expect(validateCanonicalDeepLink("/m/policy/rules?management_ip=192.0.2.10").valid).toBe(false);
  });
});
