import { afterEach, describe, expect, it } from "vitest";
import { screenFromSearch } from "../src/App";
import { LEGACY_ADMIN_TABS, lookupInPolicyHref, rewriteLegacyRoute } from "../src/app-shell/legacyRoutes";
import { activeLeafId, activeRailItemId, resolveRouteOwner } from "../src/app-shell/navModel";
import { canonicalizeAppUrl } from "../src/app-shell/urlParams";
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

  it("builds the Search in this policy link", () => {
    expect(lookupInPolicyHref("a b")).toBe("?screen=trace&mode=lookup&policy_id=a%20b");
  });

  it.each<[string, ScreenId, ProductModuleId, string, string]>([
    // Shell
    ["?screen=overview", "overview", "shell", "overview", "overview"],
    ["?screen=reports", "reports", "shell", "reports", "reports"],
    ["?screen=administration", "administration", "shell", "admin-registry", "admin-registry"],
    ["?screen=administration&tab=registry", "administration", "shell", "admin-registry", "admin-registry"],
    ["?screen=administration&tab=scheduled-jobs", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=collection&section=scheduled-jobs", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=collection&section=event-trigger", "operations", "shell", "operations-event-trigger", "admin-collection"],
    ["?screen=operations&tab=event-trigger", "operations", "shell", "operations-event-trigger", "admin-collection"],
    ["?screen=operations&tab=schedules", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=operations&tab=platform-status", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=operations&tab=health&focus=platform", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=system", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=platform&section=system", "administration", "shell", "admin-platform-status", "admin-platform-status"],
    ["?screen=administration&tab=platform&section=scheduled-jobs", "administration", "shell", "admin-scheduled-jobs", "admin-collection"],
    ["?screen=administration&tab=access", "administration", "shell", "admin-access", "admin-access"],
    ["?screen=administration&tab=platform", "administration", "shell", "admin-platform", "admin-platform"],
    ["?screen=administration&tab=audit", "administration", "shell", "admin-audit", "admin-audit"],
    ["?screen=administration&tab=product", "administration", "shell", "admin-product", "admin-product"],
    // Inventory
    ["?screen=inventory", "inventory", "inventory", "devices", "devices"],
    ["?screen=devices&vendor=check_point", "inventory", "inventory", "devices", "devices"],
    ["?screen=configuration", "inventory", "inventory", "devices", "devices"],
    ["?screen=configuration&device_id=dev-1", "inventory", "inventory", "devices", "devices"],
    ["?screen=inventory&view=lifecycle", "inventory", "inventory", "lifecycle", "lifecycle"],
    ["?screen=compliance", "compliance", "inventory", "compliance", "compliance"],
    // Policy Manager
    ["?screen=policy", "policy", "policy", "policy", "policy"],
    ["?screen=policy&tab=changes", "policy", "policy", "policy", "policy"],
    ["?screen=policy&tab=lookup&policy_id=pol-1", "trace", "policy", "trace", "trace"],
    ["?screen=policy&tab=offline", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=policy&tab=offline-analysis", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=policy&tab=installation", "policy", "policy", "policy", "policy"],
    ["?screen=trace", "trace", "policy", "trace", "trace"],
    ["?screen=path_analysis", "trace", "policy", "trace", "trace"],
    ["?screen=changes", "changes", "policy", "changes", "changes"],
    ["?screen=operations&tab=policy-install", "operations", "policy", "operations-policy-install", "changes"],
    ["?screen=rule_usage", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=offline_analysis", "rule_usage", "policy", "rule-usage", "rule-usage"],
    ["?screen=zone_matrix", "zone_matrix", "policy", "zone-matrix", "zone-matrix"],
    ["?screen=cutover", "cutover", "policy", "cutover", "cutover"],
    // Recovery
    ["?screen=backups", "backups", "recovery", "backups", "recovery-fleet"],
    ["?screen=backups&section=deviations", "backups", "recovery", "backups", "recovery-deviations"],
    ["?screen=backups&section=retention", "backups", "recovery", "backups", "recovery-retention"],
    ["?screen=backups&section=jobs", "backups", "recovery", "backups", "recovery-jobs"],
    // Operations
    ["?screen=operations", "operations", "operations", "operations-ha", "operations-ha"],
    ["?screen=operations&tab=ha", "operations", "operations", "operations-ha", "operations-ha"],
    ["?screen=operations&tab=jobs", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=queue", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=history", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?job=job-42", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=administration&job=job-42", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=administration&tab=job-logs", "operations", "operations", "operations-jobs", "operations-jobs"],
    ["?screen=operations&tab=health", "operations", "operations", "operations-health", "operations-health"],
    ["?screen=operations&tab=routes", "operations", "operations", "operations-routes", "operations-automation"],
    ["?screen=operations&tab=script-execution", "operations", "operations", "operations-script-execution", "operations-automation"],
    ["?screen=operations&tab=changes&device_id=dev-1", "changes", "policy", "changes", "changes"],
    ["?screen=operations&tab=diagnostics", "diagnostics", "operations", "diagnostics", "operations-diagnostics"],
    ["?screen=diagnostics", "diagnostics", "operations", "diagnostics", "operations-diagnostics"],
    ["?screen=support_bundles", "support_bundles", "operations", "support-bundles", "operations-diagnostics"],
    ["?screen=packet_analysis", "packet_analysis", "operations", "packet-analysis", "operations-forensics"],
    ["?screen=sanitizer", "sanitizer", "operations", "sanitizer", "operations-forensics"],
    ["?screen=administration&tab=platform&section=log-fleet-findings", "administration", "operations", "admin-platform", "admin-platform"],
    ["?screen=administration&tab=platform&section=log-rare-events", "administration", "operations", "admin-platform", "admin-platform"],
    ...Object.entries(LEGACY_ADMIN_TABS).map(
      ([slug, home]): [string, ScreenId, ProductModuleId, string, string] => [
        `?screen=administration&tab=${slug}`,
        "administration",
        "shell",
        `admin-${home.group}`,
        home.group === "scheduled-jobs" ? "admin-collection" : `admin-${home.group}`,
      ],
    ),
  ])("resolves legacy/current URL %s -> screen=%s, owner=%s, leaf=%s, rail=%s", (rawSearch, expectedScreen, expectedOwner, expectedLeaf, expectedRail) => {
    window.history.replaceState(null, "", `/${rawSearch}`);
    const canonical = canonicalizeAppUrl(rawSearch);
    const { screen } = screenFromSearch(rawSearch);
    expect(screen).toBe(expectedScreen);
    const effectiveSearch = window.location.search || canonical.search;
    expect(resolveRouteOwner(screen, effectiveSearch)).toBe(expectedOwner);
    expect(activeLeafId(screen, effectiveSearch)).toBe(expectedLeaf);
    expect(activeRailItemId(screen, effectiveSearch, { canViewEngineeringSurfaces: true })).toBe(expectedRail);
  });
});
