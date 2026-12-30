import { describe, expect, it } from "vitest";
import { LEGACY_ADMIN_TABS, rewriteLegacyRoute, rewriteToCanonicalUrl } from "../src/app-shell/legacyRoutes";
import {
  ADMIN_SECTIONS,
  MODULE_RAILS,
  MODULE_SWITCHER_ITEMS,
  NAV_LEAVES,
  SHELL_HOME_ITEM,
  SHELL_REPORTS_ITEM,
  activeLeafId,
  activeRailItemId,
  groupOfLeaf,
  leafLocked,
  leafShown,
  reportsShown,
  resolveRouteOwner,
  selectedBusinessModule,
  subContextItemsFor,
  visibleAdminSections,
  visibleModuleRailItems,
  visibleSwitcherModules,
} from "../src/app-shell/navModel";
import { ACTIVE_BUSINESS_MODULE_IDS } from "../src/contracts/modules";
import { SCREEN_IDS, isScreenId, type ScreenId } from "../src/contracts/screens";

const leafIds = NAV_LEAVES.map((l) => l.id);

describe("the modular navigation model (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §§1-3 & UI_DESIGN_LANGUAGE_V2.md §3)", () => {
  it("keeps all 34 unique leaf destinations, flat 3-6 item module rails, Home, Reports, and two-section Administration", () => {
    expect(NAV_LEAVES).toHaveLength(34);
    expect(new Set(leafIds).size).toBe(leafIds.length);
    expect(new Set(NAV_LEAVES.map((l) => l.href)).size).toBe(NAV_LEAVES.length);
    expect([...new Set(NAV_LEAVES.map((l) => l.screen))].sort()).toEqual(
      SCREEN_IDS.filter((s) => s !== "configuration").sort(),
    );

    expect(SHELL_HOME_ITEM).toMatchObject({ id: "overview", label: "Home", href: "/home", legacyHref: "?screen=overview" });
    expect(SHELL_REPORTS_ITEM).toMatchObject({ id: "reports", label: "Reports", href: "/reports", legacyHref: "?screen=reports" });
    expect(MODULE_SWITCHER_ITEMS.map((m) => [m.id, m.label])).toEqual([
      ["inventory", "Inventory"],
      ["policy", "Policy Manager"],
      ["operations", "Operations"],
      ["recovery", "Recovery"],
    ]);

    expect(MODULE_RAILS.inventory.map((i) => i.label)).toEqual([
      "Devices",
      "Lifecycle and security",
      "Compliance",
      "Labels",
    ]);
    expect(MODULE_RAILS.policy.map((i) => i.label)).toEqual([
      "Policy",
      "Trace",
      "Changes and install",
      "Rule object usage",
      "Rule activity",
      "Zone matrix",
      "Cutover impact",
    ]);
    expect(MODULE_RAILS.operations.map((i) => i.label)).toEqual([
      "HA and failover",
      "Jobs",
      "Device health",
      "Rule changes",
      "Automation and routes",
      "Diagnostics and support",
      "Forensic tools",
    ]);
    expect(MODULE_RAILS.recovery.map((i) => i.label)).toEqual([
      "Backup fleet",
      "Deviations and anomalies",
      "Retention and quotas",
      "Recovery and jobs",
    ]);

    for (const mod of ACTIVE_BUSINESS_MODULE_IDS) {
      expect(MODULE_RAILS[mod].length).toBeGreaterThanOrEqual(3);
      // Operations holds a seventh entry, Rule changes (the Product Owner's request of 2026-12-26); Policy a seventh, Rule activity (2026-12-30).
      expect(MODULE_RAILS[mod].length).toBeLessThanOrEqual(mod === "operations" || mod === "policy" ? 7 : 6);
    }

    expect(ADMIN_SECTIONS.map((s) => [s.label, s.items.map((i) => i.label)])).toEqual([
      ["Fleet setup", ["Device registry", "Collection and intake"]],
      ["Platform and access", ["Access and identity", "Notifications and logging", "Platform status", "Audit log", "Delivery plan"]],
    ]);
  });

  it("uses sentence case with no ampersand across all leaf and rail labels", () => {
    const allLabels = [
      ...NAV_LEAVES.map((l) => l.label),
      ...Object.values(MODULE_RAILS).flatMap((items) => items.map((i) => i.label)),
      ...ADMIN_SECTIONS.flatMap((s) => [s.label, ...s.items.map((i) => i.label)]),
    ];
    for (const label of allLabels) {
      expect(label).not.toContain("&");
    }
  });
});

describe("the lit entry and active rail item", () => {
  it.each(SCREEN_IDS)("screen %s alone lights exactly one leaf and one flat rail item", (screen) => {
    expect(leafIds.filter((id) => id === activeLeafId(screen, `?screen=${screen}`))).toHaveLength(1);
    expect(leafIds).toContain(activeLeafId(screen, ""));
    expect(activeRailItemId(screen, `?screen=${screen}`, { canViewEngineeringSurfaces: true })).toBeTruthy();
  });

  it("every leaf's canonical href and legacyHref light that leaf", () => {
    for (const leaf of NAV_LEAVES) {
      const parsed = new URL(leaf.href, "http://overwatch.local/");
      const resolved = rewriteToCanonicalUrl(parsed.pathname, parsed.search);
      expect(isScreenId(resolved.screen)).toBe(true);
      expect(activeLeafId(resolved.screen, parsed.search, parsed.pathname)).toBe(leaf.id);

      const legacyResolved = rewriteToCanonicalUrl("/", leaf.legacyHref);
      expect(legacyResolved.leafId).toBe(leaf.id);
    }
  });

  it.each<[ScreenId, string, string, string]>([
    ["overview", "", "overview", "overview"],
    ["inventory", "?screen=inventory&device_id=d1&tab=configuration", "devices", "devices"],
    ["inventory", "?screen=inventory&cluster_ref=c1", "devices", "devices"],
    ["inventory", "", "devices", "devices"],
    ["configuration", "?screen=configuration", "devices", "devices"],
    ["inventory", "?screen=inventory&view=lifecycle", "lifecycle", "lifecycle"],
    ["compliance", "", "compliance", "compliance"],
    ["inventory", "?screen=inventory&view=labels", "labels", "labels"],
    ["backups", "", "backups", "recovery-fleet"],
    ["backups", "?screen=backups&section=deviations", "backups", "recovery-deviations"],
    ["backups", "?screen=backups&section=retention", "backups", "recovery-retention"],
    ["backups", "?screen=backups&section=jobs", "backups", "recovery-jobs"],
    ["policy", "?screen=policy&tab=hygiene", "policy", "policy"],
    ["trace", "?screen=trace&mode=lookup", "trace", "trace"],
    ["changes", "?screen=changes&view=policy", "changes", "changes"],
    ["operations", "?screen=operations", "operations-ha", "operations-ha"],
    ["operations", "?screen=operations&tab=ha", "operations-ha", "operations-ha"],
    ["operations", "?screen=operations&tab=jobs", "operations-jobs", "operations-jobs"],
    ["operations", "?screen=operations&tab=queue", "operations-jobs", "operations-jobs"],
    ["operations", "?screen=operations&tab=history", "operations-jobs", "operations-jobs"],
    ["operations", "?screen=operations&job=j1", "operations-jobs", "operations-jobs"],
    ["operations", "?screen=operations&tab=health", "operations-health", "operations-health"],
    ["operations", "?screen=operations&tab=policy-install", "operations-policy-install", "changes"],
    ["operations", "?screen=operations&tab=routes", "operations-routes", "operations-automation"],
    ["operations", "?screen=operations&tab=script-execution", "operations-script-execution", "operations-automation"],
    ["operations", "?screen=operations&tab=event-trigger", "operations-event-trigger", "admin-collection"],
    ["diagnostics", "?screen=diagnostics", "diagnostics", "operations-diagnostics"],
    ["support_bundles", "?screen=support_bundles", "support-bundles", "operations-diagnostics"],
    ["packet_analysis", "?screen=packet_analysis", "packet-analysis", "operations-forensics"],
    ["sanitizer", "?screen=sanitizer", "sanitizer", "operations-forensics"],
    ["administration", "?screen=administration", "admin-registry", "admin-registry"],
    ["administration", "?screen=administration&tab=scheduled-jobs", "admin-scheduled-jobs", "admin-collection"],
    ["administration", "?screen=administration&tab=product", "admin-product", "admin-registry"],
  ])("%s %s lights leaf %s and rail item %s (customer session)", (screen, search, leaf, rail) => {
    expect(activeLeafId(screen, search)).toBe(leaf);
    expect(activeRailItemId(screen, search, { canViewEngineeringSurfaces: false })).toBe(rail);
  });

  it("every old address still resolves and lights its new destination", () => {
    const cases: [string, string][] = [
      ["?screen=path_analysis", "trace"],
      ["?screen=policy&tab=lookup", "trace"],
      ["?screen=policy&tab=offline", "rule-usage"],
      ["?screen=policy&tab=offline-analysis", "rule-usage"],
      ["?screen=offline_analysis", "rule-usage"],
      ["?screen=offline_analysis&policy_id=p1", "rule-usage"],
      ["?screen=policy&tab=installation", "policy"],
      ["?screen=operations&tab=changes", "changes"],
      ["?screen=operations&tab=diagnostics", "diagnostics"],
      ["?screen=administration&tab=job-logs", "operations-jobs"],
      ["?screen=administration&job=j1", "operations-jobs"],
      ["?screen=administration&tab=system", "admin-platform-status"],
      ["?screen=administration&tab=platform&section=system", "admin-platform-status"],
      ["?screen=operations&tab=health&focus=platform", "admin-platform-status"],
      ["?screen=operations&tab=platform-status", "admin-platform-status"],
      ["?screen=administration&tab=platform&section=scheduled-jobs", "admin-scheduled-jobs"],
      ["?screen=operations&tab=schedules", "admin-scheduled-jobs"],
      ...Object.entries(LEGACY_ADMIN_TABS).map(
        ([slug, home]): [string, string] => [`?screen=administration&tab=${slug}`, `admin-${home.group}`],
      ),
    ];
    for (const [search, id] of cases) {
      const rewritten = rewriteLegacyRoute(search);
      expect(rewritten).not.toBeNull();
      const screen = new URLSearchParams(rewritten!).get("screen");
      expect(isScreenId(screen)).toBe(true);
      expect(activeLeafId(screen as ScreenId, `?${rewritten}`)).toBe(id);
      expect(leafIds).toContain(id);
    }
  });

  it("maps leaves to their owning module or Administration label", () => {
    expect(groupOfLeaf("operations-jobs")?.label).toBe("Operations");
    expect(groupOfLeaf("lifecycle")?.label).toBe("Inventory");
    expect(groupOfLeaf("zone-matrix")?.label).toBe("Policy Manager");
    expect(groupOfLeaf("backups")?.label).toBe("Recovery");
    expect(groupOfLeaf("admin-platform")?.label).toBe("Administration");
    expect(groupOfLeaf("operations-event-trigger")?.label).toBe("Administration");
    expect(groupOfLeaf("overview")).toBeNull();
  });
});

describe("entitlements, server flags, and locks (zero role-name checks)", () => {
  it("lists only entitled_modules in the switcher, omitting unentitled modules and reserved Change", () => {
    expect(visibleSwitcherModules({ entitledModules: ["policy", "inventory"] }).map((m) => m.id)).toEqual([
      "inventory",
      "policy",
    ]);
    expect(visibleSwitcherModules({ entitledModules: ["recovery"] }).map((m) => m.label)).toEqual(["Recovery"]);
    expect(visibleSwitcherModules({ entitledModules: [] })).toEqual([]);
  });

  it("selects the open module when entitled, else last-used entitled module, else first entitled module", () => {
    const session = { entitledModules: ["inventory", "policy"] };
    expect(selectedBusinessModule("policy", session, "inventory")).toBe("policy");
    expect(selectedBusinessModule("shell", session, "policy")).toBe("policy");
    expect(selectedBusinessModule("shell", session, "recovery")).toBe("inventory");
    expect(selectedBusinessModule("operations", session, "recovery")).toBe("inventory");
    expect(selectedBusinessModule("shell", { entitledModules: [] }, "policy")).toBeNull();
  });

  it("omits Delivery plan unless canViewEngineeringSurfaces is true, and locks restricted customer Admin pages without canReadAdministration", () => {
    const customer = {
      entitledModules: ["operations"],
      canReadReports: false,
      canReadAdministration: false,
      canViewEngineeringSurfaces: false,
    };
    expect(reportsShown(customer)).toBe(false);
    const sections = visibleAdminSections(customer);
    const items = sections.flatMap((s) => s.items);
    expect(items.map((i) => i.label)).not.toContain("Delivery plan");
    expect(items.filter((i) => leafLocked(i, customer)).map((i) => i.label)).toEqual([
      "Access and identity",
      "Notifications and logging",
      "Audit log",
    ]);

    const aiview = {
      entitledModules: ["inventory", "policy", "operations", "recovery"],
      canReadReports: true,
      canReadAdministration: false,
      canViewEngineeringSurfaces: true,
      permissions: ["Devices", "Config", "Compliance", "Policy", "PacketAnalysis", "Engineering"],
    };
    expect(reportsShown(aiview)).toBe(true);
    expect(visibleAdminSections(aiview).flatMap((s) => s.items).map((i) => i.label)).toContain("Delivery plan");
    // Data sanitizer is omitted from Forensic tools sub-contexts and GlobalSearch for aiview (lacks Sanitizer plane)
    expect(subContextItemsFor("operations-forensics", aiview)).toEqual([]);
    expect(leafShown(NAV_LEAVES.find((l) => l.id === "sanitizer")!, aiview)).toBe(false);
    expect(visibleModuleRailItems("operations", aiview).map((i) => i.id)).toContain("operations-forensics");
  });

  it("resolves route owners cleanly across cross-cutting tabs", () => {
    expect(resolveRouteOwner("operations", "?screen=operations&tab=policy-install")).toBe("policy");
    expect(resolveRouteOwner("operations", "?screen=operations&tab=event-trigger")).toBe("shell");
    expect(resolveRouteOwner("operations", "?screen=operations&tab=jobs")).toBe("operations");
    expect(resolveRouteOwner("administration", "?screen=administration&tab=platform&section=log-rare-events")).toBe("operations");
    expect(resolveRouteOwner("administration", "?screen=administration&tab=registry")).toBe("shell");
  });
});
