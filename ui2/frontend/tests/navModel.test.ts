import { describe, expect, it } from "vitest";
import {
  NAV_ENTRIES, NAV_LEAVES, activeLeafId, defaultOpenGroup, groupOfLeaf, leafLocked, leavesOf, visibleEntries,
  type NavGroup,
} from "../src/app-shell/navModel";
import { LEGACY_ADMIN_TABS, rewriteLegacyRoute } from "../src/app-shell/legacyRoutes";
import { SCREEN_IDS, isScreenId, type ScreenId } from "../src/contracts/screens";
import { SCREEN_HEADINGS, TAB_COVERAGE } from "../src/app-shell/tabCoverage";

const leafIds = NAV_LEAVES.map((l) => l.id);
const group = (id: string) => NAV_ENTRIES.find((e): e is NavGroup => e.kind === "group" && e.id === id)!;
const labelsOf = (entries: ReturnType<typeof visibleEntries>) => entries.map((e) => [e.label, e.kind === "group" ? e.children.map((c) => c.label) : null]);

describe("the navigation model (NAVIGATION_REDESIGN_2026_11_12.md section 2)", () => {
  // PO 2026-11-13 amendment of F1/F2: Operations is fleet activity only, Reports sits below Operations, and Scheduled
  // jobs and Platform status are Administration pages.
  it("is nine top-level entries in the PO's order of 2026-11-13, one level deep", () => {
    expect(NAV_ENTRIES.map((e) => [e.label, e.kind === "group" ? e.children.map((c) => c.label) : null])).toEqual([
      ["Overview", null],
      ["Devices", null],
      ["Policy and changes", ["Policy", "Trace", "Changes", "Rule object usage", "Zone matrix", "Cutover impact"]],
      ["Compliance and security", ["Compliance", "Lifecycle and security"]],
      ["Backups", null],
      ["Operations", ["HA and failover", "Jobs", "Device health", "Policy installation", "Static routes", "Script execution", "Event trigger"]],
      ["Reports", null],
      ["Tools", ["Packet analysis", "Data sanitizer", "Diagnostics", "Support bundles"]],
      ["Administration", ["Device registry", "Access and identity", "Scheduled jobs", "Notifications and logging", "Platform status", "Audit log", "Delivery plan"]],
    ]);
    expect(NAV_LEAVES).toHaveLength(30);
  });

  it("gives every destination one entry: ids and addresses are unique, and every screen has a home", () => {
    expect(new Set(leafIds).size).toBe(leafIds.length);
    expect(new Set(NAV_LEAVES.map((l) => l.href)).size).toBe(NAV_LEAVES.length);
    // configuration is a tab of Devices (PO 2026-09-25), not a destination of its own.
    expect([...new Set(NAV_LEAVES.map((l) => l.screen))].sort()).toEqual(SCREEN_IDS.filter((s) => s !== "configuration").sort());
  });

  it("names an entry as its screen heading, or as the tab it opens, in sentence case with no ampersand", () => {
    for (const leaf of NAV_LEAVES) {
      expect(leaf.label).not.toContain("&");
      expect(leaf.label.slice(1)).not.toMatch(/ [A-Z][a-z]/);
    }
    const heading = (id: string) => SCREEN_HEADINGS[NAV_LEAVES.find((l) => l.id === id)!.screen];
    for (const id of ["overview", "reports", "devices", "compliance", "policy", "trace", "changes", "backups", "packet-analysis", "sanitizer", "diagnostics", "rule-usage", "zone-matrix", "cutover"]) {
      expect(NAV_LEAVES.find((l) => l.id === id)!.label).toBe(heading(id));
    }
    expect(group("operations").children.map((c) => c.label)).toEqual(TAB_COVERAGE.find((r) => r.tabList === "Operations sections")!.labels);
    expect(group("operations").label).toBe(SCREEN_HEADINGS.operations);
  });

  it("keeps the plane gates as they were and gives Administration's pages none", () => {
    expect(Object.fromEntries(NAV_LEAVES.filter((l) => l.requiredPlane).map((l) => [l.id, l.requiredPlane]))).toEqual({
      devices: "Devices", compliance: "Compliance", lifecycle: "Devices", policy: "Policy",
      "packet-analysis": "PacketAnalysis", sanitizer: "Sanitizer", "rule-usage": "Policy", "zone-matrix": "Policy", cutover: "Policy",
    });
    expect(group("administration").children.map((c) => [c.href, c.lock ?? null])).toEqual([
      ["?screen=administration&tab=registry", null],
      ["?screen=administration&tab=access", "adminRead"],
      ["?screen=administration&tab=scheduled-jobs", null],
      ["?screen=administration&tab=platform", "adminRead"],
      ["?screen=administration&tab=platform-status", null],
      ["?screen=administration&tab=audit", "adminRead"],
      ["?screen=administration&tab=product", null],
    ]);
  });
});

describe("the lit entry", () => {
  it.each(SCREEN_IDS)("screen %s alone lights exactly one entry of the model", (screen) => {
    expect(leafIds.filter((id) => id === activeLeafId(screen, `?screen=${screen}`))).toHaveLength(1);
    expect(leafIds).toContain(activeLeafId(screen, ""));
  });

  it("every entry's own address lights that entry and no other", () => {
    for (const leaf of NAV_LEAVES) {
      const screen = new URLSearchParams(leaf.href).get("screen");
      expect(isScreenId(screen)).toBe(true);
      expect(activeLeafId(screen as ScreenId, leaf.href)).toBe(leaf.id);
    }
  });

  it.each<[ScreenId, string, string]>([
    ["overview", "", "overview"],
    ["inventory", "?screen=inventory&device_id=d1&tab=configuration", "devices"],
    ["inventory", "?screen=inventory&cluster_ref=c1", "devices"],
    // `/devices/<id>` : the shell passes the screen, the query is whatever it is.
    ["inventory", "", "devices"],
    ["configuration", "?screen=configuration", "devices"],
    ["inventory", "?screen=inventory&view=lifecycle", "lifecycle"],
    ["compliance", "", "compliance"],
    ["backups", "", "backups"],
    ["policy", "?screen=policy&tab=hygiene", "policy"],
    ["trace", "?screen=trace&mode=lookup", "trace"],
    ["changes", "?screen=changes&view=policy", "changes"],
    ["operations", "?screen=operations", "operations-ha"],
    ["operations", "?screen=operations&tab=ha", "operations-ha"],
    ["operations", "?screen=operations&tab=jobs", "operations-jobs"],
    ["operations", "?screen=operations&tab=queue", "operations-jobs"],
    ["operations", "?screen=operations&tab=history", "operations-jobs"],
    ["operations", "?screen=operations&job=j1", "operations-jobs"],
    ["operations", "?screen=operations&tab=jobs&job_type=backup", "operations-jobs"],
    ["operations", "?screen=operations&tab=health", "operations-health"],
    ["operations", "?screen=operations&tab=policy-install", "operations-policy-install"],
    ["operations", "?screen=operations&tab=routes", "operations-routes"],
    ["operations", "?screen=operations&tab=script-execution", "operations-script-execution"],
    ["operations", "?screen=operations&tab=event-trigger", "operations-event-trigger"],
    // The two Operations tabs of earlier on 2026-11-13 light their Administration pages, even before the shell rewrites.
    ["operations", "?screen=operations&tab=platform-status", "admin-platform-status"],
    ["operations", "?screen=operations&tab=schedules", "admin-scheduled-jobs"],
    ["administration", "?screen=administration", "admin-registry"],
    ["administration", "?screen=administration&tab=registry&section=ssh-trust", "admin-registry"],
    ["administration", "?screen=administration&tab=access&section=ldap-settings", "admin-access"],
    ["administration", "?screen=administration&tab=platform&section=system-logs", "admin-platform"],
    ["administration", "?screen=administration&tab=scheduled-jobs", "admin-scheduled-jobs"],
    ["administration", "?screen=administration&tab=platform-status", "admin-platform-status"],
    ["administration", "?screen=administration&tab=audit", "admin-audit"],
    ["administration", "?screen=administration&tab=product", "admin-product"],
    ["administration", "?screen=administration&tab=nonsense", "admin-registry"],
  ])("%s %s lights %s", (screen, search, id) => {
    expect(activeLeafId(screen, search)).toBe(id);
  });

  it("every old address still resolves, and lights the entry of its new home", () => {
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
      // PO 2026-11-13 amendment: neXus' own status and Scheduled jobs are Administration pages.
      ["?screen=administration&tab=system", "admin-platform-status"],
      ["?screen=administration&tab=platform&section=system", "admin-platform-status"],
      ["?screen=operations&tab=health&focus=platform", "admin-platform-status"],
      ["?screen=operations&tab=platform-status", "admin-platform-status"],
      ["?screen=administration&tab=platform&section=scheduled-jobs", "admin-scheduled-jobs"],
      ["?screen=operations&tab=schedules", "admin-scheduled-jobs"],
      ...Object.entries(LEGACY_ADMIN_TABS).map(([slug, home]): [string, string] => [`?screen=administration&tab=${slug}`, `admin-${home.group}`]),
    ];
    expect(cases).toHaveLength(17 + 12);
    for (const [search, id] of cases) {
      // What the shell does: rewrite, then route on the rewritten screen.
      const rewritten = rewriteLegacyRoute(search);
      expect(rewritten).not.toBeNull();
      const screen = new URLSearchParams(rewritten!).get("screen");
      expect(isScreenId(screen)).toBe(true);
      expect(activeLeafId(screen as ScreenId, `?${rewritten}`)).toBe(id);
      expect(leafIds).toContain(id);
    }
    // The old Administration slug lights its page even before the shell has rewritten the address.
    expect(activeLeafId("administration", "?screen=administration&tab=ldap-settings")).toBe("admin-access");
  });

  it("knows the group of a child, and none for a top-level link", () => {
    expect(groupOfLeaf("operations-jobs")?.id).toBe("operations");
    expect(groupOfLeaf("lifecycle")?.id).toBe("compliance-security");
    expect(groupOfLeaf("devices")).toBeNull();
  });
});

describe("what a session is shown (plane checks only)", () => {
  // The Delivery plan is an engineering surface (PO 2026-12-07): absent without the Engineering plane, even for a session with no plane list.
  const withoutEngineering = NAV_ENTRIES.map((e) => (e.kind === "group" ? { ...e, children: e.children.filter((c) => !c.engineeringOnly) } : e));

  it("lists everything but the engineering surfaces for a session with no plane list", () => {
    expect(visibleEntries(undefined, "overview")).toEqual(withoutEngineering);
    expect(visibleEntries([], "overview")).toEqual(withoutEngineering);
    expect(visibleEntries(undefined, "overview").flatMap(leavesOf).map((l) => l.label)).not.toContain("Delivery plan");
  });

  it("lists the Delivery plan only for a session whose plane list names Engineering, and never as the lit entry of another", () => {
    const labels = (permissions: readonly string[] | undefined, activeId: string) => visibleEntries(permissions, activeId).flatMap(leavesOf).map((l) => l.label);
    expect(labels(["Devices", "Admin", "Engineering"], "overview")).toContain("Delivery plan");
    expect(labels(["Devices", "Admin"], "overview")).not.toContain("Delivery plan");
    // Opening its address does not make it appear: the screen lands on the default page for a session without the grant.
    expect(labels(["Devices", "Admin"], "admin-product")).not.toContain("Delivery plan");
    expect(labels(undefined, "admin-product")).not.toContain("Delivery plan");
  });

  it("hides an entry whose plane the session lacks, and a group once none of its children is left", () => {
    expect(labelsOf(visibleEntries(["Policy", "PacketAnalysis"], "operations-ha"))).toEqual([
      ["Overview", null],
      ["Policy and changes", ["Policy", "Trace", "Changes", "Rule object usage", "Zone matrix", "Cutover impact"]],
      ["Backups", null],
      ["Operations", ["HA and failover", "Jobs", "Device health", "Policy installation", "Static routes", "Script execution", "Event trigger"]],
      ["Reports", null],
      ["Tools", ["Packet analysis", "Diagnostics", "Support bundles"]],
      ["Administration", ["Device registry", "Access and identity", "Scheduled jobs", "Notifications and logging", "Platform status", "Audit log"]],
    ]);
  });

  it("a session with Devices, Compliance and Policy sees Tools with Diagnostics and Support bundles only, and Rule object usage under Policy and changes", () => {
    const tools = visibleEntries(["Devices", "Compliance", "Policy"], "overview").find((e) => e.id === "tools")!;
    expect(leavesOf(tools).map((l) => l.label)).toEqual(["Diagnostics", "Support bundles"]);
    const policy = visibleEntries(["Devices", "Compliance", "Policy"], "overview").find((e) => e.id === "policy-changes")!;
    expect(leavesOf(policy).map((l) => l.label)).toEqual(["Policy", "Trace", "Changes", "Rule object usage", "Zone matrix", "Cutover impact"]);
    // Without the Policy plane the entry is not listed, unless it is the open page.
    expect(visibleEntries(["Devices"], "overview").flatMap(leavesOf).map((l) => l.id)).not.toContain("rule-usage");
    expect(visibleEntries(["Devices"], "rule-usage").flatMap(leavesOf).map((l) => l.id)).toContain("rule-usage");
  });

  it("always keeps the entry of the open page, whatever the plane list says, and nothing else with it", () => {
    const ids = (activeId: string) => visibleEntries(["Policy"], activeId).flatMap(leavesOf).map((l) => l.id);
    expect(ids("sanitizer")).toContain("sanitizer");
    expect(ids("sanitizer")).not.toContain("packet-analysis");
    // Devices and Lifecycle and security share one screen and one plane: only the lit one of the two is kept.
    expect(ids(activeLeafId("inventory", "?screen=inventory"))).toContain("devices");
    expect(ids(activeLeafId("inventory", "?screen=inventory"))).not.toContain("lifecycle");
    expect(ids(activeLeafId("inventory", "?screen=inventory&view=lifecycle"))).toContain("lifecycle");
    expect(ids(activeLeafId("inventory", "?screen=inventory&view=lifecycle"))).not.toContain("devices");
    // Its group is listed for that one child alone.
    const group = visibleEntries(["Policy"], "lifecycle").find((e) => e.id === "compliance-security")!;
    expect(leavesOf(group).map((l) => l.label)).toEqual(["Lifecycle and security"]);
    // Being there grants nothing once the reader has left.
    expect(ids("overview")).not.toContain("devices");
    expect(ids("overview")).not.toContain("lifecycle");
    // A session that holds the plane sees both, wherever it is.
    expect(visibleEntries(["Devices"], "overview").flatMap(leavesOf).map((l) => l.id)).toEqual(expect.arrayContaining(["devices", "lifecycle"]));
  });

  it("lists the six customer Administration pages for every session and locks, never hides, what it may not use", () => {
    const pages = group("administration").children;
    const noGrant = { permissions: ["Devices", "Compliance", "Policy"], canReadAdministration: false };
    expect(pages.filter((p) => leafLocked(p, noGrant)).map((p) => p.label)).toEqual(["Access and identity", "Notifications and logging", "Audit log"]);
    // Platform status and Scheduled jobs keep the access they had under Operations: every signed-in role reads them.
    expect(NAV_LEAVES.find((l) => l.id === "admin-platform-status")).toMatchObject({ label: "Platform status", href: "?screen=administration&tab=platform-status" });
    for (const id of ["admin-platform-status", "admin-scheduled-jobs"]) {
      expect(NAV_LEAVES.find((l) => l.id === id)!.lock, id).toBeUndefined();
      expect(NAV_LEAVES.find((l) => l.id === id)!.requiredPlane, id).toBeUndefined();
    }
    // The administration-read grant opens Access and Audit; the Delivery plan is never locked, it is absent without Engineering.
    expect(pages.filter((p) => leafLocked(p, { permissions: ["Devices"], canReadAdministration: true }))).toEqual([]);
    expect(pages.filter((p) => leafLocked(p, { permissions: ["Admin"], canReadAdministration: true }))).toEqual([]);
    // No plane list is unrestricted for the plane check; no session at all (previews) locks nothing.
    expect(pages.filter((p) => leafLocked(p, { permissions: [], canReadAdministration: true }))).toEqual([]);
    expect(pages.filter((p) => leafLocked(p, null))).toEqual([]);
    expect(NAV_LEAVES.filter((l) => !l.lock).some((l) => leafLocked(l, noGrant))).toBe(false);
  });
});

describe("open and closed groups (accordion, PO 2026-11-14)", () => {
  it("opens only the group that holds the open page, and none for a top-level page", () => {
    expect(defaultOpenGroup("diagnostics")).toBe("tools");
    expect(defaultOpenGroup("admin-platform")).toBe("administration");
    expect(defaultOpenGroup("operations-jobs")).toBe("operations");
    expect(defaultOpenGroup("overview")).toBeNull();
    expect(defaultOpenGroup("backups")).toBeNull();
  });
});
