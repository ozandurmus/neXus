import { describe, expect, it } from "vitest";
import { screenFromSearch } from "../src/App";
import { ADMIN_PAGE_ROUTES } from "../src/app-shell/admin/AdministrationScreen";
import { ADMIN_GROUP_SLUGS, LEGACY_ADMIN_TABS, rewriteLegacyRoute, rewriteToCanonicalUrl } from "../src/app-shell/legacyRoutes";
import {
  ADMIN_SECTIONS,
  MODULE_RAILS,
  NAV_LEAVES,
  activeRailItemId,
  resolveRouteOwner,
  visibleAdminSections,
  visibleSwitcherModules,
} from "../src/app-shell/navModel";
import { ADMIN_PAGES, TAB_COVERAGE } from "../src/app-shell/tabCoverage";
import {
  ROUTE_SCHEMA_V1,
  ROUTE_SCHEMA_VERSION,
  changesForDeviceHref,
  inventoryConfigChangesHref,
  inventoryDeviceHref,
  inventoryDeviceLogsHref,
  isValidCorrelationId,
  isValidFromModule,
  moduleEntryHref,
  operationsClusterReadinessHref,
  operationsJobsHref,
  parseCorrelationId,
  parseFromModule,
  policyForDeviceHref,
  recoveryBackupsHref,
  shellAdminHref,
  shellReportsHref,
  validateCanonicalDeepLink,
  withHandoffParams,
} from "../src/contracts/links";
import {
  ACTIVE_BUSINESS_MODULE_IDS,
  PRODUCT_MODULE_IDS,
  SCREEN_OWNER_BY_ID,
  isProductModuleId,
  type ProductModuleId,
} from "../src/contracts/modules";
import { SCREEN_IDS, isScreenId, type ScreenId } from "../src/contracts/screens";
import { CHANGE_MANIFEST } from "../src/product-modules/change/manifest";
import { INVENTORY_MANIFEST } from "../src/product-modules/inventory/manifest";
import { TAB_SLUGS as OPERATIONS_TAB_SLUGS } from "../src/product-modules/operations/OperationsScreen";
import { OPERATIONS_MANIFEST } from "../src/product-modules/operations/manifest";
import { POLICY_MANIFEST } from "../src/product-modules/policy/manifest";
import { RECOVERY_MANIFEST } from "../src/product-modules/recovery/manifest";

/**
 * Mandatory exhaustiveness, uniqueness, legacy-rewrite closure, reserved `change` fence,
 * flat 3-6 item module rails, switcher entitlement, Administration two-section split,
 * and schema v1 deep-link contract tests (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §2.1, §2.2, §3.1, §3.2, §6.3, §9 row 6).
 */

/** Explicit single-owner declarations for every leaf ID in `NAV_LEAVES` (§2.1 rows 1–30, Labels, and Tufin query). */
const LEAF_OWNER_REGISTRY: ReadonlyArray<readonly [string, ProductModuleId]> = [
  ["overview", "shell"],
  ["devices", "inventory"],
  ["lifecycle", "inventory"],
  ["compliance", "inventory"],
  ["labels", "inventory"],
  ["policy", "policy"],
  ["trace", "policy"],
  ["changes", "policy"],
  ["operations-policy-install", "policy"],
  ["rule-usage", "policy"],
  ["rule-activity", "policy"],
  ["zone-matrix", "policy"],
  ["cutover", "policy"],
  ["backups", "recovery"],
  ["operations-ha", "operations"],
  ["operations-jobs", "operations"],
  ["operations-health", "operations"],
  ["rule-changes", "operations"],
  ["operations-routes", "operations"],
  ["operations-script-execution", "operations"],
  ["operations-event-trigger", "shell"],
  ["reports", "shell"],
  ["tufin-query", "shell"],
  ["packet-analysis", "operations"],
  ["sanitizer", "operations"],
  ["diagnostics", "operations"],
  ["support-bundles", "operations"],
  ["admin-registry", "shell"],
  ["admin-access", "shell"],
  ["admin-scheduled-jobs", "shell"],
  ["admin-platform", "shell"],
  ["admin-platform-status", "shell"],
  ["admin-audit", "shell"],
  ["admin-product", "shell"],
];

/** Explicit single-owner declarations for every Operations `TAB_SLUGS` value (§2.1 rows 8, 13–18). */
const OPERATIONS_TAB_OWNER_REGISTRY: ReadonlyArray<readonly [string, ProductModuleId]> = [
  ["ha", "operations"],
  ["jobs", "operations"],
  ["health", "operations"],
  ["policy-install", "policy"],
  ["routes", "operations"],
  ["script-execution", "operations"],
  ["event-trigger", "shell"],
];

/** Explicit single-owner declarations for every Administration `(pageSlug, sectionSlug)` tuple (§2.1 rows 24–30 & U4). */
const ADMIN_SECTION_OWNER_REGISTRY: ReadonlyArray<readonly [string, ProductModuleId]> = [
  ["registry:device-management", "shell"],
  ["registry:inventory-exclusions", "shell"],
  ["registry:credentials", "shell"],
  ["registry:snmp-polling", "shell"],
  ["registry:ssh-trust", "shell"],
  ["access:local-identities", "shell"],
  ["access:sessions", "shell"],
  ["access:roles-permissions", "shell"],
  ["access:ldap-settings", "shell"],
  ["access:saml-settings", "shell"],
  ["access:local-sign-in", "shell"],
  ["access:password-policy", "shell"],
  ["access:api-accounts", "shell"],
  ["scheduled-jobs:scheduled-jobs", "shell"],
  ["platform:notifications", "shell"],
  ["platform:system-logs", "shell"],
  ["platform:log-detection", "shell"],
  ["platform:log-detection-pipeline", "shell"],
  ["platform:log-rare-events", "operations"],
  ["platform:log-fleet-findings", "operations"],
  ["platform:change-tracking", "shell"],
  ["platform:policy-schedules", "shell"],
  ["platform:home-attention", "shell"],
  ["platform:tufin-integration", "shell"],
  ["platform:splunk-integration", "shell"],
  ["platform-status:platform-status", "shell"],
  ["audit:audit-logs", "shell"],
  ["product:delivery-plan", "shell"],
];

function uniqueMap(entries: ReadonlyArray<readonly [string, ProductModuleId]>): Map<string, ProductModuleId> {
  const seen = new Map<string, ProductModuleId>();
  for (const [key, owner] of entries) {
    if (seen.has(key)) {
      throw new Error(`Duplicate ownership declaration for "${key}": ${seen.get(key)} vs ${owner}`);
    }
    if (!isProductModuleId(owner)) {
      throw new Error(`Unknown ProductModuleId "${owner}" on "${key}"`);
    }
    seen.set(key, owner);
  }
  return seen;
}

const LEAF_OWNERS = uniqueMap(LEAF_OWNER_REGISTRY);
const OPERATIONS_TAB_OWNERS = uniqueMap(OPERATIONS_TAB_OWNER_REGISTRY);
const ADMIN_SECTION_OWNERS = uniqueMap(ADMIN_SECTION_OWNER_REGISTRY);

/** Resolves any canonical or legacy URL (path + query) to its single ProductModuleId owner. */
function resolveQueryOwner(rawHref: string): ProductModuleId | null {
  if (rawHref.startsWith("/")) {
    const parsed = new URL(rawHref, "http://overwatch.local/");
    return rewriteToCanonicalUrl(parsed.pathname, parsed.search, parsed.hash).owner;
  }
  const clean = rawHref.replace(/^\/?\?/, "");
  const params = new URLSearchParams(clean);
  const screen = params.get("screen") ?? (params.get("job") ? "operations" : "overview");
  if (screen === "devices" || screen === "configuration") return "inventory";
  if (!isScreenId(screen)) return null;

  if (screen === "operations") {
    const tab = params.get("tab");
    if (!tab || tab === "queue" || tab === "history") return "operations";
    return OPERATIONS_TAB_OWNERS.get(tab) ?? null;
  }
  if (screen === "administration") {
    const rawTab = params.get("tab") ?? "registry";
    if ((rawTab === "collection" || rawTab === "scheduled-jobs") && params.get("section") === "event-trigger") {
      return "shell";
    }
    const tab = rawTab === "collection" ? "scheduled-jobs" : rawTab;
    const page = ADMIN_PAGE_ROUTES.find((p) => p.pageSlug === tab);
    if (!page) return null;
    const section = params.get("section") ?? page.sectionSlugs[0];
    return ADMIN_SECTION_OWNERS.get(`${page.pageSlug}:${section}`) ?? null;
  }
  return SCREEN_OWNER_BY_ID[screen] ?? null;
}

describe("OVERWATCH_MODULE_STRUCTURE_CONTRACT §2.2 exhaustiveness & uniqueness", () => {
  it("rule 1 & 2: every NAV_LEAVES entry, ScreenId, TAB_COVERAGE row, ADMIN_PAGES row, Operations TAB_SLUGS, and Administration page/section resolves to one valid owner", () => {
    // 1. NAV_LEAVES (all 32 leaves)
    const leafIds = NAV_LEAVES.map((l) => l.id);
    expect(new Set(leafIds).size).toBe(leafIds.length);
    expect([...LEAF_OWNERS.keys()].sort()).toEqual([...leafIds].sort());
    for (const leaf of NAV_LEAVES) {
      const ownerFromHref = resolveQueryOwner(leaf.href);
      expect(ownerFromHref, `leaf ${leaf.id} (${leaf.href}) must resolve`).toBe(LEAF_OWNERS.get(leaf.id));
      expect(leaf.owner, `leaf ${leaf.id} declared owner`).toBe(LEAF_OWNERS.get(leaf.id));
    }

    // 2. SCREEN_IDS
    expect(Object.keys(SCREEN_OWNER_BY_ID).sort()).toEqual([...SCREEN_IDS].sort());
    for (const id of SCREEN_IDS) {
      expect(PRODUCT_MODULE_IDS).toContain(SCREEN_OWNER_BY_ID[id]);
    }

    // 3. Operations TAB_SLUGS
    expect([...OPERATIONS_TAB_OWNERS.keys()].sort()).toEqual([...OPERATIONS_TAB_SLUGS].sort());

    // 4. Administration PAGES / sections
    expect(ADMIN_PAGE_ROUTES.map((p) => p.pageSlug).sort()).toEqual([...ADMIN_GROUP_SLUGS].sort());
    const actualAdminTuples = ADMIN_PAGE_ROUTES.flatMap((p) => p.sectionSlugs.map((s) => `${p.pageSlug}:${s}`));
    expect(new Set(actualAdminTuples).size).toBe(actualAdminTuples.length);
    expect([...ADMIN_SECTION_OWNERS.keys()].sort()).toEqual([...actualAdminTuples].sort());

    // 5. ADMIN_PAGES & TAB_COVERAGE
    for (const page of ADMIN_PAGES) {
      const owner = resolveQueryOwner(page.query);
      expect(owner, `ADMIN_PAGES "${page.query}"`).not.toBeNull();
      expect(PRODUCT_MODULE_IDS).toContain(owner);
    }

    const seenTabTuples = new Set<string>();
    for (const row of TAB_COVERAGE) {
      for (const label of row.labels) {
        const tupleKey = `${row.screen}::${row.query ?? ""}::${row.tabList}::${label}`;
        expect(seenTabTuples.has(tupleKey), `duplicate TAB_COVERAGE tuple ${tupleKey}`).toBe(false);
        seenTabTuples.add(tupleKey);
        const baseOwner = row.query ? resolveQueryOwner(row.query) : SCREEN_OWNER_BY_ID[row.screen as ScreenId];
        expect(baseOwner, `TAB_COVERAGE row ${tupleKey}`).not.toBeNull();
        expect(PRODUCT_MODULE_IDS).toContain(baseOwner);
      }
    }
  });

  it("rule 3: every source address in legacyRoutes.ts and ROUTE_SCHEMA_V1.legacyAddresses resolves to a canonical single-owner destination and valid rail item", () => {
    const legacyRewriteSources: string[] = [
      "screen=path_analysis&src=192.0.2.10",
      "screen=offline_analysis",
      "screen=policy&tab=lookup&src=192.0.2.10",
      "screen=policy&tab=offline",
      "screen=policy&tab=offline-analysis",
      "screen=policy&tab=installation",
      "screen=operations&tab=changes&device_id=dev-1",
      "screen=operations&tab=diagnostics&device_id=dev-1",
      "screen=operations&tab=platform-status",
      "screen=operations&tab=health&focus=platform",
      "screen=operations&tab=schedules",
      "screen=administration&tab=job-logs",
      "screen=administration&job=job-1",
      "screen=administration&tab=system",
      "screen=administration&tab=platform&section=system",
      "screen=administration&tab=platform&section=scheduled-jobs",
      ...Object.keys(LEGACY_ADMIN_TABS).map((tab) => `screen=administration&tab=${tab}`),
    ];

    for (const source of legacyRewriteSources) {
      const rewritten = rewriteLegacyRoute(source);
      expect(rewritten, `legacy source "${source}" must rewrite`).not.toBeNull();
      expect(rewriteLegacyRoute(rewritten!), `rewritten "${rewritten}" must already be canonical`).toBeNull();
      const owner = resolveQueryOwner(rewritten!);
      expect(owner, `rewritten "${rewritten}" from "${source}" must have a valid owner`).not.toBeNull();
      expect(PRODUCT_MODULE_IDS).toContain(owner);
      const { screen } = screenFromSearch(rewritten!);
      expect(resolveRouteOwner(screen, `?${rewritten}`)).toBe(owner);
      expect(activeRailItemId(screen, `?${rewritten}`, { canViewEngineeringSurfaces: true })).toBeTruthy();
    }

    // Verify every legacyAddresses entry declared across ROUTE_SCHEMA_V1 resolves to that schema entry's owner
    for (const entry of ROUTE_SCHEMA_V1) {
      for (const rawAddr of entry.legacyAddresses) {
        const instantiated = rawAddr.replace(":id", "opaque-1");
        if (instantiated === "/") {
          expect(entry.owner).toBe("shell");
          continue;
        }
        if (instantiated.startsWith("/devices/")) {
          expect(entry.owner).toBe("inventory");
          continue;
        }
        if (instantiated === "/compliance") {
          expect(entry.owner).toBe("inventory");
          continue;
        }
        if (instantiated === "/backups") {
          expect(entry.owner).toBe("recovery");
          continue;
        }
        const rewritten = rewriteLegacyRoute(instantiated) ?? instantiated.replace(/^\?/, "");
        expect(resolveQueryOwner(rewritten), `schema legacy address "${rawAddr}"`).toBe(entry.owner);
      }
    }
  });

  it("rule 4: reserved `change` fence holds — zero active NAV_LEAVES, rails, switcher entries, or screens are assigned to `change`", () => {
    for (const leaf of NAV_LEAVES) {
      expect(LEAF_OWNERS.get(leaf.id)).not.toBe("change");
    }
    for (const id of SCREEN_IDS) {
      expect(SCREEN_OWNER_BY_ID[id]).not.toBe("change");
    }
    expect(visibleSwitcherModules({ entitledModules: ["inventory", "policy", "operations", "recovery", "change"] }).map((m) => m.id))
      .not.toContain("change");
    expect(CHANGE_MANIFEST.id).toBe("change");
    expect(CHANGE_MANIFEST.reserved).toBe(true);
    expect(CHANGE_MANIFEST.screens).toEqual([]);
    expect(CHANGE_MANIFEST.railEntries).toEqual([]);
  });

  it("§3.2 & §9 row 6: every active business module has a flat 3-6 item rail matching its manifest 1:1, switcher lists entitled_modules only, and Administration splits into Fleet setup and Platform and access", () => {
    const manifestsByModule = {
      inventory: INVENTORY_MANIFEST,
      policy: POLICY_MANIFEST,
      operations: OPERATIONS_MANIFEST,
      recovery: RECOVERY_MANIFEST,
    } as const;

    for (const mod of ACTIVE_BUSINESS_MODULE_IDS) {
      const rail = MODULE_RAILS[mod];
      expect(rail.length, `${mod} rail length`).toBeGreaterThanOrEqual(3);
      // Operations holds a seventh entry, Rule changes (the Product Owner's request of 2026-12-26); Policy a seventh, Rule activity (2026-12-30).
      expect(rail.length, `${mod} rail length`).toBeLessThanOrEqual(mod === "operations" || mod === "policy" ? 7 : 6);

      const manifest = manifestsByModule[mod];
      expect(
        rail.map((r) => ({
          id: r.id,
          label: r.label,
          canonicalPath: r.canonicalPath,
          legacyHref: r.legacyHref,
          screen: r.screen,
        })),
      ).toEqual(manifest.railEntries);
      for (const r of rail) {
        expect(r.href).toBe(r.canonicalPath);
      }
    }

    // Switcher lists strictly entitled_modules in contract order
    expect(visibleSwitcherModules({ entitledModules: ["recovery", "inventory"] }).map((m) => m.id)).toEqual([
      "inventory",
      "recovery",
    ]);
    expect(visibleSwitcherModules({ entitledModules: [] })).toEqual([]);

    // Administration split: Fleet setup vs Platform and access, Delivery plan gated strictly by canViewEngineeringSurfaces
    expect(ADMIN_SECTIONS.map((s) => [s.id, s.label])).toEqual([
      ["fleet-setup", "Fleet setup"],
      ["platform-access", "Platform and access"],
    ]);
    const customerAdmin = visibleAdminSections({ canViewEngineeringSurfaces: false });
    expect(customerAdmin[0].items.map((i) => i.label)).toEqual(["Device registry", "Collection and intake"]);
    expect(customerAdmin[1].items.map((i) => i.label)).toEqual([
      "Access and identity",
      "Notifications and logging",
      "Platform status",
      "Audit log",
    ]);
    const aiviewAdmin = visibleAdminSections({ canViewEngineeringSurfaces: true });
    expect(aiviewAdmin[1].items.map((i) => i.label)).toContain("Delivery plan");
  });

  it("§6.3: schema v1 route registry and typed cross-module deep-link builders match module manifests and validate handoff params", () => {
    expect(ROUTE_SCHEMA_VERSION).toBe(1);
    const schemaOwners = new Set(ROUTE_SCHEMA_V1.map((entry) => entry.owner));
    expect([...schemaOwners].sort()).toEqual([...PRODUCT_MODULE_IDS].sort());

    const activeManifests = [INVENTORY_MANIFEST, POLICY_MANIFEST, OPERATIONS_MANIFEST, RECOVERY_MANIFEST];
    for (const manifest of activeManifests) {
      const schemaEntry = ROUTE_SCHEMA_V1.find((e) => e.owner === manifest.id);
      expect(schemaEntry, `schema entry for ${manifest.id}`).toBeDefined();
      for (const rail of manifest.railEntries) {
        expect(schemaEntry!.canonicalPaths).toContain(rail.canonicalPath);
        expect(resolveQueryOwner(rail.legacyHref)).toBe(manifest.id);
      }
    }

    const builtLinks: ReadonlyArray<readonly [string, ProductModuleId]> = [
      [inventoryDeviceHref("dev-opaque-1", { handoff: { from: "recovery" } }), "inventory"],
      [inventoryDeviceHref("dev-opaque-1", { rootRelative: true }), "inventory"],
      [inventoryConfigChangesHref("dev-opaque-1", { from: "recovery" }), "inventory"],
      [inventoryDeviceLogsHref("dev-opaque-1", { logDay: "2026-12-07", handoff: { from: "operations" } }), "inventory"],
      [policyForDeviceHref("dev-opaque-1", { handoff: { from: "inventory" } }), "policy"],
      [changesForDeviceHref("dev-opaque-1", { standard: true, handoff: { from: "operations" } }), "policy"],
      [operationsClusterReadinessHref("CLS-ROMEO-01", { from: "inventory" }), "operations"],
      [operationsJobsHref({ jobId: "job-opaque-1" }, { from: "policy" }), "operations"],
      [recoveryBackupsHref("CLS-ROMEO-01", { from: "inventory" }), "recovery"],
      [shellReportsHref({ template: "LIC-01" }, { from: "inventory" }), "shell"],
      [shellAdminHref({ tab: "registry", section: "credentials" }, { from: "recovery" }), "shell"],
      [moduleEntryHref("inventory"), "inventory"],
      [moduleEntryHref("policy"), "policy"],
      [moduleEntryHref("operations"), "operations"],
      [moduleEntryHref("recovery"), "recovery"],
      [moduleEntryHref("shell"), "shell"],
    ];
    for (const [href, expectedOwner] of builtLinks) {
      expect(resolveQueryOwner(href), `builder href ${href}`).toBe(expectedOwner);
      const validation = validateCanonicalDeepLink(href);
      expect(validation.valid, `${href}: ${validation.errors.join(", ")}`).toBe(true);
      expect(validation.owner).toBe(expectedOwner);
    }

    // Handoff validation (§6.2): `from` accepts only active ProductModuleId; `correlation_id` accepts only UUID.
    const validUuid = "11111111-2222-4333-8444-555555555555";
    expect(isValidFromModule("recovery")).toBe(true);
    expect(isValidFromModule("evil_module")).toBe(false);
    expect(parseFromModule("?screen=inventory&from=recovery")).toBe("recovery");
    expect(parseFromModule("?screen=inventory&from=change")).toBeNull();
    expect(parseFromModule("?screen=inventory&from=evil")).toBeNull();
    expect(isValidCorrelationId(validUuid)).toBe(true);
    expect(isValidCorrelationId("not-a-uuid")).toBe(false);
    expect(parseCorrelationId(`?screen=policy&correlation_id=${validUuid}`)).toBe(validUuid);
    expect(parseCorrelationId("?screen=policy&correlation_id=bad")).toBeNull();

    expect(withHandoffParams("?screen=policy&device_id=dev-1", { from: "inventory", correlationId: validUuid }))
      .toBe(`?screen=policy&device_id=dev-1&from=inventory&correlation_id=${validUuid}`);
    expect(withHandoffParams("?screen=policy&device_id=dev-1", { correlationId: "invalid" }))
      .toBe("?screen=policy&device_id=dev-1");
    expect(() => inventoryDeviceHref("   ")).toThrow(/Invalid opaque identifier/);
  });
});
