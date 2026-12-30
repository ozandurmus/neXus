import type { IconName } from "../ui-kit/Icon";
import {
  ACTIVE_BUSINESS_MODULE_IDS,
  PRODUCT_MODULE_DISPLAY_NAMES,
  PRODUCT_MODULE_SHORT_NAMES,
  isActiveBusinessModuleId,
  parseEntitledModules,
  type ActiveBusinessModuleId,
  type ProductModuleId,
} from "../contracts/modules";
import type { ScreenId } from "../contracts/screens";
import { engineeringGranted } from "./actionAccess";
import { type AdminGroupSlug, rewriteToCanonicalUrl } from "./legacyRoutes";

/**
 * Overwatch modular navigation model (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 1-3, 6, 9 rows 6-7;
 * UI_DESIGN_LANGUAGE_V2.md section 3):
 *
 * - Top-of-rail ModuleSwitcher listing strictly the session's server-computed `entitled_modules`
 *   (unentitled business modules are hidden; reserved `change` is omitted).
 * - Flat 1-level rail of 3-6 items per active business module (zero nested accordions), emitting
 *   canonical `/m/<module>/<entry>` URLs.
 * - Thin shell entries: Home (`/home`), Reports (`/reports` when `canReadReports`), and Administration
 *   (`/admin/<page>`) separated above the footer by a 1 px hairline and split into two sections:
 *   Fleet setup and Platform and access (`Delivery plan` omitted unless `canViewEngineeringSurfaces` is true).
 * - Zero role-token checks in frontend code (`NoRoleConditionalRenderingInFrontendTest` / AG-J3).
 */

/** How an Administration page reads for a session that may not use it: listed, with a lock. */
export type NavLock = "adminRead";

export type AdminSectionId = "fleet-setup" | "platform-access";

export interface NavLeaf {
  readonly id: string;
  readonly label: string;
  readonly screen: ScreenId;
  readonly href: string;
  readonly legacyHref: string;
  readonly owner: Exclude<ProductModuleId, "change">;
  readonly railId: string;
  readonly adminSection?: AdminSectionId;
  /** Legacy plane hint used only when `entitledModules` is absent in older partial unit-test fixtures. */
  readonly requiredPlane?: string;
  /** Listed for every session; drawn locked when the session lacks the administration-read grant. */
  readonly lock?: NavLock;
  /** Engineering surface (UD-6): omitted completely unless the server's engineering-visibility flag is true. */
  readonly engineeringOnly?: boolean;
}

export interface NavSessionGrants {
  readonly entitledModules?: readonly string[];
  readonly canReadReports?: boolean;
  readonly canReadAdministration?: boolean;
  readonly canViewEngineeringSurfaces?: boolean;
  readonly permissions?: readonly string[];
}

export interface SwitcherModuleItem {
  readonly id: ActiveBusinessModuleId;
  readonly label: string;
  readonly displayName: string;
  readonly icon: IconName;
  readonly defaultHref: string;
}

export interface FlatRailItem {
  readonly id: string;
  readonly label: string;
  readonly icon: IconName;
  readonly canonicalPath: string;
  readonly href: string;
  readonly legacyHref: string;
  readonly screen: ScreenId;
  readonly lock?: NavLock;
  readonly engineeringOnly?: boolean;
}

export interface AdminRailSection {
  readonly id: AdminSectionId;
  readonly label: string;
  readonly items: readonly FlatRailItem[];
}

export interface SubContextItem {
  readonly id: string;
  readonly label: string;
  readonly href: string;
  readonly leafId: string;
}

export const MODULE_SWITCHER_ITEMS: readonly SwitcherModuleItem[] = [
  {
    id: "inventory",
    label: PRODUCT_MODULE_SHORT_NAMES.inventory,
    displayName: PRODUCT_MODULE_DISPLAY_NAMES.inventory,
    icon: "devices",
    defaultHref: "/m/inventory/devices",
  },
  {
    id: "policy",
    label: PRODUCT_MODULE_SHORT_NAMES.policy,
    displayName: PRODUCT_MODULE_DISPLAY_NAMES.policy,
    icon: "policy",
    defaultHref: "/m/policy/rules",
  },
  {
    id: "operations",
    label: PRODUCT_MODULE_SHORT_NAMES.operations,
    displayName: PRODUCT_MODULE_DISPLAY_NAMES.operations,
    icon: "operations",
    defaultHref: "/m/operations/ha",
  },
  {
    id: "recovery",
    label: PRODUCT_MODULE_SHORT_NAMES.recovery,
    displayName: PRODUCT_MODULE_DISPLAY_NAMES.recovery,
    icon: "backup",
    defaultHref: "/m/recovery/fleet",
  },
];

/** Flat 3-6 item rail per active business module (zero nested accordions, 1:1 with `src/product-modules/<M>/manifest.ts`). */
export const MODULE_RAILS: Readonly<Record<ActiveBusinessModuleId, readonly FlatRailItem[]>> = {
  inventory: [
    { id: "devices", label: "Devices", icon: "devices", canonicalPath: "/m/inventory/devices", href: "/m/inventory/devices", legacyHref: "?screen=inventory", screen: "inventory" },
    { id: "lifecycle", label: "Lifecycle and security", icon: "compliance", canonicalPath: "/m/inventory/lifecycle", href: "/m/inventory/lifecycle", legacyHref: "?screen=inventory&view=lifecycle", screen: "inventory" },
    { id: "compliance", label: "Compliance", icon: "compliance", canonicalPath: "/m/inventory/compliance", href: "/m/inventory/compliance", legacyHref: "?screen=compliance", screen: "compliance" },
    { id: "labels", label: "Labels", icon: "list", canonicalPath: "/m/inventory/labels", href: "/m/inventory/labels", legacyHref: "?screen=inventory&view=labels", screen: "inventory" },
  ],
  policy: [
    { id: "policy", label: "Policy", icon: "policy", canonicalPath: "/m/policy/rules", href: "/m/policy/rules", legacyHref: "?screen=policy", screen: "policy" },
    { id: "trace", label: "Trace", icon: "route", canonicalPath: "/m/policy/trace", href: "/m/policy/trace", legacyHref: "?screen=trace", screen: "trace" },
    { id: "changes", label: "Changes and install", icon: "clock", canonicalPath: "/m/policy/changes", href: "/m/policy/changes", legacyHref: "?screen=changes", screen: "changes" },
    { id: "rule-usage", label: "Rule object usage", icon: "rows", canonicalPath: "/m/policy/rule-usage", href: "/m/policy/rule-usage", legacyHref: "?screen=rule_usage", screen: "rule_usage" },
    { id: "rule-activity", label: "Rule activity", icon: "list", canonicalPath: "/m/policy/rule-activity", href: "/m/policy/rule-activity", legacyHref: "?screen=rule_activity", screen: "rule_activity" },
    { id: "zone-matrix", label: "Zone matrix", icon: "grid", canonicalPath: "/m/policy/zone-matrix", href: "/m/policy/zone-matrix", legacyHref: "?screen=zone_matrix", screen: "zone_matrix" },
    { id: "cutover", label: "Cutover impact", icon: "operations", canonicalPath: "/m/policy/cutover", href: "/m/policy/cutover", legacyHref: "?screen=cutover", screen: "cutover" },
  ],
  operations: [
    { id: "operations-ha", label: "HA and failover", icon: "operations", canonicalPath: "/m/operations/ha", href: "/m/operations/ha", legacyHref: "?screen=operations", screen: "operations" },
    { id: "operations-jobs", label: "Jobs", icon: "list", canonicalPath: "/m/operations/jobs", href: "/m/operations/jobs", legacyHref: "?screen=operations&tab=jobs", screen: "operations" },
    { id: "operations-health", label: "Device health", icon: "devices", canonicalPath: "/m/operations/health", href: "/m/operations/health", legacyHref: "?screen=operations&tab=health", screen: "operations" },
    { id: "operations-rule-changes", label: "Rule changes", icon: "policy", canonicalPath: "/m/change/rule-jobs", href: "/m/change/rule-jobs", legacyHref: "?screen=rule_changes", screen: "rule_changes" },
    { id: "operations-automation", label: "Automation and routes", icon: "config", canonicalPath: "/m/operations/automation", href: "/m/operations/automation", legacyHref: "?screen=operations&tab=routes", screen: "operations" },
    { id: "operations-diagnostics", label: "Diagnostics and support", icon: "tools", canonicalPath: "/m/operations/diagnostics", href: "/m/operations/diagnostics", legacyHref: "?screen=diagnostics", screen: "diagnostics" },
    { id: "operations-forensics", label: "Forensic tools", icon: "search", canonicalPath: "/m/operations/forensics", href: "/m/operations/forensics", legacyHref: "?screen=packet_analysis", screen: "packet_analysis" },
  ],
  recovery: [
    { id: "recovery-fleet", label: "Backup fleet", icon: "backup", canonicalPath: "/m/recovery/fleet", href: "/m/recovery/fleet", legacyHref: "?screen=backups", screen: "backups" },
    { id: "recovery-deviations", label: "Deviations and anomalies", icon: "warning", canonicalPath: "/m/recovery/deviations", href: "/m/recovery/deviations", legacyHref: "?screen=backups&section=deviations", screen: "backups" },
    { id: "recovery-retention", label: "Retention and quotas", icon: "config", canonicalPath: "/m/recovery/retention", href: "/m/recovery/retention", legacyHref: "?screen=backups&section=retention", screen: "backups" },
    { id: "recovery-jobs", label: "Recovery and jobs", icon: "operations", canonicalPath: "/m/recovery/jobs", href: "/m/recovery/jobs", legacyHref: "?screen=backups&section=jobs", screen: "backups" },
  ],
};

export const SHELL_HOME_ITEM: FlatRailItem = {
  id: "overview",
  label: "Home",
  icon: "grid",
  canonicalPath: "/home",
  href: "/home",
  legacyHref: "?screen=overview",
  screen: "overview",
};

export const SHELL_REPORTS_ITEM: FlatRailItem = {
  id: "reports",
  label: "Reports",
  icon: "report",
  canonicalPath: "/reports",
  href: "/reports",
  legacyHref: "?screen=reports",
  screen: "reports",
};

/**
 * Administration split into two sections (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 2.1, Council D8 + UD-6):
 * - Fleet setup: Device registry, Collection and intake (Scheduled jobs + Event trigger).
 * - Platform and access: Access and identity, Notifications and logging, Platform status, Audit log,
 *   plus engineering-only Delivery plan (omitted completely unless `canViewEngineeringSurfaces` is true).
 */
export const ADMIN_SECTIONS: readonly AdminRailSection[] = [
  {
    id: "fleet-setup",
    label: "Fleet setup",
    items: [
      { id: "admin-registry", label: "Device registry", icon: "devices", canonicalPath: "/admin/registry", href: "/admin/registry", legacyHref: "?screen=administration&tab=registry", screen: "administration" },
      { id: "admin-collection", label: "Collection and intake", icon: "clock", canonicalPath: "/admin/collection", href: "/admin/collection", legacyHref: "?screen=administration&tab=scheduled-jobs", screen: "administration" },
    ],
  },
  {
    id: "platform-access",
    label: "Platform and access",
    items: [
      { id: "admin-access", label: "Access and identity", icon: "lock", canonicalPath: "/admin/access", href: "/admin/access", legacyHref: "?screen=administration&tab=access", screen: "administration", lock: "adminRead" },
      { id: "admin-platform", label: "Notifications and logging", icon: "bell", canonicalPath: "/admin/platform", href: "/admin/platform", legacyHref: "?screen=administration&tab=platform", screen: "administration", lock: "adminRead" },
      { id: "admin-platform-status", label: "Platform status", icon: "info", canonicalPath: "/admin/platform-status", href: "/admin/platform-status", legacyHref: "?screen=administration&tab=platform-status", screen: "administration" },
      { id: "admin-audit", label: "Audit log", icon: "list", canonicalPath: "/admin/audit", href: "/admin/audit", legacyHref: "?screen=administration&tab=audit", screen: "administration", lock: "adminRead" },
      { id: "admin-product", label: "Delivery plan", icon: "rows", canonicalPath: "/admin/product", href: "/admin/product", legacyHref: "?screen=administration&tab=product", screen: "administration", engineeringOnly: true },
    ],
  },
];

const adminLeaf = (
  slug: AdminGroupSlug,
  canonicalPath: string,
  label: string,
  adminSection: AdminSectionId,
  railId: string,
  lock?: NavLock,
  engineeringOnly?: boolean,
): NavLeaf => ({
  id: `admin-${slug}`,
  label,
  screen: "administration",
  href: canonicalPath,
  legacyHref: `?screen=administration&tab=${slug}`,
  owner: "shell",
  railId,
  adminSection,
  lock,
  engineeringOnly,
});

/**
 * Exhaustive 32-leaf destination catalog (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 2.1 rows 1-30, Labels,
 * PO_DECISION_RECORD_2026_12_23_FIREWALL_AND_POLICY_LABELS.md, and Tufin query,
 * PO_DECISION_RECORD_2026_12_23_ACCESS_PATH_REPORT_TUFIN_BACKED.md).
 * Every existing screen and tab destination remains addressable and searchable with zero lost capability.
 */
export const NAV_LEAVES: readonly NavLeaf[] = [
  { id: "overview", label: "Home", screen: "overview", href: "/home", legacyHref: "?screen=overview", owner: "shell", railId: "overview" },
  { id: "devices", label: "Devices", screen: "inventory", href: "/m/inventory/devices", legacyHref: "?screen=inventory", owner: "inventory", railId: "devices", requiredPlane: "Devices" },
  { id: "lifecycle", label: "Lifecycle and security", screen: "inventory", href: "/m/inventory/lifecycle", legacyHref: "?screen=inventory&view=lifecycle", owner: "inventory", railId: "lifecycle", requiredPlane: "Devices" },
  { id: "compliance", label: "Compliance", screen: "compliance", href: "/m/inventory/compliance", legacyHref: "?screen=compliance", owner: "inventory", railId: "compliance", requiredPlane: "Compliance" },
  { id: "labels", label: "Labels", screen: "inventory", href: "/m/inventory/labels", legacyHref: "?screen=inventory&view=labels", owner: "inventory", railId: "labels", requiredPlane: "Devices" },
  { id: "policy", label: "Policy", screen: "policy", href: "/m/policy/rules", legacyHref: "?screen=policy", owner: "policy", railId: "policy", requiredPlane: "Policy" },
  { id: "trace", label: "Trace", screen: "trace", href: "/m/policy/trace", legacyHref: "?screen=trace", owner: "policy", railId: "trace" },
  { id: "changes", label: "Changes", screen: "changes", href: "/m/policy/changes", legacyHref: "?screen=changes", owner: "policy", railId: "changes" },
  { id: "operations-policy-install", label: "Policy installation status", screen: "changes", href: "/m/policy/changes?view=install", legacyHref: "?screen=operations&tab=policy-install", owner: "policy", railId: "changes" },
  { id: "rule-usage", label: "Rule object usage", screen: "rule_usage", href: "/m/policy/rule-usage", legacyHref: "?screen=rule_usage", owner: "policy", railId: "rule-usage", requiredPlane: "Policy" },
  { id: "rule-activity", label: "Rule activity", screen: "rule_activity", href: "/m/policy/rule-activity", legacyHref: "?screen=rule_activity", owner: "policy", railId: "rule-activity", requiredPlane: "Policy" },
  { id: "zone-matrix", label: "Zone matrix", screen: "zone_matrix", href: "/m/policy/zone-matrix", legacyHref: "?screen=zone_matrix", owner: "policy", railId: "zone-matrix", requiredPlane: "Policy" },
  { id: "cutover", label: "Cutover impact", screen: "cutover", href: "/m/policy/cutover", legacyHref: "?screen=cutover", owner: "policy", railId: "cutover", requiredPlane: "Policy" },
  { id: "backups", label: "Backups", screen: "backups", href: "/m/recovery/fleet", legacyHref: "?screen=backups", owner: "recovery", railId: "recovery-fleet" },
  { id: "operations-ha", label: "HA and failover", screen: "operations", href: "/m/operations/ha", legacyHref: "?screen=operations", owner: "operations", railId: "operations-ha" },
  { id: "operations-jobs", label: "Jobs", screen: "operations", href: "/m/operations/jobs", legacyHref: "?screen=operations&tab=jobs", owner: "operations", railId: "operations-jobs" },
  { id: "operations-health", label: "Device health", screen: "operations", href: "/m/operations/health", legacyHref: "?screen=operations&tab=health", owner: "operations", railId: "operations-health" },
  { id: "rule-changes", label: "Rule changes", screen: "rule_changes", href: "/m/change/rule-jobs", legacyHref: "?screen=rule_changes", owner: "operations", railId: "operations-rule-changes" },
  { id: "operations-routes", label: "Static routes", screen: "operations", href: "/m/operations/automation?tab=routes", legacyHref: "?screen=operations&tab=routes", owner: "operations", railId: "operations-automation" },
  { id: "operations-script-execution", label: "Script execution", screen: "operations", href: "/m/operations/automation?tab=scripts", legacyHref: "?screen=operations&tab=script-execution", owner: "operations", railId: "operations-automation" },
  { id: "operations-event-trigger", label: "Event trigger", screen: "operations", href: "/admin/collection?section=event-trigger", legacyHref: "?screen=operations&tab=event-trigger", owner: "shell", railId: "admin-collection", adminSection: "fleet-setup" },
  { id: "reports", label: "Reports", screen: "reports", href: "/reports", legacyHref: "?screen=reports", owner: "shell", railId: "reports" },
  { id: "tufin-query", label: "Tufin query", screen: "reports", href: "/reports?tab=tufin", legacyHref: "?screen=reports&tab=tufin", owner: "shell", railId: "reports" },
  { id: "packet-analysis", label: "Packet analysis", screen: "packet_analysis", href: "/m/operations/forensics", legacyHref: "?screen=packet_analysis", owner: "operations", railId: "operations-forensics", requiredPlane: "PacketAnalysis" },
  { id: "sanitizer", label: "Data sanitizer", screen: "sanitizer", href: "/m/operations/forensics?tab=sanitizer", legacyHref: "?screen=sanitizer", owner: "operations", railId: "operations-forensics", requiredPlane: "Sanitizer" },
  { id: "diagnostics", label: "Diagnostics", screen: "diagnostics", href: "/m/operations/diagnostics", legacyHref: "?screen=diagnostics", owner: "operations", railId: "operations-diagnostics" },
  { id: "support-bundles", label: "Support bundles", screen: "support_bundles", href: "/m/operations/diagnostics?tab=support-bundles", legacyHref: "?screen=support_bundles", owner: "operations", railId: "operations-diagnostics" },
  adminLeaf("registry", "/admin/registry", "Device registry", "fleet-setup", "admin-registry"),
  adminLeaf("access", "/admin/access", "Access and identity", "platform-access", "admin-access", "adminRead"),
  adminLeaf("scheduled-jobs", "/admin/collection", "Scheduled jobs", "fleet-setup", "admin-collection"),
  adminLeaf("platform", "/admin/platform", "Notifications and logging", "platform-access", "admin-platform", "adminRead"),
  adminLeaf("platform-status", "/admin/platform-status", "Platform status", "platform-access", "admin-platform-status"),
  adminLeaf("audit", "/admin/audit", "Audit log", "platform-access", "admin-audit", "adminRead"),
  adminLeaf("product", "/admin/product", "Delivery plan", "platform-access", "admin-product", undefined, true),
];

export interface NavGroupSummary {
  readonly id: string;
  readonly label: string;
}

/** Module or Administration container label for a leaf (used by GlobalSearch sub-labels and nav coverage tests). */
export function groupOfLeaf(leafId: string): NavGroupSummary | null {
  const leaf = NAV_LEAVES.find((l) => l.id === leafId);
  if (!leaf) return null;
  if (leaf.adminSection) {
    return { id: "administration", label: "Administration" };
  }
  if (leaf.owner === "shell") return null;
  return { id: leaf.owner, label: PRODUCT_MODULE_SHORT_NAMES[leaf.owner] };
}

/** True when engineering surfaces are permitted by the server's engineering-visibility flag (UD-6, `aiview` only). */
export function engineeringShown(session: NavSessionGrants | null | undefined): boolean {
  if (!session) return false;
  return engineeringGranted(session.permissions, session.canViewEngineeringSurfaces);
}

/** True when the session may open Reports (`can_read_reports` from `GET /session/status`). */
export function reportsShown(session: NavSessionGrants | null | undefined): boolean {
  if (!session || typeof session.canReadReports !== "boolean") return true;
  return session.canReadReports;
}

/**
 * Business modules entitled for this session.
 * - When `session.entitledModules` is defined (all live sessions through `AuthGate`), reads strictly `parseEntitledModules`
 *   with zero plane or role heuristics.
 * - When `session` is null (previews / unwrapped layout tests) or a legacy partial test fixture omits `entitledModules`,
 *   derives a display fallback from planes without reading any role token.
 */
export function entitledBusinessModules(session: NavSessionGrants | null | undefined): readonly ActiveBusinessModuleId[] {
  if (!session) return ACTIVE_BUSINESS_MODULE_IDS;
  if (session.entitledModules !== undefined) {
    return parseEntitledModules(session.entitledModules);
  }
  const perms = session.permissions;
  if (!perms || perms.length === 0) return ACTIVE_BUSINESS_MODULE_IDS;
  const out: ActiveBusinessModuleId[] = [];
  if (perms.includes("Devices") || perms.includes("Config") || perms.includes("Compliance")) out.push("inventory");
  if (perms.includes("Policy")) out.push("policy");
  out.push("operations");
  out.push("recovery");
  return out;
}

/** ModuleSwitcher items visible to the session: strictly the session's entitled active business modules. */
export function visibleSwitcherModules(session: NavSessionGrants | null | undefined): readonly SwitcherModuleItem[] {
  const entitled = new Set(entitledBusinessModules(session));
  return MODULE_SWITCHER_ITEMS.filter((item) => entitled.has(item.id));
}

function sanitizerPermitted(session: NavSessionGrants | null | undefined): boolean {
  if (!session?.permissions || session.permissions.length === 0) return true;
  return session.permissions.includes("Sanitizer");
}

function forensicsPermitted(session: NavSessionGrants | null | undefined): boolean {
  if (!session?.permissions || session.permissions.length === 0) return true;
  return session.permissions.includes("PacketAnalysis") || session.permissions.includes("Sanitizer");
}

/**
 * Rule changes is read by the administrators who prepare jobs and, masked, by the engineering persona. The session carries no
 * flag of its own for it, so the planes those roles hold stand in; the server decides every request.
 */
function ruleChangesPermitted(session: NavSessionGrants | null | undefined): boolean {
  if (!session?.permissions || session.permissions.length === 0) return true;
  return session.permissions.includes("Operations") || session.permissions.includes("Admin") || engineeringShown(session);
}

/** Flat item rail for an active business module. */
export function visibleModuleRailItems(
  moduleId: ActiveBusinessModuleId,
  session: NavSessionGrants | null | undefined,
  activeRailId = "",
): readonly FlatRailItem[] {
  return MODULE_RAILS[moduleId].filter((item) => {
    if (item.id === "operations-forensics" && item.id !== activeRailId) {
      return forensicsPermitted(session);
    }
    if (item.id === "operations-rule-changes" && item.id !== activeRailId) {
      return ruleChangesPermitted(session);
    }
    return true;
  });
}

/** Visible two-section Administration split (`Fleet setup` and `Platform and access`), omitting `Delivery plan` without the server flag. */
export function visibleAdminSections(session: NavSessionGrants | null | undefined): readonly AdminRailSection[] {
  const showEng = engineeringShown(session);
  return ADMIN_SECTIONS.map((section) => ({
    ...section,
    items: section.items.filter((item) => !item.engineeringOnly || showEng),
  }));
}

function resolveFromScreenAndAddress(screen: ScreenId, search: string, pathname = "/") {
  let effectivePath = pathname || "/";
  let effectiveSearch = search;
  if (search.startsWith("/")) {
    const qIdx = search.indexOf("?");
    effectivePath = qIdx >= 0 ? search.slice(0, qIdx) : search;
    effectiveSearch = qIdx >= 0 ? search.slice(qIdx) : "";
  }
  const cleanPath = effectivePath.length > 1 && effectivePath.endsWith("/") ? effectivePath.slice(0, -1) : effectivePath;
  if (cleanPath === "/") {
    const params = new URLSearchParams(effectiveSearch);
    if (!params.has("screen") && !params.has("preview") && !params.has("job")) {
      params.set("screen", screen);
      effectiveSearch = `?${params.toString()}`;
    }
  }
  return rewriteToCanonicalUrl(effectivePath, effectiveSearch);
}

/** Resolves the canonical `ProductModuleId` owner for any open screen, query string, and pathname (after legacy rewrite). */
export function resolveRouteOwner(
  screen: ScreenId,
  search: string,
  pathname = "/",
): Exclude<ProductModuleId, "change"> {
  const resolved = resolveFromScreenAndAddress(screen, search, pathname);
  return resolved.owner === "change" ? "shell" : resolved.owner;
}

/**
 * Resolves the underlying 30-leaf destination ID for `screen`, `search`, and `pathname` (preserving legacy rewrite resolution).
 */
export function activeLeafId(screen: ScreenId, search: string, pathname = "/"): string {
  return resolveFromScreenAndAddress(screen, search, pathname).leafId;
}

/**
 * Resolves the single lit flat-rail item ID (`aria-current="page"`) for `screen`, `search`, `session`, and `pathname`.
 * An engineering-only destination (`admin-product`) never lights for a session without `canViewEngineeringSurfaces`
 * (Administration falls back to `admin-registry`, so the rail lights `admin-registry`).
 */
export function activeRailItemId(
  screen: ScreenId,
  search: string,
  session?: NavSessionGrants | null,
  pathname = "/",
): string {
  const resolved = resolveFromScreenAndAddress(screen, search, pathname);
  if (resolved.leafId === "admin-product" && !engineeringShown(session)) {
    return "admin-registry";
  }
  return resolved.railId;
}

/** True when `railItemId` belongs to the two-section Administration console. */
export function isAdminRailItemId(railItemId: string): boolean {
  return ADMIN_SECTIONS.some((s) => s.items.some((i) => i.id === railItemId));
}

/**
 * Picks which entitled business module's flat 3-6 item rail is currently shown below the switcher:
 * 1. If the open route belongs to an entitled business module, that module is shown.
 * 2. Otherwise (when viewing Home, Reports, Administration, or an unentitled Restricted page),
 *    prefers `lastUsedModule` if entitled, falling back to the first entitled business module (or `null` if none).
 */
export function selectedBusinessModule(
  routeOwner: ProductModuleId,
  session: NavSessionGrants | null | undefined,
  lastUsedModule: ActiveBusinessModuleId | null,
): ActiveBusinessModuleId | null {
  const entitled = entitledBusinessModules(session);
  if (entitled.length === 0) return null;
  if (isActiveBusinessModuleId(routeOwner) && entitled.includes(routeOwner)) {
    return routeOwner;
  }
  if (lastUsedModule && entitled.includes(lastUsedModule)) {
    return lastUsedModule;
  }
  return entitled[0];
}

/**
 * Secondary sub-context switcher links for consolidated flat rail entries whose underlying screens
 * are merged in Step 8 (ensuring every one of the 30 destinations stays 1 click away with zero lost capability).
 */
export function subContextItemsFor(
  railItemId: string,
  session: NavSessionGrants | null | undefined,
): readonly SubContextItem[] {
  switch (railItemId) {
    // `changes` (Changes and install) is one screen with three in-page tabs since step 8b; Diagnostics and
    // Forensic tools are tabbed pages since step 8d: no secondary bar for them.
    case "admin-collection":
      return [
        { id: "scheduled-jobs", label: "Scheduled jobs", href: "/admin/collection", leafId: "admin-scheduled-jobs" },
        { id: "event-trigger", label: "Event trigger", href: "/admin/collection?section=event-trigger", leafId: "operations-event-trigger" },
      ];
    default:
      return [];
  }
}

/**
 * Whether a 30-leaf catalog entry is visible to the session (used by GlobalSearch and PlatformHealthIndicator).
 * Accepts either a `NavSessionGrants` object or a legacy `readonly string[]` plane list.
 */
export function leafShown(
  leaf: NavLeaf,
  sessionOrPermissions: NavSessionGrants | readonly string[] | null | undefined,
  activeId = "",
): boolean {
  const session: NavSessionGrants | null | undefined = Array.isArray(sessionOrPermissions)
    ? { permissions: sessionOrPermissions }
    : (sessionOrPermissions as NavSessionGrants | null | undefined);

  if (leaf.engineeringOnly) return engineeringShown(session);
  if (leaf.screen === "reports") return reportsShown(session);

  if (leaf.owner !== "shell") {
    if (session && session.entitledModules !== undefined) {
      const entitled = parseEntitledModules(session.entitledModules);
      if (!entitled.includes(leaf.owner)) return false;
      if (leaf.id === "rule-changes" && leaf.id !== activeId) return ruleChangesPermitted(session);
      if (leaf.id === "sanitizer" && leaf.id !== activeId) return sanitizerPermitted(session);
      if (leaf.id === "packet-analysis" && leaf.id !== activeId) {
        return !session.permissions || session.permissions.length === 0 || session.permissions.includes("PacketAnalysis");
      }
      return true;
    }
    const perms = session?.permissions;
    const restricted = Boolean(perms && perms.length > 0);
    return !restricted || !leaf.requiredPlane || perms!.includes(leaf.requiredPlane) || leaf.id === activeId;
  }

  return true;
}

/**
 * Presentation-only lock indicator on customer Administration pages when the session lacks `canReadAdministration`.
 * `Delivery plan` is never locked: it is omitted completely for customer sessions (`leafShown` / `visibleAdminSections`).
 */
export function leafLocked(
  leaf: { readonly lock?: NavLock },
  session: NavSessionGrants | null | undefined,
): boolean {
  if (!leaf.lock || !session) return false;
  return !session.canReadAdministration;
}
