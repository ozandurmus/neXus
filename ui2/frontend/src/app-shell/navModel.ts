import type { IconName } from "../ui-kit/Icon";
import type { ScreenId } from "../ui-kit/types";
import { engineeringGranted } from "../ui-kit/actionAccess";
import { ADMIN_GROUP_SLUGS, LEGACY_ADMIN_TABS, rewriteLegacyRoute, type AdminGroupSlug } from "../ui-kit/legacyRoutes";

/**
 * The one navigation model (NAVIGATION_REDESIGN_2026_11_12.md, PO approved 2026-11-12). The expanded sidebar, the folded
 * icons and the narrow drawer are three renderings of this list; nothing else lists a destination.
 *
 * Nine top-level entries in the order of the product principle (SEE, VERIFY, TRACE, RECOVER, OPERATE; the words are no
 * longer printed), as amended by the PO on 2026-11-13: Overview, Devices, Policy and changes, Compliance and security,
 * Backups, Operations, Reports, Tools, Administration. A domain with one screen is a link, a domain with several is a group that opens in place (D-NAV3).
 * One level of nesting. A label is the heading of the screen, or the tab on that screen, that the entry opens.
 *
 * Everything here is pure: what is listed for a plane list, and which single entry is lit for an address.
 */

/** How an Administration page reads for a session that may not use it: listed, with a lock (UI review 2026-11-05). */
export type NavLock = "adminRead";

export interface NavLeaf {
  readonly id: string;
  readonly label: string;
  readonly screen: ScreenId;
  readonly href: string;
  /** Listed only when the session's plane list holds this plane, or the leaf is the lit entry. */
  readonly requiredPlane?: string;
  /** Listed for every session; drawn locked when the session lacks the grant. Never hides the entry. */
  readonly lock?: NavLock;
  /** An engineering surface (PO 2026-12-07): listed only for a session whose plane list names Engineering, never as the lit entry. */
  readonly engineeringOnly?: boolean;
}

export interface NavLink extends NavLeaf {
  readonly kind: "link";
  readonly icon: IconName;
}

export interface NavGroup {
  readonly kind: "group";
  readonly id: string;
  readonly label: string;
  readonly icon: IconName;
  readonly children: readonly NavLeaf[];
}

export type NavEntry = NavLink | NavGroup;

const adminPage = (slug: AdminGroupSlug, label: string, lock?: NavLock, engineeringOnly?: boolean): NavLeaf =>
  ({ id: `admin-${slug}`, label, screen: "administration", href: `?screen=administration&tab=${slug}`, lock, engineeringOnly });

export const NAV_ENTRIES: readonly NavEntry[] = [
  { kind: "link", id: "overview", label: "Overview", icon: "grid", screen: "overview", href: "?screen=overview" },
  // Devices is a first-class top-level entry (D-NAV4).
  { kind: "link", id: "devices", label: "Devices", icon: "devices", screen: "inventory", href: "?screen=inventory", requiredPlane: "Devices" },
  { kind: "group", id: "policy-changes", label: "Policy and changes", icon: "policy", children: [
    { id: "policy", label: "Policy", screen: "policy", href: "?screen=policy", requiredPlane: "Policy" },
    // The path query follows the inventory read (open to every signed-in role, masked for aiview): no plane gate.
    { id: "trace", label: "Trace", screen: "trace", href: "?screen=trace" },
    { id: "changes", label: "Changes", screen: "changes", href: "?screen=changes" },
    // Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md, PO 2026-11-13): which of one rule's objects carried traffic in an
    // uploaded log export. It was Tools > Offline analysis; it is a question about a policy rule, so it sits here, last.
    { id: "rule-usage", label: "Rule object usage", screen: "rule_usage", href: "?screen=rule_usage", requiredPlane: "Policy" },
    // Zone matrix (ZONE_MATRIX_CONTRACT.md section 7.1): the bank's zones and their published versions. Delivery step 1
    // has the zones and the publish flow; the matrix statements arrive with step 2.
    { id: "zone-matrix", label: "Zone matrix", screen: "zone_matrix", href: "?screen=zone_matrix", requiredPlane: "Policy" },
    // Cutover impact (ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md step 1, PO 2026-11-14): a segment's uploaded logs
    // replayed against the stored policy of the firewalls its flows would cross. A policy question, next to Rule object usage.
    { id: "cutover", label: "Cutover impact", screen: "cutover", href: "?screen=cutover", requiredPlane: "Policy" },
  ] },
  { kind: "group", id: "compliance-security", label: "Compliance and security", icon: "compliance", children: [
    { id: "compliance", label: "Compliance", screen: "compliance", href: "?screen=compliance", requiredPlane: "Compliance" },
    // A view of the Devices screen (licences, end of support, vulnerabilities, Live Patch); it keeps the Devices plane.
    { id: "lifecycle", label: "Lifecycle and security", screen: "inventory", href: "?screen=inventory&view=lifecycle", requiredPlane: "Devices" },
  ] },
  { kind: "link", id: "backups", label: "Backups", icon: "backup", screen: "backups", href: "?screen=backups" },
  // Operations is the fleet's live activity (PO 2026-11-13 amendment of F1/F2): readiness, jobs, the firewalls' health.
  // Jobs stays a child of Operations (PO-NAV-8); the children are the tabs of the one screen.
  { kind: "group", id: "operations", label: "Operations", icon: "operations", children: [
    { id: "operations-ha", label: "HA and failover", screen: "operations", href: "?screen=operations" },
    { id: "operations-jobs", label: "Jobs", screen: "operations", href: "?screen=operations&tab=jobs" },
    { id: "operations-health", label: "Device health", screen: "operations", href: "?screen=operations&tab=health" },
    { id: "operations-policy-install", label: "Policy installation", screen: "operations", href: "?screen=operations&tab=policy-install" },
    { id: "operations-routes", label: "Static routes", screen: "operations", href: "?screen=operations&tab=routes" },
    { id: "operations-script-execution", label: "Script execution", screen: "operations", href: "?screen=operations&tab=script-execution" },
    { id: "operations-event-trigger", label: "Event trigger", screen: "operations", href: "?screen=operations&tab=event-trigger" },
  ] },
  // Reports below the fleet screens (PO 2026-11-13): it reads the same evidence, it is not the second question of the day.
  { kind: "link", id: "reports", label: "Reports", icon: "report", screen: "reports", href: "?screen=reports" },
  // The three ad hoc, file-in or single-device engineering tools (UI review 2026-11-05, C4), listed in place.
  { kind: "group", id: "tools", label: "Tools", icon: "tools", children: [
    { id: "packet-analysis", label: "Packet analysis", screen: "packet_analysis", href: "?screen=packet_analysis", requiredPlane: "PacketAnalysis" },
    { id: "sanitizer", label: "Data sanitizer", screen: "sanitizer", href: "?screen=sanitizer", requiredPlane: "Sanitizer" },
    { id: "diagnostics", label: "Diagnostics", screen: "diagnostics", href: "?screen=diagnostics" },
    { id: "support-bundles", label: "Support bundles", screen: "support_bundles", href: "?screen=support_bundles" },
  ] },
  // Listed for every session in every layout; a page the session may not use is locked, never hidden (amendment 6).
  { kind: "group", id: "administration", label: "Administration", icon: "admin", children: [
    adminPage("registry", "Device registry"),
    adminPage("access", "Access and identity", "adminRead"),
    // Which scheduled job families run (PO 2026-11-13 amendment): job configuration, beside the product's other settings.
    // Every signed-in role reads it and the server decides who may switch, so it has no lock.
    adminPage("scheduled-jobs", "Scheduled jobs"),
    // Renamed from "Platform" (PO 2026-11-13); the address slug stays `platform`. Both its tabs need the administration-read grant.
    adminPage("platform", "Notifications and logging", "adminRead"),
    // neXus' own storage and service pods (PO 2026-11-13 amendment). No lock: every signed-in role reads it, as it did
    // under Operations; the top bar's health indicator links here.
    adminPage("platform-status", "Platform status"),
    adminPage("audit", "Audit log", "adminRead"),
    // An engineering surface (PO 2026-12-07): listed for the aiview persona alone, hidden (not locked) for every customer role.
    adminPage("product", "Delivery plan", undefined, true),
  ] },
];

export const leavesOf = (entry: NavEntry): readonly NavLeaf[] => (entry.kind === "group" ? entry.children : [entry]);

/** Every destination, top to bottom. */
export const NAV_LEAVES: readonly NavLeaf[] = NAV_ENTRIES.flatMap(leavesOf);

/** The group that holds a leaf, or `null` for a top-level link. */
export function groupOfLeaf(leafId: string): NavGroup | null {
  for (const entry of NAV_ENTRIES) {
    if (entry.kind === "group" && entry.children.some((c) => c.id === leafId)) return entry;
  }
  return null;
}

/**
 * The single lit entry for an open screen and its address. `screen` is what the shell resolved (it knows the path
 * forms `/devices/<id>`, `/compliance`, `/backups` and the preview addresses); `search` supplies the sub-view. An old
 * address is read through the same rewrite the shell applies, so a bookmark lights the entry of its new home.
 */
export function activeLeafId(screen: ScreenId, search: string): string {
  const rewritten = rewriteLegacyRoute(search);
  const params = new URLSearchParams(rewritten ?? search);
  // An old address that moved to another screen (Operations > Platform status is an Administration page) lights the new home.
  const moved = rewritten !== null && new URLSearchParams(search).get("screen") === screen ? params.get("screen") : null;
  if (moved && moved !== screen) return activeLeafId(moved as ScreenId, rewritten!);
  switch (screen) {
    case "inventory":
    case "configuration":
      return params.get("view") === "lifecycle" ? "lifecycle" : "devices";
    case "operations": {
      const tab = params.get("tab");
      if (tab === "jobs" || tab === "queue" || tab === "history") return "operations-jobs";
      if (tab === "health") return "operations-health";
      if (tab === "policy-install") return "operations-policy-install";
      if (tab === "routes") return "operations-routes";
      if (tab === "script-execution") return "operations-script-execution";
      if (tab === "event-trigger") return "operations-event-trigger";
      if (tab === "ha") return "operations-ha";
      // A job link that names only `?job=<id>` lands on Jobs (roadmap 3.6).
      return params.get("job") ? "operations-jobs" : "operations-ha";
    }
    case "administration": {
      const tab = params.get("tab");
      if (tab && (ADMIN_GROUP_SLUGS as readonly string[]).includes(tab)) return `admin-${tab}`;
      const legacy = tab ? LEGACY_ADMIN_TABS[tab] : undefined;
      return `admin-${legacy ? legacy.group : "registry"}`;
    }
    case "packet_analysis": return "packet-analysis";
    case "rule_usage": return "rule-usage";
    case "zone_matrix": return "zone-matrix";
    case "support_bundles": return "support-bundles";
    default: return screen;
  }
}

/**
 * Whether a leaf is listed. A session with no plane list is unrestricted; otherwise a leaf with a plane needs that
 * plane, or it is the lit entry itself: the reader never loses "you are here", and gains nothing else by being there
 * (a session without the Devices plane that opens Devices keeps Devices, not Lifecycle and security beside it). Planes
 * only, no role token.
 */
export function leafShown(leaf: NavLeaf, permissions: readonly string[] | undefined, activeId: string): boolean {
  if (leaf.engineeringOnly) return engineeringGranted(permissions);
  const restricted = Boolean(permissions && permissions.length > 0);
  return !restricted || !leaf.requiredPlane || permissions!.includes(leaf.requiredPlane) || leaf.id === activeId;
}

/** The list a session sees: leaves filtered by plane; a group is listed while at least one child is. `activeId` is {@link activeLeafId}. */
export function visibleEntries(permissions: readonly string[] | undefined, activeId: string): readonly NavEntry[] {
  const out: NavEntry[] = [];
  for (const entry of NAV_ENTRIES) {
    if (entry.kind === "link") {
      if (leafShown(entry, permissions, activeId)) out.push(entry);
    } else {
      const children = entry.children.filter((c) => leafShown(c, permissions, activeId));
      if (children.length > 0) out.push({ ...entry, children });
    }
  }
  return out;
}

export interface NavSessionGrants {
  readonly permissions?: readonly string[];
  readonly canReadAdministration?: boolean;
}

/**
 * Presentation only, the check the Administration screen makes for its pages: a page whose every section needs the
 * server's administration-read grant is locked without it. No session at all (previews, tests) locks nothing. The
 * Delivery plan is not locked: it is an engineering surface, absent from a customer session's list ({@link leafShown}).
 */
export function leafLocked(leaf: NavLeaf, session: NavSessionGrants | null | undefined): boolean {
  if (!leaf.lock || !session) return false;
  return !session.canReadAdministration;
}

/**
 * The sidebar is an accordion (PO 2026-11-14): one group open at a time. On arrival, and after every navigation, the
 * open group is the one that holds the open page, or none for a top-level page. Nothing is remembered across visits.
 */
export function defaultOpenGroup(activeId: string): string | null {
  return groupOfLeaf(activeId)?.id ?? null;
}
