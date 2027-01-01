import type { ScreenId } from "../contracts/screens";

// Read-only navigation contract, kept beside NavigationRail. The unit test compares
// this list with the actual tab definitions; the full E2E suite consumes it.
export interface TabCoverageRow {
  readonly screen: ScreenId;
  readonly tabList: string;
  readonly labels: readonly string[];
  /** Canonical path where the tab list lives, when it is not on the screen's default route. */
  readonly href?: string;
  /** Legacy query where the tab list lives, when it is not on the screen's plain address (`screen=<id>`), and the heading shown there. */
  readonly query?: string;
  readonly heading?: string;
  /** Other screen ids that render this same page (module structure step 8d: Support bundles and the Data sanitizer are tabs, not screens). */
  readonly alsoScreens?: readonly ScreenId[];
  /** Labels of this strip whose click leaves the screen for a page of its own; that page's own row covers them. */
  readonly moved?: readonly string[];
  /** The strip stands on one stored entity's page, opened by a row click: no screen address shows it. */
  readonly onEntityPage?: boolean;
}
export const TAB_COVERAGE: readonly TabCoverageRow[] = [
  { screen: "reports", tabList: "Reports sections", labels: ["Catalog", "Run & preview", "History", "Tufin query", "Splunk search", "Monthly risky rules", "Rule cleanup"] },
  { screen: "inventory", tabList: "Lifecycle view", labels: ["Fleet", "Catalog", "Vulnerabilities", "Recent upgrades"],
    href: "/m/inventory/lifecycle", query: "screen=inventory&view=lifecycle", heading: "Lifecycle and security" },
  { screen: "inventory", tabList: "Labels sections", labels: ["Firewalls", "Policies", "Networks", "Groups and labels"],
    href: "/m/inventory/labels", query: "screen=inventory&view=labels", heading: "Labels" },
  { screen: "operations", tabList: "Operations sections", labels: ["HA and failover", "Jobs", "Device health", "Policy installation", "Static routes", "Script execution", "Event trigger"],
    moved: ["Device health", "Policy installation", "Static routes", "Script execution"] },
  // Module structure step 8d: one page per Operations rail entry, its sections the tabs of one strip.
  { screen: "operations", tabList: "Device health sections", labels: ["Health metrics", "Fleet log findings", "Rare log events", "Generic Devices"],
    href: "/m/operations/health", query: "screen=operations&tab=health", heading: "Device health" },
  // The page of one Cisco Nexus switch under Generic Devices.
  { screen: "operations", tabList: "Device data", labels: ["Read data", "Configuration"], onEntityPage: true },
  { screen: "operations", tabList: "Automation and routes sections", labels: ["Static routes", "Script execution"],
    href: "/m/operations/automation", query: "screen=operations&tab=routes", heading: "Automation and routes" },
  { screen: "diagnostics", tabList: "Diagnostics and support sections", labels: ["Diagnostics", "Support bundles"], alsoScreens: ["support_bundles"] },
  // The Data sanitizer tab follows the Sanitizer plane, which the aiview persona lacks, so the e2e does not click through this strip.
  { screen: "packet_analysis", tabList: "Forensic tools sections", labels: ["Packet analysis", "Data sanitizer"], alsoScreens: ["sanitizer"] },
  { screen: "administration", tabList: "Device registry sections", labels: ["Device management", "Inventory exclusions", "Credentials", "SNMP polling", "SSH trust"],
    href: "/admin/registry", query: "screen=administration&tab=registry", heading: "Device registry" },
  { screen: "administration", tabList: "Access and identity sections", labels: ["Local identities", "Sessions", "Roles and permissions", "LDAP settings", "SAML sign-in", "Local sign-in", "Password policy", "API accounts"],
    href: "/admin/access", query: "screen=administration&tab=access", heading: "Access and identity" },
  { screen: "administration", tabList: "Notifications and logging sections", labels: ["Notifications", "Log collection", "Change tracking", "Policy schedules", "Home attention", "Tufin integration", "Splunk integration", "Template catalog", "Log detection pipeline", "Rare log events", "Fleet log findings"],
    href: "/admin/platform", query: "screen=administration&tab=platform", heading: "Notifications and logging" },
  { screen: "trace", tabList: "Trace modes", labels: ["Topology path", "Policy rule lookup", "Source reach", "Network map"] },
  { screen: "changes", tabList: "Changes views", labels: ["Timeline", "Policy rule revisions", "Policy installation status", "Policy change investigation"] },
  { screen: "zone_matrix", tabList: "Zone matrix views", labels: ["Matrix", "Violations", "Zones", "Versions", "Evaluate", "Coverage"] },
  { screen: "inventory", tabList: "Device detail", labels: ["Interfaces", "Routing", "Grid members", "Managed estate", "Configuration", "Backup", "Logs"] },
  { screen: "inventory", tabList: "Cluster detail", labels: ["Interfaces", "Routing", "Members & Identity", "Configuration", "Member differences", "Logs", "Failover"] },
  { screen: "inventory", tabList: "Logs view", labels: ["Lines", "Collection health"] },
  { screen: "inventory", tabList: "Configuration sections", labels: ["Sections", "Configuration", "Details"] },
  { screen: "packet_analysis", tabList: "Investigation views", labels: ["Overview & Verdict", "Topology", "Flows & Ladder", "Timeseries & Quality", "DNS", "UDP / Media", "Device events"] },
  { screen: "inventory", tabList: "Configuration detail", labels: ["Sections", "Changes", "Overrides", "XML Configuration", "Sanitized text", "Alignment"] },
];
export const BACKUP_SECTIONS = ["Backup-capable", "Targets", "Targets without archive", "Failed", "Large backups"] as const;
export const SCREEN_HEADINGS: Record<ScreenId, string> = {
  policy: "Policy", overview: "Home", reports: "Reports", inventory: "Devices", configuration: "Devices", compliance: "Compliance",
  backups: "Backups", operations: "Operations", administration: "Device registry", packet_analysis: "Forensic tools",
  sanitizer: "Forensic tools", trace: "Trace", changes: "Changes", diagnostics: "Diagnostics and support", rule_usage: "Rule object usage", rule_activity: "Rule activity", cutover: "Cutover impact",
  zone_matrix: "Zone matrix", support_bundles: "Diagnostics and support",
  rule_changes: "Rule changes",
};
/** Administration's seven pages: the canonical path, legacy query, and heading of each (the same words as its navigation entry). */
export const ADMIN_PAGES: readonly { readonly href: string; readonly query: string; readonly heading: string }[] = [
  { href: "/admin/registry", query: "screen=administration&tab=registry", heading: "Device registry" },
  { href: "/admin/access", query: "screen=administration&tab=access", heading: "Access and identity" },
  { href: "/admin/collection", query: "screen=administration&tab=scheduled-jobs", heading: "Scheduled jobs" },
  { href: "/admin/platform", query: "screen=administration&tab=platform", heading: "Notifications and logging" },
  { href: "/admin/platform-status", query: "screen=administration&tab=platform-status", heading: "Platform status" },
  { href: "/admin/audit", query: "screen=administration&tab=audit", heading: "Audit log" },
  { href: "/admin/product", query: "screen=administration&tab=product", heading: "Delivery plan" },
];
