import type { ScreenId } from "../contracts/screens";

// Read-only navigation contract, kept beside NavigationRail. The unit test compares
// this list with the actual tab definitions; the full E2E suite consumes it.
export interface TabCoverageRow {
  readonly screen: ScreenId;
  readonly tabList: string;
  readonly labels: readonly string[];
  /** Where the tab list is, when it is not on the screen's plain address (`screen=<id>`), and the heading shown there. */
  readonly query?: string;
  readonly heading?: string;
}
export const TAB_COVERAGE: readonly TabCoverageRow[] = [
  { screen: "reports", tabList: "Reports sections", labels: ["Catalog", "Run & preview", "History"] },
  { screen: "inventory", tabList: "Lifecycle view", labels: ["Fleet", "Catalog", "Vulnerabilities", "Recent upgrades"],
    query: "screen=inventory&view=lifecycle", heading: "Lifecycle and security" },
  { screen: "operations", tabList: "Operations sections", labels: ["HA and failover", "Jobs", "Device health", "Policy installation", "Static routes", "Script execution", "Event trigger"] },
  { screen: "administration", tabList: "Device registry sections", labels: ["Device management", "Inventory exclusions", "Credentials", "SNMP polling", "SSH trust"],
    query: "screen=administration&tab=registry", heading: "Device registry" },
  { screen: "administration", tabList: "Access and identity sections", labels: ["Local identities", "Sessions", "Roles and permissions", "LDAP settings", "SAML sign-in", "Local sign-in"],
    query: "screen=administration&tab=access", heading: "Access and identity" },
  { screen: "administration", tabList: "Notifications and logging sections", labels: ["Notifications", "Log collection", "Change tracking", "Policy schedules", "Template catalog", "Log detection pipeline", "Rare log events", "Fleet log findings"],
    query: "screen=administration&tab=platform", heading: "Notifications and logging" },
  { screen: "trace", tabList: "Trace modes", labels: ["Topology path", "Policy rule lookup"] },
  { screen: "changes", tabList: "Changes views", labels: ["Timeline", "Policy rule revisions"] },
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
  policy: "Policy", overview: "Overview", reports: "Reports", inventory: "Devices", configuration: "Devices", compliance: "Compliance",
  backups: "Backups", operations: "Operations", administration: "Device registry", packet_analysis: "Packet analysis",
  sanitizer: "Data sanitizer", trace: "Trace", changes: "Changes", diagnostics: "Diagnostics", rule_usage: "Rule object usage", cutover: "Cutover impact",
  zone_matrix: "Zone matrix", support_bundles: "Support bundles",
};
/** Administration's seven pages: the address of each and the heading it shows (the same words as its navigation entry). */
export const ADMIN_PAGES: readonly { readonly query: string; readonly heading: string }[] = [
  { query: "screen=administration&tab=registry", heading: "Device registry" },
  { query: "screen=administration&tab=access", heading: "Access and identity" },
  { query: "screen=administration&tab=scheduled-jobs", heading: "Scheduled jobs" },
  { query: "screen=administration&tab=platform", heading: "Notifications and logging" },
  { query: "screen=administration&tab=platform-status", heading: "Platform status" },
  { query: "screen=administration&tab=audit", heading: "Audit log" },
  { query: "screen=administration&tab=product", heading: "Delivery plan" },
];
