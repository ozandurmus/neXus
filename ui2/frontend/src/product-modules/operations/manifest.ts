import type { ModuleManifest } from "../../contracts/modules";

export { OperationsScreen } from "./OperationsScreen";
// Step 8d: one page per rail entry. The four tool screen ids (diagnostics, support_bundles, packet_analysis, sanitizer)
// still resolve, and each opens the page of its rail entry with its own tab selected from the address.
export { DiagnosticsScreen, DiagnosticsScreen as SupportBundlesScreen } from "./DiagnosticsScreen";
export { ForensicToolsScreen, ForensicToolsScreen as PacketAnalysisScreen, ForensicToolsScreen as SanitizerScreen } from "./ForensicToolsScreen";
export { CpFailoverPanel } from "./CpFailoverPanel";

export const OPERATIONS_MANIFEST: ModuleManifest = {
  id: "operations",
  displayName: "Overwatch Operations",
  screens: ["operations", "diagnostics", "support_bundles", "packet_analysis", "sanitizer", "rule_changes"],
  codeModules: ["operations", "tools"],
  railEntries: [
    {
      id: "operations-ha",
      label: "HA and failover",
      canonicalPath: "/m/operations/ha",
      legacyHref: "?screen=operations",
      screen: "operations",
    },
    {
      id: "operations-jobs",
      label: "Jobs",
      canonicalPath: "/m/operations/jobs",
      legacyHref: "?screen=operations&tab=jobs",
      screen: "operations",
    },
    {
      id: "operations-health",
      label: "Device health",
      canonicalPath: "/m/operations/health",
      legacyHref: "?screen=operations&tab=health",
      screen: "operations",
    },
    {
      id: "operations-rule-changes",
      label: "Rule changes",
      canonicalPath: "/m/change/rule-jobs",
      legacyHref: "?screen=rule_changes",
      screen: "rule_changes",
    },
    {
      id: "operations-automation",
      label: "Automation and routes",
      canonicalPath: "/m/operations/automation",
      legacyHref: "?screen=operations&tab=routes",
      screen: "operations",
    },
    {
      id: "operations-diagnostics",
      label: "Diagnostics and support",
      canonicalPath: "/m/operations/diagnostics",
      legacyHref: "?screen=diagnostics",
      screen: "diagnostics",
    },
    {
      id: "operations-forensics",
      label: "Forensic tools",
      canonicalPath: "/m/operations/forensics",
      legacyHref: "?screen=packet_analysis",
      screen: "packet_analysis",
    },
  ],
};
