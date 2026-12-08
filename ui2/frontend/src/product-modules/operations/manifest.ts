import type { ModuleManifest } from "../../contracts/modules";

export { OperationsScreen } from "./OperationsScreen";
export { DiagnosticsScreen } from "./DiagnosticsScreen";
export { SupportBundlesScreen } from "./SupportBundlesScreen";
export { PacketAnalysisScreen } from "./PacketAnalysisScreen";
export { SanitizerScreen } from "./SanitizerScreen";
export { CpFailoverPanel } from "./CpFailoverPanel";

export const OPERATIONS_MANIFEST: ModuleManifest = {
  id: "operations",
  displayName: "Overwatch Operations",
  screens: ["operations", "diagnostics", "support_bundles", "packet_analysis", "sanitizer"],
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
