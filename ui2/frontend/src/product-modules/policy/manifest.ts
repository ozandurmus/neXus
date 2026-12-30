import type { ModuleManifest } from "../../contracts/modules";

export { PolicyScreen, PolicyPreview } from "./PolicyScreen";
export { TraceScreen } from "./TraceScreen";
export { ChangesScreen } from "./ChangesScreen";
export { RuleUsageScreen } from "./RuleUsageScreen";
export { RuleActivityScreen } from "./RuleActivityScreen";
export { ZoneMatrixScreen } from "./zonematrix/ZoneMatrixScreen";
export { CutoverScreen } from "./CutoverScreen";

export const POLICY_MANIFEST: ModuleManifest = {
  id: "policy",
  displayName: "Overwatch Policy Manager",
  screens: ["policy", "trace", "changes", "rule_usage", "rule_activity", "zone_matrix", "cutover"],
  codeModules: ["policy"],
  railEntries: [
    {
      id: "policy",
      label: "Policy",
      canonicalPath: "/m/policy/rules",
      legacyHref: "?screen=policy",
      screen: "policy",
    },
    {
      id: "trace",
      label: "Trace",
      canonicalPath: "/m/policy/trace",
      legacyHref: "?screen=trace",
      screen: "trace",
    },
    {
      id: "changes",
      label: "Changes and install",
      canonicalPath: "/m/policy/changes",
      legacyHref: "?screen=changes",
      screen: "changes",
    },
    {
      id: "rule-usage",
      label: "Rule object usage",
      canonicalPath: "/m/policy/rule-usage",
      legacyHref: "?screen=rule_usage",
      screen: "rule_usage",
    },
    {
      id: "rule-activity",
      label: "Rule activity",
      canonicalPath: "/m/policy/rule-activity",
      legacyHref: "?screen=rule_activity",
      screen: "rule_activity",
    },
    {
      id: "zone-matrix",
      label: "Zone matrix",
      canonicalPath: "/m/policy/zone-matrix",
      legacyHref: "?screen=zone_matrix",
      screen: "zone_matrix",
    },
    {
      id: "cutover",
      label: "Cutover impact",
      canonicalPath: "/m/policy/cutover",
      legacyHref: "?screen=cutover",
      screen: "cutover",
    },
  ],
};
