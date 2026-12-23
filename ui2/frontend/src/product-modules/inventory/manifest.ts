import type { ModuleManifest } from "../../contracts/modules";

export { InventoryScreen } from "./InventoryScreen";
export { ConfigurationScreen } from "./ConfigurationScreen";
export { ComplianceScreen } from "./ComplianceScreen";
export { DeviceWorkspaceScreen } from "./DeviceWorkspaceScreen";

export const INVENTORY_MANIFEST: ModuleManifest = {
  id: "inventory",
  displayName: "Overwatch Inventory",
  screens: ["inventory", "configuration", "compliance"],
  codeModules: ["devices", "configuration", "compliance"],
  railEntries: [
    {
      id: "devices",
      label: "Devices",
      canonicalPath: "/m/inventory/devices",
      legacyHref: "?screen=inventory",
      screen: "inventory",
    },
    {
      id: "lifecycle",
      label: "Lifecycle and security",
      canonicalPath: "/m/inventory/lifecycle",
      legacyHref: "?screen=inventory&view=lifecycle",
      screen: "inventory",
    },
    {
      id: "compliance",
      label: "Compliance",
      canonicalPath: "/m/inventory/compliance",
      legacyHref: "?screen=compliance",
      screen: "compliance",
    },
    {
      id: "labels",
      label: "Labels",
      canonicalPath: "/m/inventory/labels",
      legacyHref: "?screen=inventory&view=labels",
      screen: "inventory",
    },
  ],
};
