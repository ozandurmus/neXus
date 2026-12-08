import type { ModuleManifest } from "../../contracts/modules";

/**
 * Reserved empty module placeholder for Overwatch Change (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 1.1, 5, 8.2, 9 Step 10).
 * Unmounted and omitted from navigation until the dedicated Change write contract freezes.
 */
export const CHANGE_MANIFEST: ModuleManifest = {
  id: "change",
  displayName: "Overwatch Change",
  reserved: true,
  screens: [],
  codeModules: [],
  railEntries: [],
};
