import type { ModuleManifest } from "../../contracts/modules";

export { RuleChangeScreen } from "./RuleChangeScreen";

/**
 * Overwatch Change stays a reserved module (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 1.1, 5, 8.2, 9 Step 10): it
 * entitles nobody and has no rail of its own. Its one screen, Rule changes, stands in the Operations rail and only reads
 * stored policies and keeps job records (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md parts S0 and S1).
 */
export const CHANGE_MANIFEST: ModuleManifest = {
  id: "change",
  displayName: "Overwatch Change",
  reserved: true,
  screens: [],
  codeModules: [],
  railEntries: [],
};
