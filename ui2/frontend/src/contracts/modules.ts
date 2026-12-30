import type { ScreenId } from "./screens";

/**
 * Closed module and shell set (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 1.1, PO M1).
 * Modules are navigation and RBAC groupings only -- never separate products, SKUs, or licences.
 */
export const PRODUCT_MODULE_IDS = ["inventory", "policy", "operations", "recovery", "change", "shell"] as const;
export type ProductModuleId = (typeof PRODUCT_MODULE_IDS)[number];

export const BUSINESS_MODULE_IDS = ["inventory", "policy", "operations", "recovery", "change"] as const;
export type BusinessModuleId = (typeof BUSINESS_MODULE_IDS)[number];

export const ACTIVE_BUSINESS_MODULE_IDS = ["inventory", "policy", "operations", "recovery"] as const;
export type ActiveBusinessModuleId = (typeof ACTIVE_BUSINESS_MODULE_IDS)[number];

export function isProductModuleId(value: string | null | undefined): value is ProductModuleId {
  return typeof value === "string" && (PRODUCT_MODULE_IDS as readonly string[]).includes(value);
}

export function isBusinessModuleId(value: string | null | undefined): value is BusinessModuleId {
  return typeof value === "string" && (BUSINESS_MODULE_IDS as readonly string[]).includes(value);
}

export function isActiveBusinessModuleId(value: string | null | undefined): value is ActiveBusinessModuleId {
  return typeof value === "string" && (ACTIVE_BUSINESS_MODULE_IDS as readonly string[]).includes(value);
}

export const PRODUCT_MODULE_DISPLAY_NAMES: Readonly<Record<ProductModuleId, string>> = {
  inventory: "Overwatch Inventory",
  policy: "Overwatch Policy Manager",
  operations: "Overwatch Operations",
  recovery: "Overwatch Recovery",
  change: "Overwatch Change",
  shell: "Platform Shell",
};

/** Short switcher and breadcrumb labels per module (UI_DESIGN_LANGUAGE_V2.md section 3.1, contract section 6.2). */
export const PRODUCT_MODULE_SHORT_NAMES: Readonly<Record<ProductModuleId, string>> = {
  inventory: "Inventory",
  policy: "Policy Manager",
  operations: "Operations",
  recovery: "Recovery",
  change: "Change",
  shell: "Home",
};

/** Mapped backend code-module API slices per product module (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md sections 4.2, 8.2, 8.3). */
export const CODE_MODULES_BY_PRODUCT_MODULE: Readonly<Record<ProductModuleId, readonly string[]>> = {
  inventory: ["devices", "configuration", "compliance"],
  policy: ["policy"],
  operations: ["operations", "tools"],
  recovery: ["backup"],
  change: ["change"],
  shell: ["platform-shared", "tools"],
};

/** Canonical owner of each ScreenId (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 2.1). */
export const SCREEN_OWNER_BY_ID: Readonly<Record<ScreenId, ProductModuleId>> = {
  overview: "shell",
  reports: "shell",
  administration: "shell",
  inventory: "inventory",
  configuration: "inventory",
  compliance: "inventory",
  policy: "policy",
  trace: "policy",
  changes: "policy",
  rule_usage: "policy",
  rule_activity: "policy",
  zone_matrix: "policy",
  cutover: "policy",
  backups: "recovery",
  operations: "operations",
  diagnostics: "operations",
  support_bundles: "operations",
  packet_analysis: "operations",
  sanitizer: "operations",
  // Rule changes stands in the Operations rail; its code is product-modules/change (the change module stays reserved).
  rule_changes: "operations",
};

export interface ModuleRailEntry {
  readonly id: string;
  readonly label: string;
  readonly canonicalPath: string;
  readonly legacyHref: string;
  readonly screen: ScreenId;
}

export interface ModuleManifest {
  readonly id: BusinessModuleId;
  readonly displayName: string;
  readonly reserved?: boolean;
  readonly screens: readonly ScreenId[];
  readonly codeModules: readonly string[];
  readonly railEntries: readonly ModuleRailEntry[];
}

/** The active business modules a session can be entitled to today, in contract order (the same set as ACTIVE_BUSINESS_MODULE_IDS). */
export const ENTITLEABLE_MODULE_IDS = ACTIVE_BUSINESS_MODULE_IDS;

export type EntitleableModuleId = ActiveBusinessModuleId;

/**
 * The session's entitled modules from the server's answer (`entitled_modules`, contract section 4.1). Anything that is not an
 * active business module is dropped, and the result is deduplicated and in contract order; a missing or malformed list is an
 * empty list (fail closed: nothing is entitled).
 */
export function parseEntitledModules(value: unknown): readonly EntitleableModuleId[] {
  if (!Array.isArray(value)) return [];
  const present = new Set(value.filter((v): v is string => typeof v === "string"));
  return ENTITLEABLE_MODULE_IDS.filter((id) => present.has(id));
}

/** True when the server entitled the session to the module. A session without a list (a preview, a test) is entitled to none. */
export function isEntitled(entitled: readonly string[] | undefined, module: EntitleableModuleId): boolean {
  return Boolean(entitled && entitled.includes(module));
}
