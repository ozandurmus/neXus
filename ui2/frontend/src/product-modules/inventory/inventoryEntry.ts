/** The Inventory rail entries (module contract section 2.1 rows 2-4, and Labels): one context each, one address each. */
export type InventoryEntry = "devices" | "lifecycle" | "compliance" | "labels";

const ENTRY_PATH = /^\/m\/inventory\/(devices|lifecycle|compliance|labels)(\/|$)/;

/**
 * The entry an address names: a canonical `/m/inventory/<entry>` path first, then the legacy addresses that stay valid
 * for good (`?screen=inventory&view=lifecycle`, `?screen=compliance`, `/compliance`). Anything else is the device list.
 */
export function inventoryEntryOf(pathname: string, search = ""): InventoryEntry {
  const fromPath = ENTRY_PATH.exec(pathname)?.[1];
  if (fromPath) return fromPath as InventoryEntry;
  const params = new URLSearchParams(search);
  if (pathname === "/compliance" || params.get("screen") === "compliance") return "compliance";
  if (params.get("view") === "lifecycle") return "lifecycle";
  if (params.get("view") === "labels") return "labels";
  return "devices";
}

/** The Lifecycle and security tabs, in strip order (contract row 3): the slug is the `tab` parameter's value. */
export type LifecycleTab = "fleet" | "catalog" | "vulnerabilities" | "upgrades";

export const LIFECYCLE_TABS: ReadonlyArray<{ readonly id: LifecycleTab; readonly label: string }> = [
  { id: "fleet", label: "Fleet" },
  { id: "catalog", label: "Catalog" },
  { id: "vulnerabilities", label: "Vulnerabilities" },
  { id: "upgrades", label: "Recent upgrades" },
];

/** The tab a `tab` parameter names; a missing or unknown value is the fleet, the screen's address before tabs had one. */
export function lifecycleTabOf(search: string): LifecycleTab {
  const v = new URLSearchParams(search).get("tab");
  return LIFECYCLE_TABS.find((t) => t.id === v)?.id ?? "fleet";
}
