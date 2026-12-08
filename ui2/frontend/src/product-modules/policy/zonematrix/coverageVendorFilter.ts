import type { SummaryNotEvaluated, SummaryPolicy } from "./zoneMatrixApi";
import { UNKNOWN_VENDOR_VALUE, type ViolationFilterOption } from "./violationFilters";

/**
 * Pure vendor filter of the Coverage tab (delivery step AFD-4). It narrows the two lists shown and nothing else:
 * the headline, the counts and the stored summary stay the run's own.
 */
export const ALL_VENDORS = "";

/** Distinct sorted vendors of the listed policies, plus "Vendor unknown" when a listed policy has no vendor text. */
export function coverageVendorOptions(
  policies: readonly SummaryPolicy[],
  notEvaluated: readonly SummaryNotEvaluated[] = [],
): readonly ViolationFilterOption[] {
  const distinct = new Set<string>();
  let hasUnknown = false;
  for (const row of [...policies, ...notEvaluated]) {
    if (row.vendor) distinct.add(row.vendor);
    else hasUnknown = true;
  }
  const options: ViolationFilterOption[] = [...distinct]
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((vendor) => ({ value: vendor, label: vendor }));
  if (hasUnknown) options.push({ value: UNKNOWN_VENDOR_VALUE, label: "Vendor unknown" });
  return options;
}

/** True when `row` passes the selected vendor: everything for "all", no vendor text for "Vendor unknown", else equality. */
export function matchesCoverageVendor(row: { readonly vendor: string }, selected: string): boolean {
  if (selected === ALL_VENDORS) return true;
  if (selected === UNKNOWN_VENDOR_VALUE) return !row.vendor;
  return row.vendor === selected;
}

/** The "showing N of M" line of a filtered list (the tab prints it whenever a vendor is selected). */
export function showingText(shown: number, total: number, noun: string): string {
  return `Showing ${shown} of ${total} ${noun}`;
}
