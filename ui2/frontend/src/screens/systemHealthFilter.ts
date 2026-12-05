import type { HealthState, LogFindingChipData, SystemHealthDevice } from "../auth/adminApi";
import { vendorLabel } from "../shell/presenters";

/**
 * The read-side filter of Operations › Device health (docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md). Pure: it narrows the
 * server's rows and never reorders them (worst first stays), never changes a state, and never drops a row without the screen
 * saying "Showing N of M". A device whose log chip is missing or UNKNOWN is never matched as "with log findings" and never
 * counted as "no findings"; `countLogChipUnknown` says how many there are.
 */

export const HEALTH_STATES: readonly HealthState[] = ["CRITICAL", "ATTENTION", "UNKNOWN", "NORMAL"];

export interface HealthFilter {
  /** Case-insensitive substring of the device name as the table shows it, or of the cluster member ref. */
  readonly search: string;
  /** "" = every vendor, else a `vendor_hint` value. */
  readonly vendor: string;
  /** Empty = every state; otherwise a row matches when its state is in the set. */
  readonly states: ReadonlySet<HealthState>;
  /** Only rows whose last collection state is not OK. */
  readonly collectionNotOk: boolean;
  /** Only rows whose log chip is FINDINGS (an unread or UNKNOWN chip does not match). */
  readonly withLogFindings: boolean;
}

export type LogChipMap = ReadonlyMap<string, LogFindingChipData>;

export const EMPTY_HEALTH_FILTER: HealthFilter = {
  search: "", vendor: "", states: new Set<HealthState>(), collectionNotOk: false, withLogFindings: false,
};

/** The device cell: the pseudonym the server gave, or the opaque id when there is no hostname (as the table shows it). */
function displayName(d: SystemHealthDevice): string {
  return d.hostname ?? d.device_id;
}

export function isFilterActive(f: HealthFilter): boolean {
  return f.search.trim() !== "" || f.vendor !== "" || f.states.size > 0 || f.collectionNotOk || f.withLogFindings;
}

function matchesSearch(d: SystemHealthDevice, search: string): boolean {
  const needle = search.trim().toLowerCase();
  if (needle === "") return true;
  return displayName(d).toLowerCase().includes(needle) || (d.cluster_member_ref ?? "").toLowerCase().includes(needle);
}

function matchesVendor(d: SystemHealthDevice, vendor: string): boolean {
  return vendor === "" || d.vendor_hint === vendor;
}

/** The rows a device-name search and a vendor choice leave; the base the state chips count over. */
function searchAndVendor(devices: readonly SystemHealthDevice[], f: Pick<HealthFilter, "search" | "vendor">): SystemHealthDevice[] {
  return devices.filter((d) => matchesSearch(d, f.search) && matchesVendor(d, f.vendor));
}

/** The rows that satisfy every active part of the filter, in the input order. */
export function applyHealthFilter(devices: readonly SystemHealthDevice[], f: HealthFilter, chips?: LogChipMap): SystemHealthDevice[] {
  return searchAndVendor(devices, f).filter((d) =>
    (f.states.size === 0 || f.states.has(d.state))
    && (!f.collectionNotOk || d.collection.state !== "OK")
    && (!f.withLogFindings || chips?.get(d.device_id)?.state === "FINDINGS"));
}

/** Rows per state inside the search and vendor selection (what each state chip would give on its own). */
export function countsByState(devices: readonly SystemHealthDevice[], f: Pick<HealthFilter, "search" | "vendor">): Record<HealthState, number> {
  const counts: Record<HealthState, number> = { CRITICAL: 0, ATTENTION: 0, UNKNOWN: 0, NORMAL: 0 };
  for (const d of searchAndVendor(devices, f)) counts[d.state] += 1;
  return counts;
}

/** Devices whose log chip is not known: no chip in the answer, or a chip that says UNKNOWN. */
export function countLogChipUnknown(devices: readonly SystemHealthDevice[], chips: LogChipMap | undefined): number {
  return devices.filter((d) => (chips?.get(d.device_id)?.state ?? "UNKNOWN") === "UNKNOWN").length;
}

const STATE_PHRASE: Record<HealthState, string> = { CRITICAL: "Critical", ATTENTION: "Attention", UNKNOWN: "UNKNOWN", NORMAL: "Normal" };

/** The active parts of the filter as one sentence for the empty state; "no filter" when none is set. */
export function describeFilter(f: HealthFilter): string {
  const parts: string[] = [];
  if (f.search.trim() !== "") parts.push(`name or member containing "${f.search.trim()}"`);
  if (f.vendor !== "") parts.push(`vendor ${vendorLabel(f.vendor)}`);
  if (f.states.size > 0) parts.push(`state ${HEALTH_STATES.filter((s) => f.states.has(s)).map((s) => STATE_PHRASE[s]).join(" or ")}`);
  if (f.collectionNotOk) parts.push("collection not OK");
  if (f.withLogFindings) parts.push("with log findings");
  return parts.length > 0 ? parts.join(", ") : "no filter";
}
