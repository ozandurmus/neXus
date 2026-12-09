import type { PolicyHygieneSummary } from "./api";

/**
 * Which enrolled Cisco ASA / FortiGate gateways are not in the stored policy counts, from counts only. The one place that decides who
 * is "missing" (no stored configuration yet, or a stored configuration that could not be read); the Policy hygiene screen prints its
 * sentence from this and the Home attention list counts its row from it, so the two never disagree.
 */
export interface MissingGatewayVendor { readonly word: "Cisco ASA" | "FortiGate"; readonly none: number; readonly unread: number }

export interface MissingGateways {
  /** Only the vendors with at least one gateway missing, in the order Cisco ASA, FortiGate. */
  readonly vendors: readonly MissingGatewayVendor[];
  readonly none: number;
  readonly unread: number;
  readonly total: number;
}

/** Missing gateways of a `localGateways` coverage block; an absent block or a vendor without a count claims nothing (unknown is not zero). */
export function missingGateways(coverage: PolicyHygieneSummary["localGateways"]): MissingGateways {
  const whole = (n: unknown) => (typeof n === "number" && Number.isInteger(n) && n > 0 ? n : 0);
  const vendors = ([["Cisco ASA", coverage?.cisco_asa], ["FortiGate", coverage?.fortinet]] as const)
    .map(([word, c]) => ({ word, none: whole(c?.noStoredConfiguration), unread: whole(c?.notReadable) }))
    .filter((v) => v.none + v.unread > 0);
  const none = vendors.reduce((sum, v) => sum + v.none, 0);
  const unread = vendors.reduce((sum, v) => sum + v.unread, 0);
  return { vendors, none, unread, total: none + unread };
}

/** The reasons clause shared by the screen sentence and the Home row: "X have no stored configuration yet, Y have a stored configuration that could not be read". */
export function missingGatewayReasons(m: Pick<MissingGateways, "none" | "unread">): string {
  return [
    m.none > 0 ? `${m.none} ${m.none === 1 ? "has" : "have"} no stored configuration yet` : null,
    m.unread > 0 ? `${m.unread} ${m.unread === 1 ? "has" : "have"} a stored configuration that could not be read` : null,
  ].filter(Boolean).join(", ");
}
