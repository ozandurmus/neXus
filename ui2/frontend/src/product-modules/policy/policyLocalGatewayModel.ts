import type { PolicyLocalGatewayCoverageResponse } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { ageWords, vendorWord } from "./policyHaPairsModel";

/**
 * Pure model of the Hygiene fleet view's "Show which gateways" list: the enrolled Cisco ASA / FortiGate gateways that are
 * not in the policy counts, and why (PO 2026-11-14 decision 6; unknown coverage is not a claim). Every word is stated as
 * the service defines it and not strengthened; a reason this build does not know is printed as the word. Nothing here is
 * ever worded as healthy: a listed gateway is a gap in the evidence.
 */

export const LOCAL_GATEWAYS_UNREADABLE = "Gateway list: UNKNOWN (cannot be read)";
export const LOCAL_GATEWAYS_NOT_READ = "Gateway list: not read yet (UNKNOWN). The policy list has not run for any ASA or FortiGate gateway since the service started.";
export const LOCAL_GATEWAYS_NONE_LISTED = "No enrolled gateway of a vendor read so far is missing from its policy counts.";
export const LOCAL_GATEWAYS_COUNTS_WHAT = "One row per enrolled gateway that is not in the policy counts, from the last policy list build; the age is the age of the stored configuration, not of the list.";

export interface LocalGatewayDisplayRow {
  readonly vendor: string;
  /** The display name as the service sent it (masked for a masked session); "UNKNOWN" when the inventory has none. */
  readonly name: string;
  readonly reason: string;
  readonly reasonSentence: string;
  readonly evidenceAge: string;
}
export interface LocalGatewayVendorView {
  readonly vendor: string;
  /** Null when this vendor's list has not run: the sentence says so. */
  readonly counts: string | null;
  readonly state: string;
  readonly more: number;
}
export interface LocalGatewayView {
  readonly vendors: readonly LocalGatewayVendorView[];
  readonly rows: readonly LocalGatewayDisplayRow[];
}

const whole = (n: unknown): number | null => (typeof n === "number" && Number.isInteger(n) && n >= 0 ? n : null);

/** "A stored configuration exists but could not be read; last stored <time>" and the other closed reason. An unknown word is the word. */
export function reasonSentence(reason: string, lastRunAt: string | null): string {
  if (reason === "NO_STORED_CONFIGURATION") return "No stored configuration yet";
  if (reason === "STORED_CONFIGURATION_NOT_READABLE")
    return `A stored configuration exists but could not be read; last stored ${lastRunAt ? formatStamp(lastRunAt) : "UNKNOWN"}`;
  return reason;
}

/** The age of the stored evidence against `now`; a gateway with no stored run has no evidence to age. Never 0 for a missing time. */
export function evidenceAge(reason: string, lastRunAt: string | null, now: Date): string {
  if (reason === "NO_STORED_CONFIGURATION") return "no stored evidence";
  const at = lastRunAt ? new Date(lastRunAt).getTime() : Number.NaN;
  if (Number.isNaN(at)) return "age UNKNOWN";
  const words = ageWords(Math.floor((now.getTime() - at) / 1000));
  return words === "age UNKNOWN" ? words : `stored ${words} ago`;
}

/** Null (UNKNOWN) for an answer that does not have the documented shape; never an empty list. */
export function localGatewayView(answer: PolicyLocalGatewayCoverageResponse | null | undefined, now: Date): LocalGatewayView | null {
  if (!answer || typeof answer !== "object" || typeof answer.vendors !== "object" || answer.vendors === null) return null;
  const vendors: LocalGatewayVendorView[] = [];
  const rows: LocalGatewayDisplayRow[] = [];
  for (const [key, word] of [["cisco_asa", "ASA"], ["fortinet", "FGT"]] as const) {
    const one = answer.vendors[key];
    if (one === undefined) { vendors.push({ vendor: vendorWord(word), counts: null, state: "NOT_READ_YET", more: 0 }); continue; }
    if (typeof one !== "object" || one === null) return null;
    if (one.state !== "READY") { vendors.push({ vendor: vendorWord(word), counts: null, state: String(one.state), more: 0 }); continue; }
    const enrolled = whole(one.enrolled), listed = whole(one.listed), none = whole(one.noStoredConfiguration), unread = whole(one.notReadable), more = whole(one.more);
    if (enrolled === null || listed === null || none === null || unread === null || more === null || !Array.isArray(one.gateways)) return null;
    for (const gateway of one.gateways) {
      if (typeof gateway !== "object" || gateway === null || typeof gateway.name !== "string" || typeof gateway.reason !== "string") return null;
      const lastRunAt = typeof gateway.lastRunAt === "string" ? gateway.lastRunAt : null;
      rows.push({ vendor: vendorWord(word), name: gateway.name || "UNKNOWN", reason: gateway.reason,
        reasonSentence: reasonSentence(gateway.reason, lastRunAt), evidenceAge: evidenceAge(gateway.reason, lastRunAt, now) });
    }
    vendors.push({ vendor: vendorWord(word), state: "READY", more,
      counts: `${enrolled} enrolled, ${listed} in the policy list, ${none} with no stored configuration, ${unread} with a stored configuration that could not be read` });
  }
  return { vendors, rows };
}
