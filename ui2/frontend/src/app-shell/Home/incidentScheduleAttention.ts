import { getPolicyHygieneSummary, listFailoverIncidents } from "../../auth/adminApi";
import type { PolicyHygieneSummary } from "../../auth/adminApi";

/**
 * The two Home attention sources added on 2026-12-08 (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md section 3, rules 17
 * and 18): the open failover incidents (`GET /api/v2/cp-failover/incidents`) and the stored fleet hygiene summary
 * (`GET /api/v2/policy/hygiene-summary`, read for its `expiredDetailTotals` split only). Both reads already exist and are open to
 * every authenticated reader of their module; this file types only the fields the rows use and checks them at runtime, so a body
 * that lacks one becomes an UNKNOWN row instead of a crash or a zero.
 */

export interface IncidentAttention {
  /** The masked unit name the server sent; null when it sent none (an id is never shown in its place). */
  readonly name: string | null;
  /** Whether an unresolved send of this run blocks every failover in the estate. */
  readonly blocksEstate: boolean;
  readonly openedAt: string | null;
}

/** The incidents of a `listFailoverIncidents` body, or null when the body is not a list of incidents (the source then reads as failed). */
export function parseIncidentsAttention(body: unknown): readonly IncidentAttention[] | null {
  const list = (body as { incidents?: unknown } | null | undefined)?.incidents;
  if (!Array.isArray(list)) return null;
  const out: IncidentAttention[] = [];
  for (const raw of list) {
    const i = raw as { maskedName?: unknown; blocksEstate?: unknown; openedAt?: unknown } | null;
    // `blocksEstate` decides the severity: a body that does not say is unreadable, never "does not block".
    if (!i || typeof i !== "object" || typeof i.blocksEstate !== "boolean") return null;
    out.push({
      name: typeof i.maskedName === "string" && i.maskedName.trim() ? i.maskedName.trim() : null,
      blocksEstate: i.blocksEstate,
      openedAt: typeof i.openedAt === "string" ? i.openedAt : null,
    });
  }
  return out;
}

/**
 * What the hygiene summary says about schedules that have ended or end soon; `ended` is null when the answer does not claim the split.
 * `expiring` (rules whose stored schedule ends within the horizon the analysis ran with, rule 27) is null when the answer does not
 * carry it as a whole non-negative integer; `horizonDays` is that horizon, null when the answer does not say it.
 */
export interface EndedScheduleAttention {
  readonly ended: number | null;
  readonly expiring: number | null;
  readonly horizonDays: number | null;
  readonly asOf: string | null;
}

const wholeCount = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= 0;

/**
 * The ended-schedule count of a hygiene summary body, or null when the body is not a hygiene summary (the source then reads as
 * failed). A summary without the `expiredDetailTotals` split (some analysed row did not carry it) gives `ended: null`: UNKNOWN,
 * never zero.
 */
export function parseEndedSchedules(body: unknown): EndedScheduleAttention | null {
  const b = body as { containers?: unknown; expiredDetailTotals?: { ended?: unknown; expiring?: unknown; expiringHorizonDays?: unknown; asOf?: unknown } | null } | null | undefined;
  if (!b || typeof b !== "object" || !Array.isArray(b.containers)) return null;
  const t = b.expiredDetailTotals;
  if (!t || typeof t !== "object" || !wholeCount(t.ended)) return { ended: null, expiring: null, horizonDays: null, asOf: null };
  return {
    ended: t.ended,
    expiring: wholeCount(t.expiring) ? t.expiring : null,
    horizonDays: wholeCount(t.expiringHorizonDays) ? t.expiringHorizonDays : null,
    asOf: typeof t.asOf === "string" ? t.asOf : null,
  };
}

/** The four integers the hygiene summary carries per local-gateway vendor. */
export interface GatewayVendorCounts {
  readonly enrolled: number;
  readonly listed: number;
  readonly noStoredConfiguration: number;
  readonly notReadable: number;
}

/**
 * What the hygiene summary says about enrolled Cisco ASA / FortiGate gateways (`localGateways`, design note rule 19):
 * - `read`: the coverage block is present and every vendor in it is well formed (a vendor the block does not carry is `null`: no claim);
 * - `not_read`: the block is absent (the service has not read the coverage): UNKNOWN, never zero;
 * - `unreadable`: the block or a vendor in it is malformed (wrong type, negative, fractional): a status note, never a count.
 */
export type GatewayCoverage =
  | { readonly state: "read"; readonly cisco_asa: GatewayVendorCounts | null; readonly fortinet: GatewayVendorCounts | null }
  | { readonly state: "not_read" }
  | { readonly state: "unreadable" };

const VENDOR_COUNT_FIELDS = ["enrolled", "listed", "noStoredConfiguration", "notReadable"] as const;

/** One vendor's counts, `null` when the vendor is not in the block, `undefined` when it is there but malformed. */
function vendorCounts(raw: unknown): GatewayVendorCounts | null | undefined {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const c = raw as Record<string, unknown>;
  if (!VENDOR_COUNT_FIELDS.every((f) => wholeCount(c[f]))) return undefined;
  return { enrolled: c.enrolled as number, listed: c.listed as number, noStoredConfiguration: c.noStoredConfiguration as number, notReadable: c.notReadable as number };
}

/** The gateway coverage of a hygiene summary body (call it only for a body `parseEndedSchedules` accepted). */
export function parseGatewayCoverage(body: unknown): GatewayCoverage {
  const block = (body as { localGateways?: unknown } | null | undefined)?.localGateways;
  if (block === undefined || block === null) return { state: "not_read" };
  if (typeof block !== "object" || Array.isArray(block)) return { state: "unreadable" };
  const b = block as { cisco_asa?: unknown; fortinet?: unknown };
  const cisco = vendorCounts(b.cisco_asa), forti = vendorCounts(b.fortinet);
  if (cisco === undefined || forti === undefined) return { state: "unreadable" };
  return { state: "read", cisco_asa: cisco, fortinet: forti };
}

/** The coverage in the shape the Policy hygiene screen reads, so both use `missingGateways` for who is missing. */
export function coverageAsSummaryBlock(c: Extract<GatewayCoverage, { state: "read" }>): PolicyHygieneSummary["localGateways"] {
  return { ...(c.cisco_asa ? { cisco_asa: c.cisco_asa } : {}), ...(c.fortinet ? { fortinet: c.fortinet } : {}) };
}

/** The two reads, as the Home screen issues them (each only for a session entitled to the owning module). */
export const readFailoverIncidentsForOverview = (): Promise<unknown> => listFailoverIncidents();
export const readHygieneSummaryForOverview = (): Promise<unknown> => getPolicyHygieneSummary();
