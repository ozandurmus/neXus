import { getPolicyHygieneSummary, listFailoverIncidents } from "../../auth/adminApi";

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

/** What the hygiene summary says about schedules that have ended; `ended` is null when the answer does not claim the split. */
export interface EndedScheduleAttention {
  readonly ended: number | null;
  readonly asOf: string | null;
}

const wholeCount = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= 0;

/**
 * The ended-schedule count of a hygiene summary body, or null when the body is not a hygiene summary (the source then reads as
 * failed). A summary without the `expiredDetailTotals` split (some analysed row did not carry it) gives `ended: null`: UNKNOWN,
 * never zero.
 */
export function parseEndedSchedules(body: unknown): EndedScheduleAttention | null {
  const b = body as { containers?: unknown; expiredDetailTotals?: { ended?: unknown; asOf?: unknown } | null } | null | undefined;
  if (!b || typeof b !== "object" || !Array.isArray(b.containers)) return null;
  const t = b.expiredDetailTotals;
  if (!t || typeof t !== "object" || !wholeCount(t.ended)) return { ended: null, asOf: null };
  return { ended: t.ended, asOf: typeof t.asOf === "string" ? t.asOf : null };
}

/** The two reads, as the Home screen issues them (each only for a session entitled to the owning module). */
export const readFailoverIncidentsForOverview = (): Promise<unknown> => listFailoverIncidents();
export const readHygieneSummaryForOverview = (): Promise<unknown> => getPolicyHygieneSummary();
