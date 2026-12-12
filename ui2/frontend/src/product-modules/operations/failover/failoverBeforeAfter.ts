import type { CpFailoverCheck } from "../../../auth/adminApi";
import { statusWord } from "../../../ui-kit/presenters";
import { FINAL_PHASES } from "./failoverShared";

/**
 * The "Checks before and after" table of a failover run (FAILOVER_EXECUTION_CP_CONTRACT.md section 6: "a compact table:
 * check, before, after, result. No raw device text"; the Palo Alto and FortiGate contracts reuse the same run view). One row
 * per check and member: the value before the switch (the `pre` row) next to the value after it (the latest final row, else
 * the latest post-switch row). Pure: nothing here reads the clock, the unit or the network.
 */

/** The fixed result words. A missing side is "Not compared", never a pass and never zero. */
export type BeforeAfterResult = "Unchanged" | "Changed" | "Worse" | "Recovered" | "Not compared";

/** How a status is compared: UNKNOWN and NOT_EVALUATED are the same "not established" class and are never a pass. */
type StatusClass = "PASS" | "FAIL" | "WARN" | "NOT_EVALUATED";

export interface BeforeAfterRow {
  checkNo: number;
  title: string;
  /** The row's device reference (opaque; for keying only, never printed). */
  deviceId: string;
  /** The member name the caller resolved for this row (masked for a masked unit). */
  member: string;
  blocking: boolean;
  /** The status word of each side; a missing side is NO_ROW_WORD. */
  beforeWord: string;
  afterWord: string;
  /** The server's own summary sentence of each side, as sent; null for a missing side. Never `derived`. */
  beforeSummary: string | null;
  afterSummary: string | null;
  result: BeforeAfterResult;
  /** Set only for "Not compared": which side is missing, e.g. "no after row yet". */
  note: string | null;
}

export const NO_ROW_WORD = "no row";
export const NOT_EVALUATED_WORD = "not evaluated";
export const NO_BEFORE_NOTE = "no before row";
export const NO_AFTER_NOTE = "no after row yet";

const statusOf = (check: CpFailoverCheck): string => String(check.status ?? check.result ?? "").trim().toUpperCase();

function classOf(raw: string): StatusClass {
  if (raw === "PASS" || raw === "FAIL" || raw === "WARN") return raw;
  // UNKNOWN, NOT_EVALUATED, an empty or unrecognised status: not established, never a pass.
  return "NOT_EVALUATED";
}

/** The word of one side: the screen's own status word, with the not-established class always worded "not evaluated". */
function sideWord(raw: string): string {
  const cls = classOf(raw);
  return cls === "NOT_EVALUATED" ? NOT_EVALUATED_WORD : statusWord(cls);
}

function timeOf(check: CpFailoverCheck): number {
  const time = check.observedAt ? new Date(check.observedAt).getTime() : NaN;
  return Number.isNaN(time) ? Number.NEGATIVE_INFINITY : time;
}

/** The latest row of a list by observation time; a tie or an unreadable time keeps the later row of the list. */
function latest(rows: readonly CpFailoverCheck[]): CpFailoverCheck | null {
  let best: CpFailoverCheck | null = null;
  for (const row of rows) if (!best || timeOf(row) >= timeOf(best)) best = row;
  return best;
}

function compare(before: StatusClass, after: StatusClass): BeforeAfterResult {
  if (before === after) return "Unchanged";
  if (before === "PASS" && (after === "FAIL" || after === "NOT_EVALUATED")) return "Worse";
  if ((before === "FAIL" || before === "NOT_EVALUATED") && after === "PASS") return "Recovered";
  return "Changed";
}

/**
 * Pair the rows of a run: key = (check number, device); before = the latest `pre` row; after = the latest row of the final
 * phases (post_return / final), else the latest `post` row. `memberName` names the member of a row (the caller owns masking).
 * Ordered with the blocking rows that got worse first, then by check number, then by member name.
 */
export function pairBeforeAfter(checks: readonly CpFailoverCheck[], memberName: (check: CpFailoverCheck) => string): BeforeAfterRow[] {
  const keyOf = (check: CpFailoverCheck) => `${check.checkNo}\u0000${check.device_id ?? ""}`;
  const keys = new Map<string, { pre: CpFailoverCheck[]; final: CpFailoverCheck[]; post: CpFailoverCheck[]; first: CpFailoverCheck }>();
  for (const check of checks) {
    const slot = keys.get(keyOf(check)) ?? { pre: [], final: [], post: [], first: check };
    if (check.phase === "pre") slot.pre.push(check);
    else if (FINAL_PHASES.includes(check.phase)) slot.final.push(check);
    else if (check.phase === "post") slot.post.push(check);
    keys.set(keyOf(check), slot);
  }
  const rows: BeforeAfterRow[] = [];
  for (const [, slot] of keys) {
    const before = latest(slot.pre);
    const after = latest(slot.final) ?? latest(slot.post);
    if (!before && !after) continue;
    const anchor = (before ?? after) as CpFailoverCheck;
    const result: BeforeAfterResult = before && after ? compare(classOf(statusOf(before)), classOf(statusOf(after))) : "Not compared";
    rows.push({
      checkNo: anchor.checkNo, title: anchor.title, deviceId: anchor.device_id ?? "", member: memberName(anchor),
      blocking: Boolean(before?.blocking || after?.blocking),
      beforeWord: before ? sideWord(statusOf(before)) : NO_ROW_WORD, afterWord: after ? sideWord(statusOf(after)) : NO_ROW_WORD,
      beforeSummary: before ? before.summary ?? "" : null, afterSummary: after ? after.summary ?? "" : null,
      result, note: result !== "Not compared" ? null : before ? NO_AFTER_NOTE : NO_BEFORE_NOTE,
    });
  }
  const rank = (row: BeforeAfterRow) => row.blocking && row.result === "Worse" ? 0 : 1;
  return rows.sort((a, b) => rank(a) - rank(b) || a.checkNo - b.checkNo || a.member.localeCompare(b.member) || a.deviceId.localeCompare(b.deviceId));
}

export interface BeforeAfterCounts { compared: number; unchanged: number; changed: number; worse: number; recovered: number; notCompared: number }

export function countBeforeAfter(rows: readonly BeforeAfterRow[]): BeforeAfterCounts {
  const of = (result: BeforeAfterResult) => rows.filter(row => row.result === result).length;
  const notCompared = of("Not compared");
  return { compared: rows.length - notCompared, unchanged: of("Unchanged"), changed: of("Changed"), worse: of("Worse"), recovered: of("Recovered"), notCompared };
}

/** "N checks compared: x unchanged, y changed, z worse, w not compared" (recovered only when there are some). N counts the rows with both sides. */
export function beforeAfterHeader(counts: BeforeAfterCounts): string {
  const noun = counts.compared === 1 ? "check" : "checks";
  return `${counts.compared} ${noun} compared: ${counts.unchanged} unchanged, ${counts.changed} changed, ${counts.worse} worse`
    + `${counts.recovered ? `, ${counts.recovered} recovered` : ""}, ${counts.notCompared} not compared`;
}
