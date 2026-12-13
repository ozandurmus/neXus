import type { RuleUsageLedgerCalendar, RuleUsageLedgerGatewayWord } from "../../auth/adminApi";
import { CALENDAR_WORDS, percent } from "./RuleUsageLedgerCalendar";

/**
 * The CSV of the "Gateway day calendar" (ledger amendment section 13; ROU-L1). Pure: it is built from the calendar answer the panel has already
 * read (counts, dates and closed words only; the server masked the gateway names for the aiview view), takes the instant of the export as a
 * parameter and never reads the clock. One row per ledger day and gateway, in the order of the answer (days newest first, gateways in the
 * server's order). A word this screen does not know is written UNKNOWN, never COVERED; UNKNOWN is never folded into "no traffic"; a share with
 * no rows read is empty, never 0.
 */

export const RULE_USAGE_CALENDAR_CSV_HEADER: readonly string[] = [
  "Policy id", "Gateway", "Ledger day", "Coverage word", "Coverage meaning", "Day state", "Day open", "Day sealed", "Uploads", "Rows read",
  "Unattributable rows", "Unattributable share", "Day quality", "Ledger time zone",
];

export type CalendarCsvCell = string | number | null | undefined;
export interface RuleUsageLedgerCalendarCsvOptions {
  readonly policyId: string;
  /** The instant of the export, taken once by the caller. It is part of the call so a file name and a file body share one moment; no cell uses it. */
  readonly exportedAt: Date;
}

const yesNo = (value: boolean) => value ? "yes" : "no";
const knownWord = (word: string): word is RuleUsageLedgerGatewayWord => Object.prototype.hasOwnProperty.call(CALENDAR_WORDS, word);
const plainCount = (value: number) => typeof value === "number" && Number.isFinite(value) ? value : "";

/** A note row: the Gateway cell says NOTE, the text sits in the "Coverage meaning" column, every other cell is empty. */
function noteRow(policyId: string, text: string): CalendarCsvCell[] {
  const row: CalendarCsvCell[] = RULE_USAGE_CALENDAR_CSV_HEADER.map(() => "");
  row[0] = policyId; row[1] = "NOTE"; row[4] = text;
  return row;
}

/** The rows of the file: header, one row per ledger day and gateway, then the notes. */
export function ruleUsageLedgerCalendarCsv(calendar: RuleUsageLedgerCalendar, options: RuleUsageLedgerCalendarCsvOptions): CalendarCsvCell[][] {
  const { policyId } = options;
  const rows: CalendarCsvCell[][] = [[...RULE_USAGE_CALENDAR_CSV_HEADER]];
  const gateways = calendar.gateways ?? [];
  for (const day of calendar.ledgerDays ?? []) {
    const dayCells = (word: string, meaning: string, gateway: string): CalendarCsvCell[] => [
      policyId, gateway, day.ledgerDay, word, meaning, day.dayState, yesNo(day.open), yesNo(day.sealed), plainCount(day.uploads), plainCount(day.rows),
      plainCount(day.unattributableRows), typeof day.unattributableRatio === "number" && Number.isFinite(day.unattributableRatio) ? percent(day.unattributableRatio) : "",
      day.dayQuality, calendar.timezone ?? "",
    ];
    // A day with no gateway rows keeps one row with its day facts, so a held day is never missing from the file.
    if (gateways.length === 0) { rows.push(dayCells("", "", "")); continue; }
    gateways.forEach((gateway, index) => {
      const said = day.gatewayWords?.[index];
      const word: RuleUsageLedgerGatewayWord = typeof said === "string" && knownWord(said) ? said : "UNKNOWN";
      rows.push(dayCells(word, CALENDAR_WORDS[word].label, gateway.name || gateway.deviceId));
    });
  }
  const more = calendar.moreGateways ?? 0;
  if (more > 0) rows.push(noteRow(policyId, `${more} more enrolled ${more === 1 ? "gateway is" : "gateways are"} not in this answer`));
  if (calendar.daysHeld === 0) rows.push(noteRow(policyId, "no day is held"));
  if (gateways.length === 0) rows.push(noteRow(policyId, "this policy has no enrolled gateway"));
  if (calendar.degradedAboveRatio === null) rows.push(noteRow(policyId, "no limit is set for the unattributable share, so no day is marked DEGRADED"));
  return rows;
}

const safePart = (text: string) => text.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 80);

/**
 * `rule-usage-calendar-<policy id>-<yyyy-mm-dd>.csv`. Characters other than letters, digits, dash and underscore become `_`; the name never
 * carries a policy name or an object name. The day is the UTC day of the instant the caller passed.
 */
export function ruleUsageLedgerCalendarFileName(policyId: string, exportedAt: Date): string {
  const stamp = Number.isNaN(exportedAt.getTime()) ? "undated" : exportedAt.toISOString().slice(0, 10);
  return `rule-usage-calendar-${safePart(policyId || "") || "policy"}-${stamp}.csv`;
}
