import type { RuleUsageLedgerSummary } from "../../auth/adminApi";
import { ledgerReasons } from "./ruleUsageLedgerWords";

/**
 * The CSV of the "Days held by the ledger" table of the Daily uploads panel (ledger amendment sections 7.4 and 13; ROU-L1). Pure: it is built from the
 * summary the panel has already read (counts, dates and closed words only), takes the instant of the export as a parameter and never reads the clock.
 * One row per held day in the order of the answer (newest first). A count that is not a finite number is written empty, never 0; an empty cell means
 * "not recorded". No upload file name, header, mapping or digest is part of the summary the file is made from, so none can be written.
 */

export const RULE_USAGE_DAYS_CSV_HEADER: readonly string[] = [
  "Policy id", "Day", "State of the day", "Uploads of the day", "Rows read", "Rows attributed to a rule", "Rows with no usable rule identity",
  "Rows whose rule is not in this policy", "Gateways covered", "Rows not used, by reason", "Rule coverage",
];

export type DaysCsvCell = string | number | null | undefined;
export interface RuleUsageLedgerDaysCsvOptions {
  readonly policyId: string;
  /** The instant of the export, taken once by the caller. It is part of the call so a file name and a file body share one moment; no cell uses it. */
  readonly exportedAt: Date;
}

const plainCount = (value: number) => typeof value === "number" && Number.isFinite(value) ? value : "";

/** A note row: the Day cell says NOTE, the text sits in the "State of the day" column, every other cell is empty. */
function noteRow(policyId: string, text: string): DaysCsvCell[] {
  const row: DaysCsvCell[] = RULE_USAGE_DAYS_CSV_HEADER.map(() => "");
  row[0] = policyId; row[1] = "NOTE"; row[2] = text;
  return row;
}

/** The rows of the file: header, one row per held day, then the notes. */
export function ruleUsageLedgerDaysCsv(summary: Pick<RuleUsageLedgerSummary, "days" | "daysHeld" | "moreDays">, options: RuleUsageLedgerDaysCsvOptions): DaysCsvCell[][] {
  const { policyId } = options;
  const rows: DaysCsvCell[][] = [[...RULE_USAGE_DAYS_CSV_HEADER]];
  for (const day of summary.days ?? []) {
    rows.push([
      policyId, day.day, day.status === "SEALED" ? "Sealed (no longer correctable)" : "Correctable", plainCount(day.uploads), plainCount(day.rows),
      plainCount(day.attributedRows), plainCount(day.unattributableRows), plainCount(day.notInSnapshotRows), plainCount(day.gatewayCount),
      ledgerReasons(day.invalidByReason).join("; ") || "none", day.coverage ?? "",
    ]);
  }
  const more = summary.moreDays;
  if (typeof more === "number" && more > 0) rows.push(noteRow(policyId, `${more} more ${more === 1 ? "day is" : "days are"} held, older than the days in this answer`));
  if (summary.daysHeld === 0) rows.push(noteRow(policyId, "no day is held"));
  return rows;
}

const safePart = (text: string) => text.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 80);

/**
 * `rule-usage-days-<policy id>-<yyyy-mm-dd>.csv`. Characters other than letters, digits, dash and underscore become `_`; the name never carries a policy
 * name or an object name. The day is the UTC day of the instant the caller passed.
 */
export function ruleUsageLedgerDaysFileName(policyId: string, exportedAt: Date): string {
  const stamp = Number.isNaN(exportedAt.getTime()) ? "undated" : exportedAt.toISOString().slice(0, 10);
  return `rule-usage-days-${safePart(policyId || "") || "policy"}-${stamp}.csv`;
}
