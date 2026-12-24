import { toCsv } from "../../ui-kit/csv";
import { HYGIENE_SUMMARY_COLUMNS, expiredSplit, fleetColumnTotal, fleetRuleCounts, isInsightsOwned, type ExpiredDetail, type PolicyHygieneSummaryRowWithHa, type PolicyHygieneSummaryWithHa } from "./PolicyHygieneSummaryTable";

/**
 * Fleet hygiene summary as CSV (Policy > Hygiene, no container open): the rows of the table on screen, one per stored container,
 * read from the answer already loaded -- no request, no clock (the instant is a parameter), no rule text, no object names, no findings text.
 * A container that is not analysed yet is marked in every count cell, never 0; a value the answer does not carry is UNKNOWN, never invented.
 * Container and source names are written as the answer carries them (the service masks them for a masked session).
 */
export const NOT_ANALYSED = "NOT ANALYSED YET";
const UNKNOWN = "UNKNOWN";
/** The cell of a count the Insights engine owns for this container (Check Point, Palo Alto): the number is on the container's own screen. */
const IN_INSIGHTS = "IN INSIGHTS";
/** The ended / ending-soon split of the "expired" class is its own pair of columns; the combined class keeps its label from the table, plus the unit. */
const EXPIRED_LABEL = "Expired or expiring (rules)";

const isCount = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0;
const count = (n: unknown): string | number => (isCount(n) ? n : UNKNOWN);
const text = (s: unknown): string => (typeof s === "string" && s.trim() !== "" ? s : UNKNOWN);

/** The rules by rulebase, never one mixed number (PO 2026-12-09, section 9 item 4); the all-rulebase number is not in the file. */
const RULE_COUNT_HEADER: readonly string[] = ["Access rules", "Inline-layer access rules", "NAT rules", "Other rules"];

export const HYGIENE_FLEET_CSV_HEADER: readonly string[] = [
  "Container", "Source", "Snapshot at", "State", ...RULE_COUNT_HEADER,
  ...HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => (key === "expired" ? EXPIRED_LABEL : label)),
  "Ended", "Ending soon", "Time split as of", "HA outcome", "HA reason",
  "Summary pending containers", "Exported at",
];

/** The split cells (ended, ending soon, as of); UNKNOWN when the answer carries no usable split (the same test as the table's `expiredSplit`). */
function splitCells(detail: ExpiredDetail | undefined): readonly (string | number)[] {
  if (expiredSplit(detail) === null || !detail) return [UNKNOWN, UNKNOWN, UNKNOWN];
  return [detail.ended, detail.expiring, text(detail.asOf)];
}

/**
 * HA outcome and reason cells. The service sends the HA fields only for a container that belongs to a pair, so no HA field at all
 * is a non-HA container (empty); a pair field without its outcome, or a word outside the closed set, is UNKNOWN. An explicit
 * `NOT_AN_HA_PAIR` outcome (not sent today) is written as `NOT AN HA PAIR`. An explicit null reason is empty; a missing one on an HA row is UNKNOWN.
 */
function haCells(row: PolicyHygieneSummaryRowWithHa): readonly string[] {
  const outcome: unknown = row.haOutcome;
  const hasPairField = row.pairRef !== undefined || row.haContext !== undefined || row.haReason !== undefined;
  if (outcome === undefined || outcome === null) return hasPairField ? [UNKNOWN, row.haReason ? row.haReason : UNKNOWN] : ["", ""];
  if (outcome === "NOT_AN_HA_PAIR") return ["NOT AN HA PAIR", ""];
  const word = outcome === "SAME" || outcome === "HA_POLICY_DIVERGENT" || outcome === "UNKNOWN" ? outcome : UNKNOWN;
  return [word, row.haReason === undefined ? UNKNOWN : (row.haReason ?? "")];
}

/** `labelWords` names a chosen label filter on a line above the column names; without one the file is as before. */
export function buildHygieneFleetCsv(summary: PolicyHygieneSummaryWithHa, nowIso: string, labelWords = ""): string {
  const envelope = [summary.pending, nowIso] as const;
  const rows: (string | number)[][] = [...(labelWords ? [[`Label filter (approved labels): ${labelWords}`]] : []), [...HYGIENE_FLEET_CSV_HEADER]];
  for (const row of summary.containers) {
    const analysed = row.state === "READY" && !!row.counts;
    const counts = row.counts;
    rows.push([
      row.containerName, row.sourceName, text(row.snapshotAt), analysed ? "READY" : NOT_ANALYSED,
      ...(analysed ? [count(row.accessRules), count(row.inlineLayerRules), count(row.natRules), count(row.otherRules)] : RULE_COUNT_HEADER.map(() => NOT_ANALYSED)),
      ...HYGIENE_SUMMARY_COLUMNS.map(([key]) => (!analysed ? NOT_ANALYSED : isInsightsOwned(row, key) ? IN_INSIGHTS : count(counts?.[key]))),
      ...(analysed ? splitCells(row.expiredDetail) : [NOT_ANALYSED, NOT_ANALYSED, NOT_ANALYSED]),
      ...haCells(row), ...envelope,
    ]);
  }
  const analysedCount = summary.containers.length - summary.pending;
  const ruleTotals = fleetRuleCounts(summary);
  rows.push([
    `TOTAL - ${analysedCount} analysed of ${summary.containers.length}`, "", "", "", count(ruleTotals.access), count(ruleTotals.inlineLayer), count(ruleTotals.nat), count(ruleTotals.other),
    ...HYGIENE_SUMMARY_COLUMNS.map(([key]) => { const total = summary.totals ? fleetColumnTotal(summary, key) : undefined; return total === null ? IN_INSIGHTS : count(total); }),
    ...splitCells(summary.expiredDetailTotals), "", "", ...envelope,
  ]);
  if (summary.pending > 0) {
    rows.push([
      `INCOMPLETE: ${summary.pending} containers not analysed yet; totals cover the analysed ones only`,
      ...Array<string>(HYGIENE_FLEET_CSV_HEADER.length - 3).fill(""), ...envelope,
    ]);
  }
  return toCsv(rows);
}

/** `policy-hygiene-fleet-<UTC date of nowIso>.csv`; an instant that does not parse says so in the name instead of reading a clock. */
export function hygieneFleetCsvFileName(_summary: PolicyHygieneSummaryWithHa, nowIso: string): string {
  const at = Date.parse(nowIso);
  return `policy-hygiene-fleet-${Number.isFinite(at) ? new Date(at).toISOString().slice(0, 10) : "unknown-date"}.csv`;
}
