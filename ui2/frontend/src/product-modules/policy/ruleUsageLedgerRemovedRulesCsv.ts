import type { RuleUsageLedgerRemovedRules } from "../../modules/policy/api";
import { removedRuleDaysSeen, removedRuleFlows, removedRuleKept, removedRuleLabel, removedRuleSeen } from "./ruleUsageLedgerWords";

/**
 * The CSV of the "Removed rules" list of the Daily uploads panel (ledger amendment sections 7.4 and 13; ROU-L1). Pure: it is built from the removed-rules
 * answer the panel has already read, takes the instant of the export as a parameter and never reads the clock. One row per removed rule in the order of the
 * answer (newest removal first), written with the words the list uses; a rule the ledger holds no row for keeps the screen's word (UNKNOWN), never 0.
 * No file is made when the read was unreadable or the list is empty: an empty file would read as "nothing was removed".
 */

export const RULE_USAGE_REMOVED_CSV_HEADER: readonly string[] = [
  "Policy id", "Rule", "Removed from the policy", "Last day seen in the logs", "Days seen in the logs", "Flows counted", "History in the ledger",
];

export type RemovedCsvCell = string | number | null | undefined;
export interface RuleUsageLedgerRemovedRulesCsvOptions {
  readonly policyId: string;
  /** The instant of the export, taken once by the caller. It is part of the call so a file name and a file body share one moment; no cell uses it. */
  readonly exportedAt: Date;
}

/** True when there is something to export: the read succeeded and named at least one rule. */
export const removedRulesExportable = (removed: RuleUsageLedgerRemovedRules | undefined): boolean => !!removed && !removed.unreadable && removed.rules.length > 0;

/** A note row: the Rule cell says NOTE, the text sits in the "Removed from the policy" column, every other cell is empty. */
function noteRow(policyId: string, text: string): RemovedCsvCell[] {
  const row: RemovedCsvCell[] = RULE_USAGE_REMOVED_CSV_HEADER.map(() => "");
  row[0] = policyId; row[1] = "NOTE"; row[2] = text;
  return row;
}

/** The rows of the file: header, one row per removed rule, then the note. Only the header when nothing is exportable (the caller offers no file then). */
export function ruleUsageLedgerRemovedRulesCsv(removed: RuleUsageLedgerRemovedRules, options: RuleUsageLedgerRemovedRulesCsvOptions): RemovedCsvCell[][] {
  const { policyId } = options;
  const rows: RemovedCsvCell[][] = [[...RULE_USAGE_REMOVED_CSV_HEADER]];
  if (removed.unreadable) return rows;
  for (const rule of removed.rules) {
    rows.push([policyId, removedRuleLabel(rule), rule.removedOn, removedRuleSeen(rule), removedRuleDaysSeen(rule), removedRuleFlows(rule), removedRuleKept(rule)]);
  }
  const more = removed.notShown;
  if (typeof more === "number" && more > 0) rows.push(noteRow(policyId, `${more} more removed ${more === 1 ? "rule" : "rules"}, removed earlier than the rules in this answer`));
  return rows;
}

const safePart = (text: string) => text.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 80);

/**
 * `rule-usage-removed-rules-<policy id>-<yyyy-mm-dd>.csv`. Characters other than letters, digits, dash and underscore become `_`; the name never carries a
 * policy name or a rule name. The day is the UTC day of the instant the caller passed.
 */
export function ruleUsageLedgerRemovedRulesFileName(policyId: string, exportedAt: Date): string {
  const stamp = Number.isNaN(exportedAt.getTime()) ? "undated" : exportedAt.toISOString().slice(0, 10);
  return `rule-usage-removed-rules-${safePart(policyId || "") || "policy"}-${stamp}.csv`;
}
