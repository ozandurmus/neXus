import type { RuleLedgerDetail, RuleLedgerMember } from "../../auth/adminApi";
import { countLabel, dimensionLabel, ledgerReasonWords, ledgerStateWords, observationLine } from "./ledgerObjectWords";

/**
 * The CSV of "Seen in logs, per object" (ledger amendment section 13 "Rule detail"; decisions D1 and D14). Pure: it is built from
 * the answer the panel has already read (the server masked the names for the aiview view), takes the instant of the export as a
 * parameter and never reads the clock. Names are written exactly as the server sent them. Words are the panel's own words; UNKNOWN
 * and NOT_AUDITABLE stay those words with their reason and are never folded into "not seen"; a day with no value is empty, never 0;
 * every age in the file is the age of the evidence (the covered days and the last covered day), never "now". The last column is the first uploaded
 * day the object was in the rule (`memberSince`, amendment 7.3): empty when the server sent none, and empty on a NOTE row, so every row has the same width.
 */

export const LEDGER_OBJECT_USAGE_CSV_HEADER: readonly string[] = [
  "Row type", "Policy id", "Rule id", "Rule name", "Object kind", "Object", "Nesting depth", "State", "State explanation", "Observation",
  "Last seen day (UTC)", "First seen day (UTC)", "Days seen", "Flows", "Removed on",
  "Rule covered days", "Rule calendar span days", "Rule last covered day", "Rule log coverage word",
  "Not seen from", "Not seen to", "Contains month end", "Contains quarter end", "Contains year end",
  "In the rule since (first uploaded day)",
];

export type LedgerCsvCell = string | number | null | undefined;
export interface LedgerObjectUsageCsvOptions {
  readonly policyId: string;
  /** The instant of the export, taken once by the caller. The model does not use it in a cell; it is part of the call so a file name and a file body share one moment. */
  readonly exportedAt: Date;
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
/** A ledger day as the server sent it; anything else is empty, never a guessed day. */
const day = (value: string | null | undefined) => value && DAY.test(value) ? value : "";
/** A count: a finite number is written plain (no thousands separator); a count the server did not send is the word UNKNOWN, never 0. */
const count = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? value : "UNKNOWN";

/** yes / no for a window that exists, empty when there is no window (never "no" for a missing window). */
const yesNo = (value: boolean | null | undefined) => typeof value === "boolean" ? (value ? "yes" : "no") : "";

/** The window of the not-seen count and its calendar facts; all empty unless the entry is NOT_SEEN with a window. */
function windowCells(member: RuleLedgerMember): LedgerCsvCell[] {
  const from = day(member.notSeenWindowFrom), to = day(member.notSeenWindowTo);
  const facts = member.ledgerState === "NOT_SEEN" && from && to ? member.calendarFacts : null;
  if (!facts) return ["", "", "", "", ""];
  return [from, to, yesNo(facts.monthEnd), yesNo(facts.quarterEnd), yesNo(facts.yearEnd)];
}

function ruleWideCells(detail: RuleLedgerDetail): LedgerCsvCell[] {
  return [count(detail.coveredDays), count(detail.calendarSpanDays), day(detail.lastCoveredDay), detail.latestCoverageWord ?? ""];
}

function memberRow(type: "OBJECT" | "REMOVED", detail: RuleLedgerDetail, policyId: string, member: RuleLedgerMember): LedgerCsvCell[] {
  const state = ledgerStateWords(member.ledgerState);
  const explained = member.ledgerState === "UNKNOWN" || member.ledgerState === "NOT_AUDITABLE";
  // As in the panel: the days seen and the flows are a dash (empty here) when there is no traffic and no first-seen day.
  const seen = (value: number) => (member.ledgerFirstSeen || value ? count(value) : "");
  return [
    type, policyId, detail.ruleId, detail.ruleName, dimensionLabel(member.dimension), member.name || member.objectId, Math.max(0, member.depth ?? 0),
    state.word, explained ? ledgerReasonWords(member.ledgerReason) : "", type === "OBJECT" ? observationLine(member) : "",
    day(member.ledgerLastSeen), day(member.ledgerFirstSeen), seen(member.daysSeen), seen(member.flowCount),
    type === "REMOVED" ? day(member.ledgerRemovedOn) : "", ...ruleWideCells(detail), ...windowCells(member), day(member.ledgerMemberSince),
  ];
}

function noteRow(detail: RuleLedgerDetail, policyId: string, state: string, text: string): LedgerCsvCell[] {
  return ["NOTE", policyId, detail.ruleId, detail.ruleName, "", "", "", state, text, "", "", "", "", "", "", ...ruleWideCells(detail), "", "", "", "", "", ""];
}

/** The rows of the file: header, one row per member in the order the panel shows them, one per removed member, then the notes. */
export function ledgerObjectUsageCsv(detail: RuleLedgerDetail, options: LedgerObjectUsageCsvOptions): LedgerCsvCell[][] {
  const { policyId } = options;
  const members = detail.members ?? [];
  const removed = detail.removedMembers ?? [];
  const rows: LedgerCsvCell[][] = [[...LEDGER_OBJECT_USAGE_CSV_HEADER]];
  for (const member of members) rows.push(memberRow("OBJECT", detail, policyId, member));
  for (const member of removed) rows.push(memberRow("REMOVED", detail, policyId, member));
  const unlisted = detail.membersNotShown ?? 0;
  if (unlisted > 0) {
    rows.push(noteRow(detail, policyId, "", `${countLabel(unlisted)}${detail.membersNotShownIsLowerBound ? " or more" : ""} more objects were not listed by the server`));
  }
  if (detail.ledgerState === "UNKNOWN" || detail.ledgerState === "NOT_AUDITABLE") {
    rows.push(noteRow(detail, policyId, `Rule: ${ledgerStateWords(detail.ledgerState).word}`, ledgerReasonWords(detail.ledgerReason)));
  }
  if (detail.identityFallback) {
    rows.push(noteRow(detail, policyId, "", "This rule is identified by its name: a rename starts a new history."));
  }
  if (members.length === 0 && removed.length === 0) {
    rows.push(noteRow(detail, policyId, "", "The ledger lists no object for this rule."));
  }
  return rows;
}

const safePart = (text: string) => text.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 80);

/**
 * `rule-usage-<rule id, else rule name>-<yyyy-mm-dd>.csv`. Characters other than letters, digits, dash and underscore become `_`;
 * the name never carries an object name. The day is the UTC day of the instant the caller passed.
 */
export function ledgerObjectUsageFileName(detail: Pick<RuleLedgerDetail, "ruleId" | "ruleName">, exportedAt: Date): string {
  const stamp = Number.isNaN(exportedAt.getTime()) ? "undated" : exportedAt.toISOString().slice(0, 10);
  const part = safePart(detail.ruleId || detail.ruleName || "") || "rule";
  return `rule-usage-${part}-${stamp}.csv`;
}
