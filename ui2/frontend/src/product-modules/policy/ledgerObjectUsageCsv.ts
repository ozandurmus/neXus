import type { RuleLedgerDetail, RuleLedgerMember } from "../../auth/adminApi";
import { COVERAGE_WORD_ORDER, countLabel, coverageDayWord, dimensionLabel, earlierRemovedSameNameLine, ledgerReasonWords, ledgerStateWords, observationLine } from "./ledgerObjectWords";

/**
 * The CSV of "Seen in logs, per object" (ledger amendment section 13 "Rule detail"; decisions D1 and D14). Pure: it is built from
 * the answer the panel has already read (the server masked the names for the aiview view), takes the instant of the export as a
 * parameter and never reads the clock. Names are written exactly as the server sent them. Words are the panel's own words; UNKNOWN
 * and NOT_AUDITABLE stay those words with their reason and are never folded into "not seen"; a day with no value is empty, never 0;
 * every age in the file is the age of the evidence (the covered days and the last covered day), never "now". The last column is the first uploaded
 * day the object was in the rule (`memberSince`, amendment 7.3): empty when the server sent none, and empty on a NOTE row, so every row has the same width.
 * Amendment 2026-12-13 (rule detail export): five columns after it carry the rule's coverage days (section 6.4) and the file lists, after the
 * member rows, one COVERAGE_COUNT row per coverage word and one COVERAGE_DAY row per listed day, oldest first, as the panel draws them. A day
 * counts only when its word is COVERED; a word this screen does not know is written as sent and is never counted. The same-name removed-rule
 * hint (7.4) is a NOTE row; it names no rule and carries no history. Every cell of those rows comes from the answer on screen (ROU-L1).
 */

export const LEDGER_OBJECT_USAGE_CSV_HEADER: readonly string[] = [
  "Row type", "Policy id", "Rule id", "Rule name", "Object kind", "Object", "Nesting depth", "State", "State explanation", "Observation",
  "Last seen day (UTC)", "First seen day (UTC)", "Days seen", "Flows", "Removed on",
  "Rule covered days", "Rule calendar span days", "Rule last covered day", "Rule log coverage word",
  "Not seen from", "Not seen to", "Contains month end", "Contains quarter end", "Contains year end",
  "In the rule since (first uploaded day)",
  "Coverage day", "Coverage word", "Coverage counted", "Coverage gateways missing", "Coverage basis",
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

const NO_COVERAGE_CELLS: readonly LedgerCsvCell[] = ["", "", "", "", ""];
/** A rule-wide row leaves the object cells empty: observation to removed-on (6) before the rule totals, the window and since columns (6) after them. */
const EMPTY_OBJECT_CELLS_BEFORE = 6;
const EMPTY_OBJECT_CELLS_AFTER = 6;
const emptyCells = (n: number): LedgerCsvCell[] => Array.from({ length: n }, () => "");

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
    ...NO_COVERAGE_CELLS,
  ];
}

function noteRow(detail: RuleLedgerDetail, policyId: string, state: string, text: string): LedgerCsvCell[] {
  return ["NOTE", policyId, detail.ruleId, detail.ruleName, "", "", "", state, text, "", "", "", "", "", "", ...ruleWideCells(detail), "", "", "", "", "", "", ...NO_COVERAGE_CELLS];
}

/** A rule-wide row: the rule cells are filled as on every row, every object cell is empty; only the state cells and the coverage cells carry the row. */
function coverageRow(type: "COVERAGE_COUNT" | "COVERAGE_DAY", detail: RuleLedgerDetail, policyId: string, state: string, explanation: string, coverage: readonly LedgerCsvCell[]): LedgerCsvCell[] {
  return [type, policyId, detail.ruleId, detail.ruleName, "", "", "", state, explanation, ...emptyCells(EMPTY_OBJECT_CELLS_BEFORE), ...ruleWideCells(detail), ...emptyCells(EMPTY_OBJECT_CELLS_AFTER), ...coverage];
}

const basisText = (basis: string | null | undefined) => basis === "SNAPSHOT_NEAREST" ? "nearest earlier snapshot" : basis ?? "";

/** The coverage rows and notes of the rule; nothing is invented for an answer from an older server. */
function coverageRows(detail: RuleLedgerDetail, policyId: string): { rows: LedgerCsvCell[][]; notes: LedgerCsvCell[][] } {
  const rows: LedgerCsvCell[][] = [], notes: LedgerCsvCell[][] = [];
  const list = detail.coverageDayList;
  if (!Array.isArray(list)) {
    notes.push(noteRow(detail, policyId, "", "The server sent no coverage days for this rule (an older server or none recorded)."));
  } else if (list.length === 0) {
    notes.push(noteRow(detail, policyId, "", "No coverage day is recorded for this rule."));
  }
  const counts = detail.coverageWordCounts ?? {};
  const positive = (word: string) => typeof counts[word] === "number" && counts[word] > 0;
  const words = [...COVERAGE_WORD_ORDER.filter(positive), ...Object.keys(counts).filter(word => !COVERAGE_WORD_ORDER.includes(word) && positive(word))];
  for (const word of words) {
    const known = coverageDayWord(word);
    rows.push(coverageRow("COVERAGE_COUNT", detail, policyId, known.short, `${known.explain} (${countLabel(counts[word])} ${counts[word] === 1 ? "day" : "days"})`, ["", word, "", "", ""]));
  }
  if (Array.isArray(list)) {
    // The server sends the newest day first; the panel draws the oldest first, and so does the file.
    for (const entry of [...list].reverse()) {
      const words = coverageDayWord(entry.word);
      rows.push(coverageRow("COVERAGE_DAY", detail, policyId, "", "", [
        day(entry.day), entry.word ?? "", words.counted ? "yes" : "no", typeof entry.missingGateways === "number" && Number.isFinite(entry.missingGateways) ? entry.missingGateways : "", basisText(entry.basis),
      ]));
    }
  }
  const notShown = typeof detail.coverageDayListNotShown === "number" ? detail.coverageDayListNotShown : 0;
  if (notShown > 0) notes.push(noteRow(detail, policyId, "", `${countLabel(notShown)} older coverage ${notShown === 1 ? "day exists and was" : "days exist and were"} not listed by the server`));
  const sameName = earlierRemovedSameNameLine(detail.earlierRemovedRuleSameName);
  if (sameName) notes.push(noteRow(detail, policyId, "", sameName));
  return { rows, notes };
}

/** The rows of the file: header, one row per member in the order the panel shows them, one per removed member, then the notes. */
export function ledgerObjectUsageCsv(detail: RuleLedgerDetail, options: LedgerObjectUsageCsvOptions): LedgerCsvCell[][] {
  const { policyId } = options;
  const members = detail.members ?? [];
  const removed = detail.removedMembers ?? [];
  const rows: LedgerCsvCell[][] = [[...LEDGER_OBJECT_USAGE_CSV_HEADER]];
  for (const member of members) rows.push(memberRow("OBJECT", detail, policyId, member));
  for (const member of removed) rows.push(memberRow("REMOVED", detail, policyId, member));
  const coverage = coverageRows(detail, policyId);
  rows.push(...coverage.rows);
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
  rows.push(...coverage.notes);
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
