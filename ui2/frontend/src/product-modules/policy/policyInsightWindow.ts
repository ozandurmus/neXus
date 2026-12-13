import { formatCount } from "../../ui-kit/format";
import { COVERAGE_WORD_ORDER, calendarFactsLine, coverageDayWord, noYearEndSentence, notSeenWindowLine } from "./ledgerObjectWords";

/**
 * The counted window of an I13 finding (Unused cell member) as words: which days were counted, which calendar facts the window holds,
 * the fixed no-year-end sentence, and which days were not counted and why (ledger amendment sections 6.8 and 12, row I13; Policy Insights
 * design 3.3). The words come from the helpers of the rule detail ("Seen in logs, per object"); this file only adapts the Insights counter
 * to their input. Nothing is guessed: no window, no facts and no gaps print nothing, and a missing window is never worded "no year end".
 */

type WindowInput = Parameters<typeof notSeenWindowLine>[0];

/** The most gap words listed; the rest is "+N more". */
export const GAP_WORD_CAP = 3;

/** The ledger day (UTC) of an instant the counter carries ("2026-09-01T00:00:00Z"); null for anything else, never a guess. */
function ledgerDay(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = /^(\d{4}-\d{2}-\d{2})T00:00:00(?:\.0+)?Z$/.exec(value);
  return match ? match[1] : null;
}

function windowInput(counter: Readonly<Record<string, unknown>>): WindowInput {
  const facts = counter.calendarFacts;
  const f = facts && typeof facts === "object" ? facts as Record<string, unknown> : null;
  const valid = f && typeof f.monthEnd === "boolean" && typeof f.quarterEnd === "boolean" && typeof f.yearEnd === "boolean"
    && typeof f.spanDays === "number" && Number.isFinite(f.spanDays);
  return {
    ledgerState: "NOT_SEEN",
    notSeenWindowFrom: ledgerDay(counter.rangeStart),
    notSeenWindowTo: ledgerDay(counter.rangeEnd),
    calendarFacts: valid ? { monthEnd: f.monthEnd as boolean, quarterEnd: f.quarterEnd as boolean, yearEnd: f.yearEnd as boolean, spanDays: f.spanDays as number } : null,
  };
}

/** "N days not counted: <closed word>", most days first, at most {@link GAP_WORD_CAP} words, then "+N more". Empty when nothing was left out. */
export function coverageGapLine(gaps: unknown): string {
  if (!gaps || typeof gaps !== "object" || Array.isArray(gaps)) return "";
  const entries = Object.entries(gaps as Record<string, unknown>)
    .filter((entry): entry is [string, number] => entry[0] !== "COVERED" && typeof entry[1] === "number" && Number.isFinite(entry[1]) && entry[1] > 0)
    .sort((a, b) => b[1] - a[1] || (COVERAGE_WORD_ORDER.indexOf(a[0]) + 1 || 99) - (COVERAGE_WORD_ORDER.indexOf(b[0]) + 1 || 99) || a[0].localeCompare(b[0]));
  if (!entries.length) return "";
  const shown = entries.slice(0, GAP_WORD_CAP).map(([word, count]) => `${formatCount(count)} ${count === 1 ? "day" : "days"} not counted: ${coverageDayWord(word).short}`);
  const more = entries.length - GAP_WORD_CAP;
  return `${shown.join("; ")}${more > 0 ? ` +${formatCount(more)} more` : ""}`;
}

export interface InsightWindowWords {
  /** "2026-09-01 - 2026-11-30, 91 calendar days"; empty without a window. */
  readonly window: string;
  /** "contains a month end, a quarter end; no year end"; empty without a window or facts. */
  readonly facts: string;
  /** The fixed sentence of a window without a year end; empty otherwise. */
  readonly noYearEnd: string;
  /** The coverage gaps; empty when the counter names none. */
  readonly gaps: string;
}

export function i13WindowWords(counter: Readonly<Record<string, unknown>> | null | undefined): InsightWindowWords {
  if (!counter) return { window: "", facts: "", noYearEnd: "", gaps: "" };
  const input = windowInput(counter);
  return { window: notSeenWindowLine(input), facts: calendarFactsLine(input), noYearEnd: noYearEndSentence(input), gaps: coverageGapLine(counter.coverageGaps) };
}

/** The lines of {@link i13WindowWords} in the order the screens print them, empty ones left out. */
export function i13WindowLines(counter: Readonly<Record<string, unknown>> | null | undefined): string[] {
  const words = i13WindowWords(counter);
  return [words.window && `Counted window: ${words.window}`, words.facts && `Calendar facts: ${words.facts}`, words.noYearEnd, words.gaps].filter((line): line is string => !!line);
}
