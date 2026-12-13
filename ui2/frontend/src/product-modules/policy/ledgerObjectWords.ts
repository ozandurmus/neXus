import type { RuleLedgerMember, ObjectLedgerState } from "../../auth/adminApi";
import type { StateRole } from "../../theme/tokens";
import { STATE_WORDS } from "./ruleUsageWords";

/**
 * The words of the rule detail "Seen in logs, per object" (ledger amendment section 13, decisions D1 and D14). The server
 * answers in closed words; the screen says them as sentences. A phrase this table does not know is shown as received, never
 * replaced by a guess, and UNKNOWN is never worded like "not used".
 */

export const LEDGER_STATE_WORDS: Readonly<Record<ObjectLedgerState, { readonly tone: StateRole; readonly word: string; readonly explain: string }>> = {
  USED: { tone: "ok", word: "Seen", explain: "The uploaded logs show traffic for this object, and no covered day has passed since the day it was last seen." },
  NOT_SEEN: { tone: "warn", word: "Not seen", explain: "No traffic for this object on the covered days counted below. This is not proof that the object is unused." },
  NOT_AUDITABLE: STATE_WORDS.NOT_AUDITABLE,
  UNKNOWN: STATE_WORDS.UNKNOWN,
  REMOVED_FROM_RULE: { tone: "neutral", word: "Removed from rule", explain: "The object was taken out of the rule; its history stays." },
};
export const ledgerStateWords = (state: string) => LEDGER_STATE_WORDS[state as ObjectLedgerState] ?? LEDGER_STATE_WORDS.UNKNOWN;

/** The closed reason phrases of the ledger detail, said as sentences. */
const LEDGER_REASONS: Readonly<Record<string, string>> = {
  "no day uploaded for this policy": "No log day has been uploaded for this policy, so nothing is known about its objects.",
  "rule has no stable identity in the ledger": "The rule has no stable identity (no uid or uuid), so the ledger holds nothing for it.",
  "rule identity is not unique in the policy": "Two rules of the policy share one identity, so the ledger cannot tell their traffic apart.",
  "Cisco ASA rules are not in the ledger": "Cisco ASA rules have no stable identity in the logs, so they are not in the ledger.",
  "rule does not log": "The rule does not log, so its objects cannot be audited from logs.",
  "log setting of the rule is not known": "The log setting of the rule is not known, so its objects are not judged.",
  "no covered day since the member entered the rule": "No covered day has passed since the object entered the rule (or was last seen), so nothing can be said yet.",
  "member not recorded in the ledger": "The ledger has not recorded this object as a member of the rule yet.",
  "membership change not yet recorded": "The stored rule and the ledger disagree about this member; the next upload records the change.",
  "group with exclusion is not expanded": "A group with exclusion is not expanded in the ledger, so its members are not judged.",
  "any": "The cell is Any: every flow matches it, so its use cannot be told apart.",
  "negated cell": "The cell is negated; the usage of a negated cell is not worked out.",
  "object not in snapshot": "The object is referenced by the rule but is not in the stored policy snapshot. This is a collection gap.",
  "member object not in snapshot": "This member of a group is not in the stored policy snapshot. This is a collection gap.",
  "unresolved object": "The object is not resolved in the stored policy snapshot, so what it holds is not known.",
  "group cycle or depth limit": "The group contains itself or is nested too deeply to expand.",
};
export function ledgerReasonWords(reason: string | null | undefined): string {
  const text = (reason ?? "").trim();
  if (!text) return "No reason was given by the server.";
  return LEDGER_REASONS[text] ?? `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;
}

const days = (n: number) => `${n.toLocaleString("en-US")} covered ${n === 1 ? "day" : "days"}`;

/**
 * The line D1 asks for, only for a NOT_SEEN entry: "Under observation, not seen for N covered days" below the threshold and
 * "Not seen for N covered days - candidate" from it. Empty for every other state: UNKNOWN and NOT_AUDITABLE are never worded as not seen.
 */
export function observationLine(member: Pick<RuleLedgerMember, "ledgerState" | "ledgerObservation" | "notSeenCoveredDays">): string {
  if (member.ledgerState !== "NOT_SEEN" || member.notSeenCoveredDays == null) return "";
  if (member.ledgerObservation === "CANDIDATE") return `Not seen for ${days(member.notSeenCoveredDays)} - candidate`;
  return `Under observation, not seen for ${days(member.notSeenCoveredDays)}`;
}

type WindowFields = Pick<RuleLedgerMember, "ledgerState" | "notSeenWindowFrom" | "notSeenWindowTo" | "calendarFacts">;
const isDay = (day: string | null | undefined): day is string => !!day && /^\d{4}-\d{2}-\d{2}$/.test(day);

/** The window of a not-seen count and its calendar span as words ("2026-09-01 - 2026-11-30, 91 calendar days"); empty when the entry has no window. */
export function notSeenWindowLine(member: WindowFields): string {
  if (member.ledgerState !== "NOT_SEEN" || !isDay(member.notSeenWindowFrom) || !isDay(member.notSeenWindowTo)) return "";
  const span = member.calendarFacts?.spanDays;
  const spanText = typeof span === "number" && Number.isFinite(span) ? `, ${span.toLocaleString("en-US")} calendar ${span === 1 ? "day" : "days"}` : "";
  return `${member.notSeenWindowFrom} - ${member.notSeenWindowTo}${spanText}`;
}

/**
 * The calendar facts as words ("contains a month end, a quarter end; no year end"), no probability, no percentage (design 3.3). Empty
 * when the entry has no window or the server sent no facts: a missing window is never worded "no year end".
 */
export function calendarFactsLine(member: WindowFields): string {
  const facts = member.calendarFacts;
  if (member.ledgerState !== "NOT_SEEN" || !facts || !isDay(member.notSeenWindowFrom) || !isDay(member.notSeenWindowTo)) return "";
  const has = [facts.monthEnd && "a month end", facts.quarterEnd && "a quarter end", facts.yearEnd && "a year end"].filter(Boolean);
  const lacks = [!facts.monthEnd && "month end", !facts.quarterEnd && "quarter end", !facts.yearEnd && "year end"].filter(Boolean);
  const contains = has.length ? `contains ${has.join(", ")}` : "";
  const no = lacks.length ? `no ${lacks.join(", ")}` : "";
  return [contains, no].filter(Boolean).join("; ");
}

/** The sentence a window without a year end carries (Policy Insights design 3.3); empty when the window has a year end or there is no window. */
export const NO_YEAR_END_SENTENCE = "This window does not contain a year end; a yearly job would not show in it.";
export function noYearEndSentence(member: WindowFields): string {
  const facts = member.calendarFacts;
  if (member.ledgerState !== "NOT_SEEN" || !facts || !isDay(member.notSeenWindowFrom) || !isDay(member.notSeenWindowTo)) return "";
  return facts.yearEnd ? "" : NO_YEAR_END_SENTENCE;
}

/**
 * The one calm line of a rule whose name an earlier removed rule carried (amendment 7.4, presentation only). Empty unless the server sent a
 * ledger day and a positive whole count: nothing is guessed. It names no rule and carries no history.
 */
export function earlierRemovedSameNameLine(hint: { readonly removedOn?: string | null; readonly count?: number | null } | null | undefined): string {
  if (!hint || !isDay(hint.removedOn) || typeof hint.count !== "number" || !Number.isInteger(hint.count) || hint.count < 1) return "";
  const many = hint.count === 1 ? "" : `; ${hint.count.toLocaleString("en-US")} removed rules with this name`;
  return `A removed rule had this name (removed on ${hint.removedOn}${many}). It is a different rule: its usage history is not carried over, so this rule starts under observation.`;
}

/** A ledger day as written; a missing day is "—". */
export const dayText = (day: string | null | undefined) => day && /^\d{4}-\d{2}-\d{2}$/.test(day) ? day : "—";
export const countLabel = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString("en-US") : "UNKNOWN";

/** The first uploaded day an object was in the rule (amendment 7.3), or null when the server sent none or not a day: an absent value is never a guessed day. */
export const memberSinceDay = (member: Pick<RuleLedgerMember, "ledgerMemberSince">): string | null => isDay(member.ledgerMemberSince) ? member.ledgerMemberSince : null;

/** "In the rule since <day>" for a member with a recorded day; "Since: not recorded" otherwise (never a dash that reads like zero, never today). */
export const memberSinceLine = (member: Pick<RuleLedgerMember, "ledgerMemberSince">): string => {
  const since = memberSinceDay(member);
  return since ? `In the rule since ${dayText(since)}` : "Since: not recorded";
};

/** The kind of an object as the rule detail words it; a dimension this table does not know is shown as received. */
export const dimensionLabel = (dimension: string) => dimension === "source" ? "Source" : dimension === "destination" ? "Destination" : dimension === "service" ? "Service" : dimension;

/**
 * The closed coverage words of a rule-day, said plainly (ledger amendment section 6.4). Only COVERED counts toward the covered days;
 * a word this table does not know is shown as received and never looks counted.
 */
export const COVERAGE_DAY_WORDS: Readonly<Record<string, { readonly short: string; readonly explain: string; readonly counted: boolean }>> = {
  COVERED: { short: "covered", explain: "counted", counted: true },
  COUNTER_COVERED: { short: "covered by counters", explain: "covered by a hit counter, not counted as a covered day yet", counted: false },
  PARTIAL_GATEWAYS: { short: "partial gateways", explain: "not every gateway of the rule was uploaded", counted: false },
  NOT_LOGGED: { short: "rule not logging", explain: "the rule does not log", counted: false },
  LOG_UNKNOWN: { short: "log setting unknown", explain: "whether the rule logs is not known", counted: false },
  RULE_CHANGED: { short: "rule changed", explain: "the rule changed that day", counted: false },
  LOG_COUNTER_MISMATCH: { short: "logs and counters disagree", explain: "the logs and the hit counters of the rule disagree for that day", counted: false },
  DEGRADED: { short: "degraded", explain: "too many log rows could not be attributed", counted: false },
};
export const COVERAGE_WORD_ORDER = Object.keys(COVERAGE_DAY_WORDS);
export const coverageDayWord = (word: string | null | undefined) =>
  (word && COVERAGE_DAY_WORDS[word]) || { short: word ? `unknown word ${word}` : "unknown", explain: "the server sent a word this screen does not know; it is not counted", counted: false };
