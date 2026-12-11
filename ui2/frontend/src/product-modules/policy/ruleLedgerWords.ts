import type { RuleCoverageWord, RuleLedgerEntry, RuleLedgerReason, RuleLedgerState } from "../../auth/adminApi";

/**
 * The words of the rule table's "Seen in logs" column and of the rule detail's log-evidence card (amendment section 13). Pure:
 * every sentence a test can pin lives here. This is log evidence only; it is never merged with the hit counters, and nothing
 * here is ever worded as "unused", "safe", "ok" or "healthy": a rule that was not seen, or whose logs cannot show it, is a
 * statement about the uploaded logs and nothing more.
 */

/** The contract wording wherever the ledger says a rule or member was not seen (section 12). */
export const NOT_SEEN_SENTENCE = "Not seen in the covered period. This is not proof that the object is unused.";

export const SEEN_IN_LOGS_HEADER = "Seen in logs";
export const COUNTER_HEADER = "Hits (counter)";
export const LAST_HIT_COUNTER_HEADER = "Last hit (counter)";
export const FIRST_HIT_COUNTER_HEADER = "First hit (counter)";
export const LOG_EVIDENCE_UNAVAILABLE = "Log evidence unavailable";

/** How the ledger call for the visible page stands. `ready` carries the entries by rule id. */
export type RuleLedgerLoad = { status: "loading" } | { status: "unavailable" } | { status: "ready"; entries: ReadonlyMap<string, RuleLedgerEntry> };
export const LEDGER_LOADING: RuleLedgerLoad = { status: "loading" };
export const LEDGER_UNAVAILABLE: RuleLedgerLoad = { status: "unavailable" };

export type LedgerTone = "seen" | "neutral" | "warn";
export type LedgerKind = RuleLedgerState | "LOADING" | "UNAVAILABLE";
export interface RuleLedgerWords {
  kind: LedgerKind;
  /** The first line of the cell. */
  head: string;
  /** The second line: the age of the evidence and the covered days, or the reason. */
  sub: string;
  /** The full explanation; also the cell's hover text. */
  detail: string;
  tone: LedgerTone;
  /** "3 covered days" (the count says what it counts), or "" when no day is recorded. */
  coveredDays: string;
  /** True only for a not-seen rule the ledger flags as never in an upload (amendment 6.5); the state does not change. */
  neverInExport: boolean;
}

/** The sub line of a not-seen rule that never appears in an upload (amendment 6.5): it names the check, not a verdict on the rule. */
export const NEVER_IN_EXPORT_SUB = "Never in an upload: check that the export query includes this rule's traffic";
export const NEVER_IN_EXPORT_DETAIL = "No uploaded log holds a row for this rule across its covered days. Check that the export query includes this rule's traffic.";

const STATES: readonly RuleLedgerState[] = ["SEEN", "NOT_SEEN_IN_COVERED_PERIOD", "NOT_EVALUABLE", "NO_LEDGER_DAYS", "UNKNOWN"];
const WORDS: readonly RuleCoverageWord[] = ["COVERED", "COUNTER_COVERED", "PARTIAL_GATEWAYS", "NOT_LOGGED", "LOG_UNKNOWN", "RULE_CHANGED", "LOG_COUNTER_MISMATCH", "DEGRADED"];
const REASONS: readonly RuleLedgerReason[] = ["LEDGER_UNREADABLE", "SNAPSHOT_UNREADABLE", "RULE_NOT_IN_SNAPSHOT", "NO_LEDGER_KEY", "SHARED_LEDGER_KEY"];
const DAY = /^\d{4}-\d{2}-\d{2}$/;

const isCount = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0;
const isTime = (value: unknown): value is string | null => value === null || (typeof value === "string" && DAY.test(value.slice(0, 10)) && Number.isFinite(Date.parse(value)));

/**
 * The entries of an answer by rule id, or null when the body is not the closed shape the route sends (a different body, a
 * state this build does not know, a malformed date). Null reads as "Log evidence unavailable", never as "no log days".
 */
export function parseRuleLedger(body: unknown): Map<string, RuleLedgerEntry> | null {
  const rules = (body as { rules?: unknown } | null)?.rules;
  if (!Array.isArray(rules)) return null;
  const entries = new Map<string, RuleLedgerEntry>();
  for (const raw of rules as Array<Partial<RuleLedgerEntry> | null>) {
    if (!raw || typeof raw.ruleId !== "string" || !STATES.includes(raw.state as RuleLedgerState)) return null;
    if (raw.reason != null && !REASONS.includes(raw.reason)) return null;
    if (raw.latestCoverageWord != null && !WORDS.includes(raw.latestCoverageWord)) return null;
    if (!isTime(raw.lastSeen ?? null) || !isTime(raw.firstSeen ?? null) || !isTime(raw.latestCoverageDay ?? null)) return null;
    if (![raw.flowCount, raw.daysSeen, raw.coveredDays, raw.calendarSpanDays, raw.missingGateways].every(isCount)) return null;
    if (raw.neverInExport !== undefined && typeof raw.neverInExport !== "boolean") return null;
    entries.set(raw.ruleId, { ...(raw as RuleLedgerEntry), reason: raw.reason ?? null, lastSeen: raw.lastSeen ?? null, firstSeen: raw.firstSeen ?? null,
      latestCoverageWord: raw.latestCoverageWord ?? null, latestCoverageDay: raw.latestCoverageDay ?? null, identityFallback: raw.identityFallback === true, neverInExport: raw.neverInExport === true });
  }
  return entries;
}

/** `2026-11-29` from a stored time; the ledger's days are UTC dates. */
export const ledgerDate = (value: string | null | undefined): string => value && DAY.test(value.slice(0, 10)) ? value.slice(0, 10) : "UNKNOWN";

function dayNumber(day: string): number { return Date.parse(`${day.slice(0, 10)}T00:00:00Z`) / 86_400_000; }
const plural = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString("en-US")} ${count === 1 ? one : many}`;

/** "3 covered days"; the number is COVERED days only. Empty when the ledger holds no covered day. */
export const coveredDaysText = (entry: Pick<RuleLedgerEntry, "coveredDays">): string => plural(entry.coveredDays, "covered day");

/**
 * The age of a sighting: how long before the newest log day the rule was last seen. It is the age of the evidence, never of
 * the clock: "59 days before the newest log day (2026-11-30)".
 */
export function evidenceAge(lastSeen: string | null, newestLogDay: string | null): string {
  if (!lastSeen || !newestLogDay || !DAY.test(newestLogDay.slice(0, 10)) || ledgerDate(lastSeen) === "UNKNOWN") return "newest log day unknown";
  const days = Math.round(dayNumber(newestLogDay) - dayNumber(lastSeen));
  if (days < 0) return "newest log day unknown";
  return days === 0 ? `on the newest log day (${ledgerDate(newestLogDay)})` : `${plural(days, "day")} before the newest log day (${ledgerDate(newestLogDay)})`;
}

/** "Partial: 2 gateways missing" and the other closed words, in words. */
export function coverageWordText(word: RuleCoverageWord | null, missingGateways = 0): string {
  switch (word) {
    case "NOT_LOGGED": return "Not logged by this rule";
    case "LOG_UNKNOWN": return "Log setting unknown";
    case "PARTIAL_GATEWAYS": return missingGateways > 0 ? `Partial: ${plural(missingGateways, "gateway")} missing` : "Partial: gateways missing";
    case "RULE_CHANGED": return "Rule changed that day";
    case "DEGRADED": return "Degraded";
    case "COUNTER_COVERED": return "Covered by counters";
    case "LOG_COUNTER_MISMATCH": return "Logs and counters disagree";
    case "COVERED": return "Covered";
    default: return "Coverage unknown";
  }
}

const COVERAGE_EXPLANATION: Record<RuleCoverageWord, string> = {
  COVERED: "Every gateway that enforces the rule was covered by the uploaded logs that day.",
  COUNTER_COVERED: "The day is covered by counter samples; this is not log evidence.",
  PARTIAL_GATEWAYS: "At least one gateway that enforces the rule was not covered by an uploaded log that day, so traffic on it could not be seen.",
  NOT_LOGGED: "The rule's log setting is off, so the logs cannot show traffic for it.",
  LOG_UNKNOWN: "The rule's log setting is empty or not in the vendor's known table, so whether it logs is not known.",
  RULE_CHANGED: "The rule was added or modified that day, so the day is not attributed to the rule as it is now.",
  LOG_COUNTER_MISMATCH: "The logs and the hit counters of the rule disagree for that day.",
  DEGRADED: "Some log rows of an enforcing gateway could not be attributed to a rule that day.",
};
const NOT_EVALUABLE_TAIL = " This does not show the rule was unused.";

const REASON_TEXT: Record<RuleLedgerReason, string> = {
  LEDGER_UNREADABLE: "the ledger could not be read",
  SNAPSHOT_UNREADABLE: "the stored policy could not be read",
  RULE_NOT_IN_SNAPSHOT: "the rule is not in the stored policy",
  NO_LEDGER_KEY: "the rule has no stable identity the ledger can use",
  SHARED_LEDGER_KEY: "the rule shares its identity with another rule",
};
export const reasonText = (reason: RuleLedgerReason | null): string => reason ? REASON_TEXT[reason] : "the reason was not reported";

/** The words of one rule for the table cell and the detail card. `entry` undefined with a ready load is "unavailable" for that rule. */
export function ruleLedgerWords(load: RuleLedgerLoad | undefined, ruleId: string): RuleLedgerWords {
  if (load?.status === "loading") return { kind: "LOADING", head: "Loading log evidence…", sub: "", detail: "The usage ledger is being read for this page.", tone: "neutral", coveredDays: "", neverInExport: false };
  const entry = load?.status === "ready" ? load.entries.get(ruleId) : undefined;
  if (!entry) return { kind: "UNAVAILABLE", head: LOG_EVIDENCE_UNAVAILABLE, sub: "", detail: "The usage ledger could not be read for this rule. This says nothing about whether the rule was seen in logs.", tone: "neutral", coveredDays: "", neverInExport: false };
  const covered = entry.coveredDays > 0 ? coveredDaysText(entry) : "";
  const span = entry.coveredDays > 0 ? `${coveredDaysText(entry)} of ${plural(entry.calendarSpanDays, "calendar day")}` : "";
  const join = (...parts: string[]) => parts.filter(Boolean).join(" · ");
  const fallback = entry.identityFallback ? " The rule is identified by name only, so a rename starts a new history." : "";
  const newest = entry.latestCoverageDay ? ledgerDate(entry.latestCoverageDay) : null;
  switch (entry.state) {
    case "SEEN": {
      const age = evidenceAge(entry.lastSeen, newest);
      return { kind: "SEEN", head: `Last seen ${ledgerDate(entry.lastSeen)}`, sub: join(age, covered), tone: "seen", coveredDays: covered, neverInExport: false,
        detail: `Traffic for this rule was last seen in an uploaded log on ${ledgerDate(entry.lastSeen)} (UTC), ${age}. ${span ? `${span} (COVERED days only).` : "No covered day is recorded."}${fallback}` };
    }
    case "NOT_SEEN_IN_COVERED_PERIOD": {
      const never = entry.neverInExport === true;
      return { kind: "NOT_SEEN_IN_COVERED_PERIOD", head: "Not seen in the covered period", sub: never ? join(NEVER_IN_EXPORT_SUB, covered) : join(covered), tone: "neutral", coveredDays: covered,
        neverInExport: never,
        detail: `${NOT_SEEN_SENTENCE} ${span ? `${span} (COVERED days only).` : ""} The newest log day for this rule is ${newest ?? "UNKNOWN"}.${never ? ` ${NEVER_IN_EXPORT_DETAIL}` : ""}${fallback}` };
    }
    case "NOT_EVALUABLE": {
      const word = coverageWordText(entry.latestCoverageWord, entry.missingGateways);
      const why = entry.latestCoverageWord ? COVERAGE_EXPLANATION[entry.latestCoverageWord] : "The latest coverage of the rule is not known.";
      return { kind: "NOT_EVALUABLE", head: word, sub: join("Not evaluable", covered), tone: "warn", coveredDays: covered, neverInExport: false,
        detail: `${word} on the newest log day for this rule (${newest ?? "UNKNOWN"}). ${why}${NOT_EVALUABLE_TAIL}${span ? ` ${span} (COVERED days only).` : ""}${fallback}` };
    }
    case "NO_LEDGER_DAYS":
      return { kind: "NO_LEDGER_DAYS", head: "No log days uploaded", sub: "UNKNOWN", tone: "neutral", coveredDays: "", neverInExport: false,
        detail: `No uploaded log day is recorded for this rule. This is UNKNOWN: it does not show the rule was unused.${fallback}` };
    default:
      return { kind: "UNKNOWN", head: "Log evidence UNKNOWN", sub: reasonText(entry.reason), tone: "neutral", coveredDays: "", neverInExport: false,
        detail: `The ledger cannot be evaluated for this rule: ${reasonText(entry.reason)}. This is UNKNOWN, not "no log days".` };
  }
}

/** The labelled facts of the rule detail card, in reading order. Every count says what it counts. */
export function ruleLedgerFacts(load: RuleLedgerLoad | undefined, ruleId: string): Array<{ label: string; value: string }> {
  const entry = load?.status === "ready" ? load.entries.get(ruleId) : undefined;
  if (!entry) return [];
  const facts: Array<{ label: string; value: string }> = [];
  if (entry.state === "SEEN") {
    facts.push({ label: "Last seen in logs", value: ledgerDate(entry.lastSeen) });
    facts.push({ label: "First seen in logs", value: ledgerDate(entry.firstSeen) });
    facts.push({ label: "Days seen", value: plural(entry.daysSeen, "day") });
    facts.push({ label: "Flow count", value: plural(entry.flowCount, "flow") });
  }
  if (entry.state === "NOT_SEEN_IN_COVERED_PERIOD" && entry.neverInExport === true) facts.push({ label: "Uploads", value: "Never in an upload: check the export query" });
  if (entry.state === "SEEN" || entry.state === "NOT_SEEN_IN_COVERED_PERIOD" || entry.state === "NOT_EVALUABLE") {
    facts.push({ label: "Covered days", value: `${coveredDaysText(entry)} of ${plural(entry.calendarSpanDays, "calendar day")}` });
    facts.push({ label: "Latest coverage", value: `${coverageWordText(entry.latestCoverageWord, entry.missingGateways)} (${ledgerDate(entry.latestCoverageDay)})` });
  }
  return facts;
}

// ---------------------------------------------------------------------------------------------------------------- the rule table's "Seen in logs" filter

/** The choices of the "Seen in logs" select; "" is "Any" (no narrowing). Each other choice is one closed ledger state. */
export type LogStateChoice = "" | RuleLedgerState;
export const LOG_STATE_LABEL = "Seen in logs";
export const LOG_STATE_CHOICES: ReadonlyArray<{ value: LogStateChoice; label: string }> = [
  { value: "", label: "Any" },
  { value: "SEEN", label: "Seen" },
  { value: "NOT_SEEN_IN_COVERED_PERIOD", label: "Not seen in the covered period" },
  { value: "NOT_EVALUABLE", label: "Cannot be judged (coverage)" },
  { value: "NO_LEDGER_DAYS", label: "No log days uploaded" },
  { value: "UNKNOWN", label: "UNKNOWN" },
];
/** The vendors whose rules carry a ledger identity (Check Point, Palo Alto, FortiGate); for the others every rule is UNKNOWN, so the filter is not offered. */
const LEDGER_VENDORS: readonly string[] = ["CP", "PAN", "FGT"];
export const hasRuleLedger = (vendor?: string): boolean => !!vendor && LEDGER_VENDORS.includes(vendor);

/** The value sent as `logState` for one choice: the closed ledger state, or "" for "Any" and for anything this build does not know. */
export function logStateRequest(choice: string): RuleLedgerState | "" {
  return STATES.includes(choice as RuleLedgerState) ? (choice as RuleLedgerState) : "";
}
const choiceLabel = (state: string): string => LOG_STATE_CHOICES.find(option => option.value === state)?.label ?? state;

export const LOG_FILTER_UNAVAILABLE_SENTENCE = "Log evidence unavailable; no rule can be told apart";
export interface LogFilterAnswer { state: string; matched: number; evaluated: number; unreadable: boolean }

/**
 * The one sentence under the table: what the filter counted. "3 of 40 rules match "Seen" in the uploaded logs." For the not-seen
 * state the contract wording follows, so the filter never reads as "unused". An unreadable ledger prints the warning instead of a
 * count (the table then shows every rule).
 */
export function logFilterSentence(filter: LogFilterAnswer | null | undefined): string {
  if (!filter) return "";
  if (filter.unreadable) return LOG_FILTER_UNAVAILABLE_SENTENCE;
  const count = `${filter.matched.toLocaleString("en-US")} of ${filter.evaluated.toLocaleString("en-US")} rules match "${choiceLabel(filter.state)}" in the uploaded logs.`;
  return filter.state === "NOT_SEEN_IN_COVERED_PERIOD" ? `${count} ${NOT_SEEN_SENTENCE}` : count;
}
