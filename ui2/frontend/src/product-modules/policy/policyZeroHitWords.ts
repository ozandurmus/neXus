import { formatStamp } from "../../ui-kit/time";

/**
 * What a rule with zero hits and no last-hit date may say (PO 2026-12-24): the manager's counters hold nothing older than the
 * oldest first hit of the policy (`oldestFirstHit`, computed by the server over every rule), so zero is not proof that the rule
 * saw no traffic before. Why the counters start there is not known and no cause is stated. The server's twin, for the exports and
 * the insight evidence, is `PolicyZeroHits.java`.
 */
const MANAGER_REPORTS = "The manager reports zero hits and no last-hit date.";

/** A returned count of exactly zero with no last-hit date; a missing count is not zero. */
export const isZeroHit = (hits: unknown, lastHit: unknown): boolean => hits === 0 && !lastHit;

/** The calendar day, in the display zone, the policy's counters hold their oldest hit on; null when it is not known. */
export function countersSinceDay(oldestFirstHit: unknown): string | null {
  if (typeof oldestFirstHit !== "string" || Number.isNaN(Date.parse(oldestFirstHit))) return null;
  return formatStamp(oldestFirstHit).slice(0, 10);
}

export function zeroHitSentence(oldestFirstHit: unknown): string {
  const day = countersSinceDay(oldestFirstHit);
  return day ? `${MANAGER_REPORTS} The oldest hit in this policy's counters is ${day}; use before that date is not visible here.`
    : `${MANAGER_REPORTS} Since when the counters count is not known.`;
}

/** The short words in the place of a last-hit date. */
export function zeroHitLastHitWords(oldestFirstHit: unknown): string {
  const day = countersSinceDay(oldestFirstHit);
  return day ? `none since ${day}` : "no last-hit date returned · since when the counters count is not known";
}
