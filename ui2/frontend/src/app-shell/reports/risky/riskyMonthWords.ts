import type { ApiError } from "../../../auth/apiClient";
import type { RiskyMonthPolicy, RiskyMonthRule, RiskyMonthTotals } from "../../../modules/reporting/riskyMonthsApi";

/** The marks of this report, in the words of the Risky rules screen. A code that is not here is not named. */
export const MARK_WORDS: Readonly<Record<string, string>> = {
  ANY_SOURCE: "Any source",
  ANY_DESTINATION: "Any destination",
  ANY_SERVICE: "Any service",
  ANY_ALL: "Any source, destination and service",
  BROAD_ACCESS: "Broad access",
};

export const REASON_WORDS: Readonly<Record<string, string>> = {
  NOT_READ: "Not read this month",
  NO_PREVIOUS: "No earlier month to compare",
  DEFINITION_CHANGED: "The meaning of risky changed",
};

const WHY_WORDS: Readonly<Record<string, string>> = {
  NEW_RULE: "New rule",
  ENABLED: "Enabled again",
  WIDENED: "Made wider",
  DELETED: "Deleted",
  DISABLED: "Disabled",
  NARROWED: "Made narrower",
  OBJECT_CHANGED: "A used object changed",
  NOW_EVALUABLE: "Could not be judged last month",
  NOT_EVALUABLE: "Can no longer be judged",
  UNKNOWN: "Reason not known",
};

/** What happened to a rule; a rule that stayed with no stated reason is still risky. */
export function whyWords(rule: RiskyMonthRule): string {
  if (!rule.why) return rule.change === "STAYED" ? "Still risky" : "Reason not known";
  return WHY_WORDS[rule.why] ?? "Reason not known";
}

const MONTH_NAMES = ["January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December"];

export const MONTH_ID = /^\d{4}-(0[1-9]|1[0-2])$/;

export function monthWords(month: string | null | undefined): string {
  if (!month || !MONTH_ID.test(month)) return month || "the month before";
  return `${MONTH_NAMES[Number(month.slice(5)) - 1]} ${month.slice(0, 4)}`;
}

/** This month minus the month before; null when the two cannot be compared. */
export function riskyChange(policy: RiskyMonthPolicy): number | null {
  return policy.comparable && policy.current && policy.previous ? policy.current.risky - policy.previous.risky : null;
}

/** The totals of chosen rows, counted as the server counts all of them: only comparable policies are added up. */
export function totalsOf(policies: readonly RiskyMonthPolicy[]): RiskyMonthTotals {
  const compared = policies.filter(policy => riskyChange(policy) !== null);
  const sum = (value: (policy: RiskyMonthPolicy) => number) => compared.reduce((total, policy) => total + value(policy), 0);
  return {
    current: sum(policy => policy.current!.risky),
    previous: sum(policy => policy.previous!.risky),
    added: sum(policy => policy.added ?? 0),
    removed: sum(policy => policy.removed ?? 0),
    comparable: compared.length,
    notComparable: policies.length - compared.length,
    evaluableChanged: sum(policy => policy.evaluableChanged ?? 0),
  };
}

/** Fewer risky rules is good, more is bad; the word and the arrow say it without the color. */
export function changeWords(change: number): string {
  if (change > 0) return `↑ +${change} more`;
  if (change < 0) return `↓ −${-change} fewer`;
  return "0 no change";
}

export function riskyFailureText(err: unknown): string {
  const e = err as Partial<ApiError> | undefined;
  const reason = (e?.body as Record<string, unknown> | undefined)?.reason;
  if (typeof reason === "string" && reason) return reason;
  return `The request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}
