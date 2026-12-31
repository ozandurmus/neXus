/**
 * Monthly risky rules (Reports): per month and policy the enabled allow rules that carry a risk mark, compared with the
 * month before. Read-only; the server compares and judges, the browser shows what it receives.
 */
import { apiCall } from "../../auth/apiClient";

const BASE = "/api/v2/policy/risky-months";

export type RiskyMonthReason = "NOT_READ" | "NO_PREVIOUS" | "DEFINITION_CHANGED";

export interface RiskyMonthFigures {
  readonly collectedAt: string | null;
  readonly basis: "READ" | "REBUILT";
  readonly risky: number;
  readonly counts: Readonly<Record<string, number>>;
  readonly assessed: number;
  readonly notAssessed: number;
  readonly notEvaluable: number;
}

export interface RiskyMonthPolicy {
  readonly policyId: string;
  readonly name: string;
  readonly vendor: string;
  readonly containerName: string | null;
  readonly current: RiskyMonthFigures | null;
  readonly previous: RiskyMonthFigures | null;
  readonly added: number | null;
  readonly removed: number | null;
  readonly evaluableChanged?: number;
  readonly comparable: boolean;
  readonly reason: RiskyMonthReason | null;
}

export interface RiskyMonthTotals {
  readonly current: number;
  readonly previous: number;
  readonly added: number;
  readonly removed: number;
  readonly comparable: number;
  readonly notComparable: number;
  readonly evaluableChanged?: number;
}

export interface RiskyMonth {
  readonly month: string | null;
  readonly previousMonth: string | null;
  /** The stored months, newest first. */
  readonly months: readonly string[];
  /** The month is still running. */
  readonly open: boolean;
  readonly marks: readonly string[];
  readonly totals: RiskyMonthTotals;
  readonly policies: readonly RiskyMonthPolicy[];
}

export type RiskyRuleChange = "ADDED" | "REMOVED" | "STAYED";

export interface RiskyMonthRule {
  readonly ruleId: string;
  readonly uid: string | null;
  readonly number: number | null;
  readonly name: string | null;
  readonly section: string | null;
  readonly source: readonly string[];
  readonly destination: readonly string[];
  readonly service: readonly string[];
  /** How many names of each cell the answer leaves out. */
  readonly more: { readonly source: number; readonly destination: number; readonly service: number };
  readonly marks: readonly string[];
  readonly previousMarks: readonly string[];
  readonly change: RiskyRuleChange;
  /** A closed code; a newer server may send one this screen does not know. */
  readonly why: string | null;
  readonly changedAt: string | null;
}

export interface RiskyMonthRules {
  readonly month: string;
  readonly previousMonth: string | null;
  readonly policyId: string;
  readonly name: string;
  readonly comparable: boolean;
  readonly reason: RiskyMonthReason | null;
  readonly rules: readonly RiskyMonthRule[];
}

/** Without a month the newest stored one is answered. */
export const getRiskyMonth = (month: string | null) =>
  apiCall<RiskyMonth>(month ? `${BASE}?${new URLSearchParams({ month })}` : BASE, "GET");

export const getRiskyMonthRules = (month: string, policyId: string) =>
  apiCall<RiskyMonthRules>(`${BASE}/rules?${new URLSearchParams({ month, policyId })}`, "GET");

/** The Excel file of a month: all policies, or the named ones (repeated `policyId`). */
export function riskyMonthsXlsxHref(month: string, policyIds: readonly string[] = []) {
  const query = new URLSearchParams({ month });
  policyIds.forEach(id => query.append("policyId", id));
  return `${BASE}.xlsx?${query}`;
}
