import { apiCall } from "../../../auth/adminApi";

/**
 * The alert-budget counters of the log detection shadow period (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.2):
 * the client of `GET /api/v2/log-findings/budget`. The field names are the server's own; the answer holds counts only.
 * The budget numbers are PROVISIONAL and the budget is a tuning target, not a filter.
 */
export interface LogAlertBudgetNumbers {
  readonly median_device_week: number;
  readonly p95_device_week: number;
  readonly fleet_day: number;
  readonly status: string;
  /** Where the three numbers come from: the contract defaults or a security_admin setting (V340). */
  readonly source?: "DEFAULT" | "OPERATOR";
}

/** Median, p90 and maximum of a count per device-day or per device-week; null each when the vendor is NOT_EVALUABLE. */
export interface LogBudgetSpread {
  readonly median: number | null;
  readonly p90: number | null;
  readonly max: number | null;
}

/** One vendor of the breakdown: `UNKNOWN` is a device with no stored vendor; `NOT_EVALUABLE` has no device with coverage in the window. */
export interface LogBudgetVendor {
  readonly vendor: string;
  readonly label: string;
  readonly state: "EVALUABLE" | "NOT_EVALUABLE" | string;
  readonly devices_with_coverage: number;
  readonly findings: number;
  /** The vendor's part of all findings in the window, in percent; null when there is no finding at all. */
  readonly share_percent: number | null;
  readonly per_device_day: LogBudgetSpread;
  readonly per_device_week: LogBudgetSpread;
}

export interface LogBudgetLayer {
  readonly layer: string;
  /**
   * Layers A and B: `COUNTED`. Layer C counts derived scenario cards, not findings: `COUNTED` (all stored findings read),
   * `PARTIAL` (the read limit was reached: at least that many) or `UNKNOWN` (the cards could not be counted: findings null,
   * never 0); an older server answers `NOT_BUILT`.
   */
  readonly state: "COUNTED" | "PARTIAL" | "UNKNOWN" | "NOT_BUILT" | string;
  /** For layer C the number of cards; null when it is UNKNOWN or NOT_BUILT. */
  readonly findings: number | null;
}

/** The derived scenario cards of one card id and severity (layer C); present on a newer server unless layer C is UNKNOWN. */
export interface LogBudgetCardCount {
  readonly card_id: string;
  readonly name: string | null;
  readonly severity: string;
  readonly cards: number;
}

export interface LogBudgetSeverity {
  readonly severity: string;
  readonly findings: number;
}

export interface LogBudgetKind {
  readonly kind: string;
  readonly layer: string;
  readonly findings: number;
}

export interface LogBudgetOtherKinds {
  readonly label: string;
  readonly kinds: number;
  readonly findings: number;
}

export interface LogBudgetDay {
  readonly day: string;
  readonly findings: number;
  readonly over_budget: boolean;
}

/** The windows of the breakdown, in days (the list itself lives with the card: this module is mocked whole in tests). */
export type LogBudgetWindow = 7 | 14 | 28;

export interface LogAlertBudgetAnswer {
  readonly enabled: boolean;
  readonly shadow: boolean;
  readonly shadow_until: string | null;
  readonly phase: string;
  readonly layers: readonly string[];
  readonly p2_enabled: boolean;
  readonly time_basis: string;
  readonly window_days: number;
  /** A sentence saying what is counted. */
  readonly counts: string;
  readonly devices_with_coverage: number;
  readonly median_device_week: number;
  readonly p95_device_week: number;
  readonly max_fleet_day: number;
  readonly critical_total: number;
  readonly budget: LogAlertBudgetNumbers;
  readonly within_budget: boolean;
  readonly evaluable: boolean;
  /**
   * The breakdown (design section 6.2 item 2) over `breakdown_window_days`; every key is optional so that an older server,
   * which answers only the three counters, still renders. The three counters above always cover `window_days`.
   */
  readonly breakdown_window_days?: number;
  readonly breakdown_since?: string;
  readonly breakdown_until?: string;
  readonly breakdown_findings?: number;
  readonly by_vendor?: readonly LogBudgetVendor[];
  readonly by_vendor_counts?: string;
  readonly by_layer?: readonly LogBudgetLayer[];
  readonly by_layer_counts?: string;
  readonly by_card?: readonly LogBudgetCardCount[];
  readonly by_severity?: readonly LogBudgetSeverity[];
  readonly by_severity_counts?: string;
  readonly by_kind?: readonly LogBudgetKind[];
  readonly by_kind_counts?: string;
  readonly kinds_total?: number;
  readonly other_kinds?: LogBudgetOtherKinds | null;
  readonly fleet_per_day?: readonly LogBudgetDay[];
  readonly fleet_per_day_counts?: string;
  readonly days_over_budget?: readonly string[];
}

/** `GET /api/v2/log-findings/budget`; `windowDays` (7, 14 or 28) picks the breakdown window, absent means 28. */
export const getLogAlertBudget = (windowDays?: number) =>
  apiCall<LogAlertBudgetAnswer>(
    windowDays === undefined ? "/api/v2/log-findings/budget" : `/api/v2/log-findings/budget?window_days=${windowDays}`,
    "GET",
  );
