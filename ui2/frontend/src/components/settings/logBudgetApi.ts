import { apiCall } from "../../auth/adminApi";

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
  /** Where the three numbers come from: the contract defaults or a security_admin setting (V312). */
  readonly source?: "DEFAULT" | "OPERATOR";
}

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
}

export const getLogAlertBudget = () => apiCall<LogAlertBudgetAnswer>("/api/v2/log-findings/budget", "GET");
