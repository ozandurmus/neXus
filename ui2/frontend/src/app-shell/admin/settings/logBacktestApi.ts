import { apiCall } from "../../../auth/adminApi";

/**
 * The client of `GET /api/v2/log-findings/backtest` (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.2 and 6.3): the dry
 * replay of layer B over the last days of stored evidence, compared with the stored findings. The field names are the server's own;
 * the answer holds counts, dates and closed words only: no device id, no finding text. The run stores nothing.
 */
export const BACKTEST_MAX_DAYS = 30;
export const BACKTEST_DEFAULT_DAYS = 30;

/** `n` values; every figure is null when `n` is 0 (UNKNOWN, never 0). */
export interface BacktestDist {
  readonly n: number;
  readonly median: number | null;
  readonly p90: number | null;
  readonly p95: number | null;
  readonly max: number | null;
}

export interface BacktestLayerB {
  readonly label: string;
  readonly per_device_day_all_severities: BacktestDist;
  readonly per_device_day_attention_or_higher: BacktestDist;
  readonly per_device_week_all_severities: BacktestDist;
  readonly per_device_week_attention_or_higher: BacktestDist;
  readonly by_kind: Readonly<Record<string, number>>;
  readonly by_severity: Readonly<Record<string, number>>;
}

export interface BacktestLayerA extends BacktestLayerB {
  readonly device_days_counted: number;
  /** Device-days whose layer A coverage was not evaluated: UNKNOWN, not counted as 0. */
  readonly device_days_unknown: number;
}

/** One scenario card id and severity with the cards counted; `name` is the card's display name or null. */
export interface BacktestLayerCCard {
  readonly card_id: string;
  readonly name: string | null;
  readonly severity: string;
  readonly cards: number;
}

/**
 * Layer C, the scenario cards derived from the stored layer A rows (not replayed, not findings, not part of the alert budget
 * counters). `COUNTED` is a full read; `PARTIAL` hit the page bound, so every figure is "at least"; `UNKNOWN` could not be read and
 * carries no figure (null), never 0. Only device-days whose layer A coverage is known are counted.
 */
export interface BacktestLayerC {
  readonly label: string;
  readonly state: "COUNTED" | "PARTIAL" | "UNKNOWN";
  readonly counts?: string;
  readonly device_days_counted: number | null;
  readonly device_days_unknown: number | null;
  readonly per_device_day: BacktestDist | null;
  readonly per_device_week: BacktestDist | null;
  readonly by_card: readonly BacktestLayerCCard[] | null;
}

export interface BacktestComparison {
  readonly counts: string;
  readonly SAME: number;
  readonly REPLAY_ONLY: number;
  readonly STORED_ONLY: number;
  readonly SEVERITY_DIFFERS: number;
  readonly device_days_identical: number;
  readonly device_days_differing: number;
  readonly device_days_not_compared: number;
  readonly stored_only_without_evidence: number;
}

export interface BacktestVendor {
  /** CHECK_POINT, PALO_ALTO or OTHER. */
  readonly vendor: string;
  readonly device_days_evaluated: number;
  readonly device_days_failed: number;
  readonly device_weeks_evaluated: number;
  readonly layer_b: BacktestLayerB | null;
  readonly layer_a: BacktestLayerA | null;
  /** Absent on an older server; null when the vendor has no evaluated device-day. */
  readonly layer_c?: BacktestLayerC | null;
  readonly comparison: BacktestComparison | null;
  readonly catalog_training_overlap_device_days?: number;
}

export interface BacktestFleetDay {
  readonly day: string;
  readonly complete: boolean;
  readonly layer_b_replayed: number | null;
  readonly layer_a_stored: number | null;
  readonly attention_or_higher: number | null;
  readonly over_budget: boolean | null;
  /** Layer C cards of the fleet day (derived, not in the budget); null for an incomplete day or an unreadable layer C. Absent on an older server. */
  readonly layer_c_cards?: number | null;
}

export interface BacktestWeekOver {
  readonly from: string;
  readonly to: string;
  readonly median_device_week: number;
  readonly p95_device_week: number;
}

export interface BacktestBudget {
  readonly status: string;
  readonly counts: string;
  readonly median_device_week: number;
  readonly p95_device_week: number;
  readonly fleet_day: number;
  readonly device_week_observed: BacktestDist;
  readonly max_fleet_day_observed: number | null;
  readonly fleet_days_over_budget: readonly string[];
  readonly weeks_over_budget: readonly BacktestWeekOver[];
  /** null is UNKNOWN: not every day, week and layer A window was evaluated and no breach was seen. */
  readonly within_budget: boolean | null;
  readonly basis_complete: boolean;
}

export interface LogBacktestAnswer {
  readonly status: "OK" | "NOT_EVALUABLE";
  readonly reason?: string;
  readonly reason_text?: string;
  readonly days_requested: number;
  readonly window_from: string;
  readonly window_to: string;
  readonly counts: string;
  readonly layer_b: string;
  readonly layer_a: string;
  readonly layer_c: string;
  /** COUNTED, PARTIAL or UNKNOWN; absent on an older server and on a NOT_EVALUABLE answer. */
  readonly layer_c_state?: string;
  readonly catalog_version?: string;
  readonly truncated: boolean;
  readonly truncated_reason?: string | null;
  readonly device_days_total?: number;
  readonly device_days_evaluated?: number;
  readonly device_days_failed?: number;
  readonly devices_in_window?: number;
  readonly devices_skipped_by_cap?: number;
  readonly days_complete?: number;
  readonly days_incomplete?: number;
  readonly weeks?: { readonly counts: string; readonly weeks_in_window: number; readonly days_left_out: number; readonly weeks_evaluated: number };
  readonly vendors?: readonly BacktestVendor[];
  readonly fleet_days?: readonly BacktestFleetDay[];
  readonly budget?: BacktestBudget;
}

export const getLogBacktest = (days: number) =>
  apiCall<LogBacktestAnswer>(`/api/v2/log-findings/backtest?days=${encodeURIComponent(String(days))}`, "GET");
