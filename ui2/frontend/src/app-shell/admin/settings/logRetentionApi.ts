import { apiCall } from "../../../auth/adminApi";

/**
 * What log detection keeps (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 8.5 and 9): the client of
 * `GET /api/v2/log-findings/retention`. The field names are the server's own; the answer holds counts only and the
 * same body for every caller. The `kept` sentence and the per-table `retention` words are the server's and are shown as sent.
 */
export type LogRetentionOutcome = "COMPLETE" | "PARTIAL" | "FAILED";

export interface LogRetentionTable {
  /** `log_event_count`, `log_event_count_daily`, `log_finding`, `log_finding_action` or `log_coverage`. */
  readonly store: string;
  /** The retention in the server's words. */
  readonly retention: string;
  readonly rows: number;
  /** `YYYY-MM-DD`, a device-local day; null when unknown or the table is empty. */
  readonly oldest_day: string | null;
  /** The ISO instant of the last retention pass; null when no pass has run. */
  readonly last_pass_at: string | null;
  readonly rows_removed_last_pass: number;
  readonly rows_rolled_last_pass: number;
  readonly last_pass_outcome: LogRetentionOutcome | null;
}

export interface LogRetentionAnswer {
  readonly time_basis: string;
  /** A sentence saying what is kept and for how long. */
  readonly kept: string;
  /** Whether the daily retention pass runs (the P1 switch). */
  readonly pass_runs: boolean;
  /** A sentence saying what is counted. */
  readonly counts: string;
  readonly state: "READ" | "UNKNOWN";
  /** Only when the state is UNKNOWN. */
  readonly reason?: string;
  /** Empty when the state is UNKNOWN: an unreadable store is never an empty table. */
  readonly tables: readonly LogRetentionTable[];
}

export const getLogRetention = () => apiCall<LogRetentionAnswer>("/api/v2/log-findings/retention", "GET");
