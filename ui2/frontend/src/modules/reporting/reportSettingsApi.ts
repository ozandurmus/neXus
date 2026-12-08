import { apiCall, type ApiError } from "../../auth/apiClient";

/**
 * How long newly generated report files stay available (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05;
 * `GET/PUT /api/v2/reports/settings`). The server holds the default and the bounds and answers them; this module sends
 * the one number and shows the answer. `can_write` is the server's decision, never a role of the browser's own.
 */
export interface ReportSettings {
  readonly retention_days: number;
  readonly default_days: number;
  readonly min_days: number;
  readonly max_days: number;
  readonly can_write: boolean;
  readonly updated_at: string | null;
}

/** The answer to a change: the settings as stored, whether anything changed, and a plain `warning` when the days were lowered. */
export interface ReportSettingsChange extends ReportSettings {
  readonly changed: boolean;
  readonly warning?: string;
}

export const getReportSettings = () => apiCall<ReportSettings>("/api/v2/reports/settings", "GET");

export const setReportRetentionDays = (days: number) =>
  apiCall<ReportSettingsChange>("/api/v2/reports/settings", "PUT", { retention_days: days });

/** The server's refusal as "CODE: reason" so the closed code stays visible; a plain sentence otherwise. */
export function reportSettingsError(err: unknown): string {
  const e = err as Partial<ApiError> | undefined;
  const body = e?.body as Record<string, unknown> | undefined;
  if (body && typeof body.reason === "string") {
    const code = body.error;
    return typeof code === "string" && /^[A-Z][A-Z0-9_]+$/.test(code) ? `${code}: ${body.reason}` : body.reason;
  }
  if (e?.status === 403) return "Changing the report settings needs the Security Admin role.";
  return "The report settings could not be saved.";
}
