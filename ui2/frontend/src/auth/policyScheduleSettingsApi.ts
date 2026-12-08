/**
 * Policy schedule settings client (Administration > Policy schedules; `GET/PUT /api/v2/policy/schedule-settings`; CLI
 * `policy-schedule-settings` / `policy-schedule-settings-set`): how many days ahead a schedule end counts as "expiring".
 * Kept out of adminApi.ts on purpose; the screens that print the number read it from the answer they were given
 * ({@link expiringHorizonDays}), never from a constant of their own.
 */
import { call } from "./apiClient";

/** The horizon the product used while it was a constant, and the stored setting's default. */
export const DEFAULT_EXPIRING_HORIZON_DAYS = 14;

export interface PolicyScheduleSettingsView {
  expiring_horizon_days: number;
  default_days: number;
  min_days: number;
  max_days: number;
  updated_at: string | null;
  /** The caller's own write permission, decided by the server. */
  can_write: boolean;
}

export const POLICY_SCHEDULE_SETTINGS_PATH = "/api/v2/policy/schedule-settings";

export const getPolicyScheduleSettings = () => call<PolicyScheduleSettingsView>(POLICY_SCHEDULE_SETTINGS_PATH, "GET");

export const savePolicyScheduleSettings = (expiringHorizonDays: number) =>
  call<PolicyScheduleSettingsView>(POLICY_SCHEDULE_SETTINGS_PATH, "PUT", { expiring_horizon_days: expiringHorizonDays });

/**
 * The horizon an answer was computed with: its `expiringHorizonDays` when that is a whole number from 1 to 90, else 14
 * (an older answer that does not carry it). A screen prints only this number.
 */
export function expiringHorizonDays(answer: unknown): number {
  const value = (answer as { expiringHorizonDays?: unknown } | null | undefined)?.expiringHorizonDays;
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 90 ? value : DEFAULT_EXPIRING_HORIZON_DAYS;
}

/** "14 days", "1 day". */
export function horizonDaysWords(days: number): string {
  return `${days} ${days === 1 ? "day" : "days"}`;
}
