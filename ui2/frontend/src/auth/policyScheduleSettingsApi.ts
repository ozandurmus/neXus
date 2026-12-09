/**
 * Policy schedule settings client (Administration > Policy schedules; `GET/PUT /api/v2/policy/schedule-settings`; CLI
 * `policy-schedule-settings` / `policy-schedule-settings-set`): how many days ahead a schedule end counts as "expiring" and
 * after how many days without a hit a rule counts as "unused". Kept out of adminApi.ts on purpose; the screens that print the
 * expiring number read it from the answer they were given ({@link expiringHorizonDays}), never from a constant of their own,
 * and the Policy screen reads the unused threshold once through the unused-days setting hook.
 */
import { call } from "./apiClient";

/** The horizon the product used while it was a constant, and the stored setting's default. */
export const DEFAULT_EXPIRING_HORIZON_DAYS = 14;
/** The unused threshold the product used while it was a constant (the NSPM wave 1 hygiene value), and the stored setting's default. */
export const DEFAULT_POLICY_UNUSED_DAYS = 90;

export interface PolicyScheduleSettingsView {
  expiring_horizon_days: number;
  default_days: number;
  min_days: number;
  max_days: number;
  /** After how many days without a hit a rule counts as unused (1 to 3650, default 90). */
  unused_days: number;
  unused_default_days: number;
  unused_min_days: number;
  unused_max_days: number;
  /** True when the server could not read the stored value and shows the built-in default (never a stored 90). */
  unused_days_is_default?: boolean;
  updated_at: string | null;
  /** The caller's own write permission, decided by the server. */
  can_write: boolean;
}

export const POLICY_SCHEDULE_SETTINGS_PATH = "/api/v2/policy/schedule-settings";

export const getPolicyScheduleSettings = () => call<PolicyScheduleSettingsView>(POLICY_SCHEDULE_SETTINGS_PATH, "GET");

/** Either key or both; a key that is absent is left as it is. */
export interface PolicyScheduleSettingsChange { expiring_horizon_days?: number; unused_days?: number }

export const savePolicyScheduleSettings = (change: PolicyScheduleSettingsChange) =>
  call<PolicyScheduleSettingsView>(POLICY_SCHEDULE_SETTINGS_PATH, "PUT", change);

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
