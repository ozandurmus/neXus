/**
 * The "unused for N days" threshold of the Policy screens (Administration > Policy schedules, `unused_days`; CLI
 * `policy-schedule-settings` / `policy-schedule-settings-set unused_days=N|default`). The Policy screen reads it once per
 * mount ({@link useUnusedDaysSetting}) and hands it down through {@link UnusedDaysContext}; every place that used to print or
 * send the constant starts from it. A per-screen field keeps working as an override of the number it starts from.
 * When the setting cannot be read the screens use the 180-day fallback and say so ({@link DEFAULT_THRESHOLD_NOTE}).
 */
import { createContext, useContext } from "react";
import { DEFAULT_POLICY_UNUSED_DAYS } from "../../auth/policyScheduleSettingsApi";
import { usePolicyScheduleRead } from "./policyScheduleSettingsRead";

export interface UnusedDaysSetting {
  /** The threshold in whole days. */
  readonly days: number;
  /** True once the read finished (answered or failed); a screen that fetches by this number waits for it. */
  readonly loaded: boolean;
  /** True when the number is the built-in default because the stored value could not be read. */
  readonly isDefault: boolean;
}

/** Before any provider (a lone component in a test, a screen outside Policy): the default, nothing to wait for. */
export const DEFAULT_UNUSED_DAYS_SETTING: UnusedDaysSetting = { days: DEFAULT_POLICY_UNUSED_DAYS, loaded: true, isDefault: false };
export const UnusedDaysContext = createContext<UnusedDaysSetting>(DEFAULT_UNUSED_DAYS_SETTING);
export const useUnusedDays = () => useContext(UnusedDaysContext);

export const DEFAULT_THRESHOLD_NOTE = `Default threshold in use (${DEFAULT_POLICY_UNUSED_DAYS} days): the unused-days setting could not be read.`;

/** "90 d" for a preset label, "1 d" for one day. */
export const unusedDaysShort = (days: number) => `${days} d`;

/**
 * The stored threshold alone, for a caller that needs no freshness thresholds (the Policy screen itself uses
 * {@link usePolicyScheduleRead} and hands both down). Same request, same fallback: any failure or implausible answer is the
 * default, flagged as such.
 */
export function useUnusedDaysSetting(needed: boolean): UnusedDaysSetting {
  return usePolicyScheduleRead(needed).unused;
}
