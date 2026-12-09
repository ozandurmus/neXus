/**
 * The "unused for N days" threshold of the Policy screens (Administration > Policy schedules, `unused_days`; CLI
 * `policy-schedule-settings` / `policy-schedule-settings-set unused_days=N|default`). The Policy screen reads it once per
 * mount ({@link useUnusedDaysSetting}) and hands it down through {@link UnusedDaysContext}; every place that used to print or
 * send the constant 90 starts from it. A per-screen field keeps working as an override of the number it starts from.
 * When the setting cannot be read the screens use 90 and say so ({@link DEFAULT_THRESHOLD_NOTE}).
 */
import { createContext, useContext, useEffect, useRef, useState } from "react";
import { DEFAULT_POLICY_UNUSED_DAYS, getPolicyScheduleSettings } from "../../auth/policyScheduleSettingsApi";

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

const valid = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 3650;

/**
 * Reads the stored threshold once per mount, the first time it is needed (`needed` turns true: a policy is open); a screen that
 * never opens a policy never asks. Any failure or implausible answer is the default, flagged as such.
 */
export function useUnusedDaysSetting(needed: boolean): UnusedDaysSetting {
  const [setting, setSetting] = useState<UnusedDaysSetting>({ days: DEFAULT_POLICY_UNUSED_DAYS, loaded: false, isDefault: false });
  const started = useRef(false), mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    if (!needed || started.current) return;
    started.current = true;
    getPolicyScheduleSettings().then(view => {
      if (!mounted.current) return;
      setSetting(valid(view?.unused_days) && view.unused_days_is_default !== true
        ? { days: view.unused_days, loaded: true, isDefault: false }
        : { days: DEFAULT_POLICY_UNUSED_DAYS, loaded: true, isDefault: true });
    }).catch(() => { if (mounted.current) setSetting({ days: DEFAULT_POLICY_UNUSED_DAYS, loaded: true, isDefault: true }); });
  }, [needed]);
  return setting;
}
