/**
 * The snapshot freshness thresholds of the Policy screens (Administration > Policy schedules, `snapshot_stale_hours` and
 * `snapshot_old_days`; CLI `policy-schedule-settings` / `policy-schedule-settings-set snapshot_stale_hours=N|default
 * snapshot_old_days=N|default`). The Policy screen reads them once per mount, in the same request as the unused threshold
 * (see policyScheduleSettingsRead.ts), and hands them down through {@link SnapshotFreshnessContext}; the freshness chip, the
 * container list, the hygiene fleet count and every other age judgement read the thresholds from it. With no provider (a lone
 * component in a test, a screen outside Policy) the shipped values apply. When the setting cannot be read the screens use
 * 24 hours / 7 days and say so ({@link DEFAULT_FRESHNESS_NOTE}).
 */
import { createContext, useContext } from "react";
import { DEFAULT_SNAPSHOT_OLD_DAYS, DEFAULT_SNAPSHOT_STALE_HOURS } from "../../auth/policyScheduleSettingsApi";

/** After how many hours a stored snapshot is "stale" and after how many days it is "old". */
export interface FreshnessThresholds {
  readonly staleHours: number;
  readonly oldDays: number;
}

/** The thresholds the product shipped with: stale after 24 h, old after 7 days. */
export const DEFAULT_FRESHNESS_THRESHOLDS: FreshnessThresholds = { staleHours: DEFAULT_SNAPSHOT_STALE_HOURS, oldDays: DEFAULT_SNAPSHOT_OLD_DAYS };

export interface SnapshotFreshnessSetting {
  readonly thresholds: FreshnessThresholds;
  /** True once the read finished (answered or failed). */
  readonly loaded: boolean;
  /** True when the thresholds are the built-in defaults because the stored values could not be read. */
  readonly isDefault: boolean;
}

export const DEFAULT_SNAPSHOT_FRESHNESS_SETTING: SnapshotFreshnessSetting = { thresholds: DEFAULT_FRESHNESS_THRESHOLDS, loaded: true, isDefault: false };
export const SnapshotFreshnessContext = createContext<SnapshotFreshnessSetting>(DEFAULT_SNAPSHOT_FRESHNESS_SETTING);
export const useSnapshotFreshness = () => useContext(SnapshotFreshnessContext);
/** The thresholds in force for the component calling it. */
export const useFreshnessThresholds = (): FreshnessThresholds => useContext(SnapshotFreshnessContext).thresholds;

export const DEFAULT_FRESHNESS_NOTE =
  `Default freshness thresholds in use (stale after ${DEFAULT_SNAPSHOT_STALE_HOURS} h, old after ${DEFAULT_SNAPSHOT_OLD_DAYS} days): the snapshot freshness setting could not be read.`;

const wholeIn = (value: unknown, min: number, max: number): value is number => typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;

/**
 * The thresholds of a read answer, or null when the answer does not carry a plausible pair (missing keys, a value out of range,
 * old not longer than stale): the caller then uses the defaults and flags them as such.
 */
export function thresholdsFromAnswer(view: { snapshot_stale_hours?: unknown; snapshot_old_days?: unknown; snapshot_freshness_is_default?: unknown } | null | undefined): FreshnessThresholds | null {
  if (!view || view.snapshot_freshness_is_default === true) return null;
  const { snapshot_stale_hours: staleHours, snapshot_old_days: oldDays } = view;
  if (!wholeIn(staleHours, 1, 168) || !wholeIn(oldDays, 1, 90) || oldDays * 24 <= staleHours) return null;
  return { staleHours, oldDays };
}
