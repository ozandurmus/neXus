/**
 * The one read of `GET /api/v2/policy/schedule-settings` a Policy screen makes per mount. The answer carries the unused threshold
 * and the snapshot freshness thresholds; both settings are derived from the same response, so the screen never asks twice.
 */
import { useEffect, useRef, useState } from "react";
import { DEFAULT_POLICY_UNUSED_DAYS, getPolicyScheduleSettings, type PolicyScheduleSettingsView } from "../../auth/policyScheduleSettingsApi";
import { DEFAULT_FRESHNESS_THRESHOLDS, thresholdsFromAnswer, type SnapshotFreshnessSetting } from "./snapshotFreshnessSetting";
import type { UnusedDaysSetting } from "./unusedDaysSetting";

export interface PolicyScheduleRead {
  readonly unused: UnusedDaysSetting;
  readonly freshness: SnapshotFreshnessSetting;
}

const validUnused = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 3650;

const PENDING: PolicyScheduleRead = {
  unused: { days: DEFAULT_POLICY_UNUSED_DAYS, loaded: false, isDefault: false },
  freshness: { thresholds: DEFAULT_FRESHNESS_THRESHOLDS, loaded: false, isDefault: false },
};
const FAILED: PolicyScheduleRead = {
  unused: { days: DEFAULT_POLICY_UNUSED_DAYS, loaded: true, isDefault: true },
  freshness: { thresholds: DEFAULT_FRESHNESS_THRESHOLDS, loaded: true, isDefault: true },
};

/** What an answer says; each setting falls back to its default, flagged, independently of the other. */
export function readFromAnswer(view: Pick<PolicyScheduleSettingsView, "unused_days" | "unused_days_is_default"> & Partial<PolicyScheduleSettingsView> | null | undefined): PolicyScheduleRead {
  const unused: UnusedDaysSetting = validUnused(view?.unused_days) && view?.unused_days_is_default !== true
    ? { days: view.unused_days, loaded: true, isDefault: false }
    : FAILED.unused;
  const thresholds = thresholdsFromAnswer(view);
  const freshness: SnapshotFreshnessSetting = thresholds ? { thresholds, loaded: true, isDefault: false } : FAILED.freshness;
  return { unused, freshness };
}

/**
 * Reads the stored settings once per mount, the first time they are needed (`needed` turns true); any failure or implausible
 * answer is the default of the affected setting, flagged as such.
 */
export function usePolicyScheduleRead(needed: boolean): PolicyScheduleRead {
  const [read, setRead] = useState<PolicyScheduleRead>(PENDING);
  const started = useRef(false), mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    if (!needed || started.current) return;
    started.current = true;
    getPolicyScheduleSettings().then(view => {
      if (mounted.current) setRead(readFromAnswer(view));
    }).catch(() => { if (mounted.current) setRead(FAILED); });
  }, [needed]);
  return read;
}
