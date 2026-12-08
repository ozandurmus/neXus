import { call } from "../../auth/apiClient";

/**
 * The Backups "major configuration changes" window (PO rule 2026-12-02 "configurable, not constant"): client of
 * `/api/v2/backups/deviations/settings`. The field names are the server's own; the window is a whole number of days.
 */
const BASE = "/api/v2/backups/deviations/settings";

export interface BackupDeviationSettings {
  /** The days the Backups card looks back for major configuration changes. */
  readonly window_days: number;
  /** The built-in window (7), used until an operator sets another one. */
  readonly default_days: number;
  readonly min_days: number;
  readonly max_days: number;
  /** `DEFAULT` while the window is the built-in one, `SETTING` once a security_admin moved it. */
  readonly window_source: "DEFAULT" | "SETTING";
  readonly updated_at: string | null;
  /** Whether the caller may change the setting (security_admin, not the masked persona). */
  readonly can_set: boolean;
  /** Present on a write: whether the stored value changed (the same value is a no-op). */
  readonly changed?: boolean;
}

export const getBackupDeviationSettings = (): Promise<BackupDeviationSettings> => call(BASE, "GET");

/** Sets the window in days (a whole number from the server's bounds); 7 is the default. */
export const putBackupDeviationWindowDays = (days: number): Promise<BackupDeviationSettings> =>
  call(BASE, "PUT", { window_days: days });
