import { apiCall } from "./apiClient";

/**
 * The Changes screen's settings (`GET/PUT /api/v2/changes/settings`): how many hours a device's newest successful
 * configuration read may age before the Changes screen names it as possibly hiding changes, the range the feed opens on,
 * the longest range it serves and how far back failed configuration reads are looked for. The field names are the
 * server's own. The read is open to every role that reads the feed; the write is security_admin (the answer says `can_write`).
 */
export interface ChangeFeedRangeNumbers {
  readonly default_range_hours: number;
  readonly max_range_days: number;
  readonly failure_lookback_days: number;
}

export interface ChangeFeedSettings extends ChangeFeedRangeNumbers {
  readonly stale_after_hours: number;
  /** `DEFAULT` until an administrator stores a value (or when the setting could not be read), then `SETTING`. */
  readonly source: "DEFAULT" | "SETTING";
  readonly default_hours: number;
  readonly min_hours: number;
  readonly max_hours: number;
  /** Where the three range values come from (same words as `source`). */
  readonly range_source: "DEFAULT" | "SETTING";
  readonly range_defaults: ChangeFeedRangeNumbers;
  readonly range_min: ChangeFeedRangeNumbers;
  readonly range_max: ChangeFeedRangeNumbers;
  /** When an administrator last stored a value; null while everything is the default. */
  readonly updated_at: string | null;
  readonly can_write: boolean;
}

/** The keys a write may carry; any subset, a key left out keeps its stored value. */
export type ChangeFeedSettingsKey = "stale_after_hours" | keyof ChangeFeedRangeNumbers;
export type ChangeFeedSettingsChange = Partial<Record<ChangeFeedSettingsKey, number>>;

export const getChangeFeedSettings = () => apiCall<ChangeFeedSettings>("/api/v2/changes/settings", "GET");

export const saveChangeFeedSettings = (change: ChangeFeedSettingsChange) =>
  apiCall<ChangeFeedSettings>("/api/v2/changes/settings", "PUT", change);
