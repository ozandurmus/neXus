import { apiCall } from "./apiClient";

/**
 * The Changes screen's stale-read window (`GET/PUT /api/v2/changes/settings`): how many hours a device's newest successful
 * configuration read may age before the Changes screen names it as possibly hiding changes. The field names are the
 * server's own. The read is open to every role that reads the feed; the write is security_admin (the answer says `can_write`).
 */
export interface ChangeFeedSettings {
  readonly stale_after_hours: number;
  /** `DEFAULT` until an administrator stores a value (or when the setting could not be read), then `SETTING`. */
  readonly source: "DEFAULT" | "SETTING";
  readonly default_hours: number;
  readonly min_hours: number;
  readonly max_hours: number;
  /** When an administrator last stored the value; null while it is the default. */
  readonly updated_at: string | null;
  readonly can_write: boolean;
}

export const getChangeFeedSettings = () => apiCall<ChangeFeedSettings>("/api/v2/changes/settings", "GET");

export const saveChangeFeedSettings = (staleAfterHours: number) =>
  apiCall<ChangeFeedSettings>("/api/v2/changes/settings", "PUT", { stale_after_hours: staleAfterHours });
