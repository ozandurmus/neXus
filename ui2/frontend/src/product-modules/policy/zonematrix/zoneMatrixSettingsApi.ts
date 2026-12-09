import { apiCall } from "../../../auth/adminApi";
import type { ZoneMatrixCan } from "./zoneMatrixApi";

/**
 * Zone matrix operator settings: the snapshot staleness threshold (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9, 6.2
 * item 9, Amendment 2026-11-23; PO rule 2026-12-02) and the days a finding resolved by a version change stays listed
 * (Amendment 2026-12-09). Client of `/api/v2/zone-matrix/settings`; the field names are the server's own.
 * `staleness_hours: null` means no value is set, which the server reads as the labelled interim hours;
 * `resolved_window_days: null` means no value is set, which the server reads as the default 7 days.
 */
const BASE = "/api/v2/zone-matrix/settings";

export interface ZoneMatrixSettings {
  /** The stored hours, or `null` while no value is set (the interim value is in force). */
  readonly staleness_hours: number | null;
  /** The interim hours in force while none is set (24). */
  readonly interim_hours: number;
  readonly min_hours: number;
  readonly max_hours: number;
  /** `true` while no value is set. */
  readonly interim: boolean;
  /** The label the summary prints with the threshold: its source, never "the bank's value". */
  readonly label: string;
  /** The stored window in days, or `null` while none is set (the default is in force). */
  readonly resolved_window_days: number | null;
  /** The window in force: the stored value, else the default. */
  readonly resolved_window_days_in_force: number;
  readonly resolved_window_days_default: number;
  readonly resolved_window_days_min: number;
  readonly resolved_window_days_max: number;
  /** Where the value in force comes from: "default" or "set by an operator" (named source, not label, so the masking review of identity-named keys is not triggered). */
  readonly resolved_window_days_source: string;
  readonly updated_at: string | null;
  /** Whether the caller may change the setting (security_admin, not the masked persona). */
  readonly can_set: boolean;
  /** Present on a write: whether the stored value changed (the same value is a no-op). */
  readonly changed?: boolean;
  readonly can?: ZoneMatrixCan;
}

export const getZoneMatrixSettings = () => apiCall<ZoneMatrixSettings>(BASE, "GET");

/** Sets the threshold in hours; `null` clears it back to the interim value. */
export const putZoneMatrixStalenessHours = (hours: number | null) =>
  apiCall<ZoneMatrixSettings>(BASE, "PUT", { staleness_hours: hours });

/** Sets the resolved-by-version window in days (1 to 90); `null` clears it back to the default 7. */
export const putZoneMatrixResolvedWindowDays = (days: number | null) =>
  apiCall<ZoneMatrixSettings>(BASE, "PUT", { resolved_window_days: days });
