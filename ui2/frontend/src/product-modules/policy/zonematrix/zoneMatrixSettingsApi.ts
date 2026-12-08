import { apiCall } from "../../../auth/adminApi";
import type { ZoneMatrixCan } from "./zoneMatrixApi";

/**
 * Zone matrix operator settings: the snapshot staleness threshold (docs/design/ZONE_MATRIX_CONTRACT.md section 5.9, 6.2
 * item 9, Amendment 2026-11-23; PO rule 2026-12-02). Client of `/api/v2/zone-matrix/settings`; the field names are the
 * server's own. `staleness_hours: null` means no value is set, which the server reads as the labelled interim hours.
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
