/**
 * Policy schedule settings client (Administration > Policy schedules; `GET/PUT /api/v2/policy/schedule-settings`; CLI
 * `policy-schedule-settings` / `policy-schedule-settings-set`): how many days ahead a schedule end counts as "expiring",
 * after how many days without a hit a rule counts as "unused", and after how many hours / days a stored policy snapshot counts as
 * "stale" / "old", and how many object definitions the policy history stores per change. Kept out of adminApi.ts on purpose; the screens that print the
 * expiring number read it from the answer they were given ({@link expiringHorizonDays}), never from a constant of their own,
 * and the Policy screen reads the unused threshold and the snapshot freshness thresholds once, in one request, through the
 * policy schedule settings read hook.
 */
import { call } from "./apiClient";

/** The horizon the product used while it was a constant, and the stored setting's default. */
export const DEFAULT_EXPIRING_HORIZON_DAYS = 14;
/** The stored setting's default (PO D3, 2026-12-09: 180 days) and the number the screens use when the setting cannot be read. */
export const DEFAULT_POLICY_UNUSED_DAYS = 180;
/** The snapshot freshness thresholds the product used while they were constants, and the stored settings' defaults. */
export const DEFAULT_SNAPSHOT_STALE_HOURS = 24;
export const DEFAULT_SNAPSHOT_OLD_DAYS = 7;
/** Engineering ranges the service enforces (hours 1 to 168, days 1 to 90). */
export const SNAPSHOT_STALE_HOURS_RANGE = { min: 1, max: 168 } as const;
export const SNAPSHOT_OLD_DAYS_RANGE = { min: 1, max: 90 } as const;
/** The history object cap (V409): objects stored per change before the rest are marked as not stored; default 200, range 1 to 2000. */
export const DEFAULT_HISTORY_OBJECT_CAP = 200;
export const HISTORY_OBJECT_CAP_RANGE = { min: 1, max: 2000 } as const;
/** The collection schedule the two thresholds are chosen against (Administration caption). */
export const COLLECTION_SCHEDULE_WORDS = "Policies are refreshed every 6 hours (00, 06, 12 and 18 GMT+3) and collected in full daily at 00:00 GMT+3.";

export interface PolicyScheduleSettingsView {
  expiring_horizon_days: number;
  default_days: number;
  min_days: number;
  max_days: number;
  /** After how many days without a hit a rule counts as unused (1 to 3650, default 180). */
  unused_days: number;
  unused_default_days: number;
  unused_min_days: number;
  unused_max_days: number;
  /** True when the server could not read the stored value and shows the built-in default (never a stored value). */
  unused_days_is_default?: boolean;
  /** True when the server could not read the stored freshness values and shows the built-in defaults (never a stored 24 / 7). */
  snapshot_freshness_is_default?: boolean;
  /** After how many hours a stored policy snapshot counts as stale (1 to 168, default 24). */
  snapshot_stale_hours: number;
  snapshot_stale_default_hours: number;
  snapshot_stale_min_hours: number;
  snapshot_stale_max_hours: number;
  /** After how many days it counts as old (1 to 90, default 7); old (days x 24) must exceed stale (hours). */
  snapshot_old_days: number;
  snapshot_old_default_days: number;
  snapshot_old_min_days: number;
  snapshot_old_max_days: number;
  /** How many object definitions the policy history stores per change (1 to 2000, default 200); the rest are marked as not stored. Absent from an older server. */
  history_object_cap?: number;
  history_object_cap_default?: number;
  history_object_cap_min?: number;
  history_object_cap_max?: number;
  /** Cleanup runs (V413): waiting days between stages (1 to 90, default 7). Absent from an older server. */
  cleanup_wait_days?: number;
  cleanup_wait_default_days?: number;
  cleanup_wait_min_days?: number;
  cleanup_wait_max_days?: number;
  /** Whether cleanup of long-disabled rules is offered (default on). */
  disabled_cleanup_enabled?: boolean;
  /** After how many disabled days a rule is offered (1 to 3650, default 90). */
  disabled_cleanup_days?: number;
  disabled_cleanup_default_days?: number;
  disabled_cleanup_min_days?: number;
  disabled_cleanup_max_days?: number;
  /** The protected sites of the rule decisions: chosen IPAM location names, empty by default and for AIView. Absent from an older server. */
  protected_sites?: string[];
  /** False when the stored choice could not be read: the empty list is then not "none chosen". */
  protected_sites_readable?: boolean;
  /** How many sites are chosen; null when unreadable. */
  protected_sites_count?: number | null;
  /** True for AIView: counts only, no location name. */
  protected_sites_masked?: boolean;
  /** Each location of the network list (and each chosen name it no longer holds); empty for AIView. */
  protected_site_options?: ProtectedSiteOption[];
  /** Networks of the chosen sites that can protect (active, not Test, smaller than /16); null when the list is unreadable. */
  protected_site_networks?: number | null;
  /** Chosen names the network list no longer holds; null when the list is unreadable. */
  protected_sites_not_in_list?: number | null;
  /** Distinct locations of the active networks; null when the list is unreadable. */
  protected_site_location_count?: number | null;
  ipam_locations_readable?: boolean;
  updated_at: string | null;
  /** The caller's own write permission, decided by the server. */
  can_write: boolean;
}

/** One location of the network list: its active networks and how many of them can protect. */
export interface ProtectedSiteOption {
  name: string;
  networks: number;
  protecting_networks: number;
  in_list: boolean;
}

export const POLICY_SCHEDULE_SETTINGS_PATH = "/api/v2/policy/schedule-settings";

export const getPolicyScheduleSettings = () => call<PolicyScheduleSettingsView>(POLICY_SCHEDULE_SETTINGS_PATH, "GET");

/** Any subset of the nine keys; a key that is absent is left as it is. */
export interface PolicyScheduleSettingsChange {
  expiring_horizon_days?: number; unused_days?: number; snapshot_stale_hours?: number; snapshot_old_days?: number; history_object_cap?: number;
  cleanup_wait_days?: number; disabled_cleanup_enabled?: boolean; disabled_cleanup_days?: number;
  /** The whole list of chosen location names; [] clears it. */
  protected_sites?: string[];
}

/** The cross rule of the two freshness thresholds: old (days x 24) is greater than stale (hours). */
export const freshnessOrderHolds = (staleHours: number, oldDays: number) => oldDays * 24 > staleHours;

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
