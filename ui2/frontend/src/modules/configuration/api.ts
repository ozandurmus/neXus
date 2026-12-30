/**
 * Configuration: this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { call, callText, invalidateDevicesAfter } from "../../auth/apiClient";

export type MemberDiffStatus = "SAME" | "DIFFERS" | "UNKNOWN";

export interface ClusterMemberDiffField {
  readonly key: string;
  readonly label: string;
  readonly note: string | null;
  readonly status: MemberDiffStatus;
  /** Each member's stored value; null when nothing is stored for that member (UNKNOWN, never a guess). */
  readonly values: Readonly<Record<string, string | null>>;
  /** Names that not every member has, for set-like fields (interfaces, routes, sections). */
  readonly detail: readonly string[];
}

export interface ClusterMemberDiff {
  readonly cluster_member_ref: string;
  readonly members: readonly { readonly device_id: string }[];
  readonly comparable: boolean;
  readonly reason: string | null;
  readonly summary: { readonly same: number; readonly differs: number; readonly unknown: number };
  readonly fields: readonly ClusterMemberDiffField[];
}

export function getClusterMemberDiff(clusterMemberRef: string): Promise<ClusterMemberDiff> {
  return call(`/clusters/${encodeURIComponent(clusterMemberRef)}/member-diff`, "GET");
}

export function requestBulkConfigurationCollect(): Promise<{ enrolled_devices: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call(`/devices/configuration/collect-all`, "POST", {}));
}

/**
 * Configuration collection read model (14G, movement NXS-LOCAL-0165):
 * mirrors the inventory read model's own shape above. `change_state` is
 * `null` until a device's first configuration run lands.
 */
export interface ConfigurationIndexEntry {
  readonly context: string;
  readonly section: string;
  readonly source: "tpl" | "dg" | "shared" | "local" | null;
  readonly entry_count: number;
  readonly has_override: boolean;
}

export interface ConfigurationOverride {
  readonly context: string;
  readonly category: string;
  readonly element_path: string;
  readonly panorama_source: string | null;
}

export interface ConfigurationSupplementaryRun {
  readonly read_kind: string;
  readonly collected_at: string;
  readonly canonical_hash: string;
  readonly change_state: "changed" | "unchanged" | "first_run";
}

/** V22 configuration_run_deviation_summary: what changed between this run and the previous one, by section. */
export interface ConfigurationDeviationEntry {
  readonly context: string;
  readonly section: string;
  readonly kind: string;
  readonly old_count: number | null;
  readonly new_count: number | null;
  /** The Backups screen's major category for this section; null when the change is minor (2026-10-23). */
  readonly category?: string | null;
}

export interface ConfigurationDeviationSummary {
  readonly status: string;
  readonly entries: ConfigurationDeviationEntry[];
}

export interface DeviceConfiguration {
  readonly device_id: string;
  readonly collected_at: string | null;
  readonly vendor: string | null;
  readonly read_kind: string | null;
  readonly canonical_hash: string | null;
  readonly change_state: "changed" | "unchanged" | "first_run" | null;
  readonly change_deviation_summary?: ConfigurationDeviationSummary | null;
  readonly withheld_line_count: number;
  readonly sanitized_text_available: boolean;
  readonly text_readable: boolean;
  readonly index: ConfigurationIndexEntry[];
  readonly overrides: ConfigurationOverride[];
  readonly supplementary_runs: ConfigurationSupplementaryRun[];
}

export interface ConfigurationDeviceListEntry {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly vendor: string;
  readonly last_collected_at: string | null;
  readonly change_state: "changed" | "unchanged" | "first_run" | null;
  /** Design language section 2: members are grouped under this cluster reference (null for a standalone device). */
  readonly cluster_member_ref?: string | null;
  /** Section 3: agreement between members is judged by these, never by eye. */
  readonly canonical_hash?: string | null;
  readonly projected_settings?: number | null;
}

export function getDeviceConfiguration(deviceId: string): Promise<DeviceConfiguration> {
  return call(`/devices/${encodeURIComponent(deviceId)}/configuration`, "GET");
}

export function getDeviceConfigurationText(deviceId: string): Promise<string> {
  return callText(`/devices/${encodeURIComponent(deviceId)}/configuration/text`);
}

export function requestConfigurationCollect(deviceId: string, nonce?: string): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/configuration/collect`, "POST", nonce ? { nonce } : {}));
}

/** One stored administrator account (ADM-01): safe fields only, never a password, hash, key or real name. */
export interface AdminAccountRow {
  /** The account name; a keyed `USR-` token in the masked (AIView) view. */
  readonly account_name: string;
  readonly role: string;
  readonly auth_source: string;
  /** YES, NO or UNKNOWN: the configuration's own statement; UNKNOWN means it does not say. */
  readonly two_factor: string;
  readonly public_key: string;
  readonly password_set: string;
  readonly detail: string;
  /** NO or UNKNOWN: whether the stored configuration states the account may not log in. */
  readonly enabled?: string;
  readonly source: string;
  readonly collected_at: string;
}

export interface DeviceAdminAccounts {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly vendor: string;
  readonly device_kind: string;
  readonly collected_at: string | null;
  readonly accounts: AdminAccountRow[];
}

export function getDeviceAdminAccounts(deviceId: string): Promise<DeviceAdminAccounts> {
  return call(`/devices/${encodeURIComponent(deviceId)}/configuration/admin-accounts`, "GET");
}

export function listConfigurations(): Promise<{ devices: ConfigurationDeviceListEntry[] }> {
  return call("/configuration", "GET");
}
