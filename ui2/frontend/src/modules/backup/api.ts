/**
 * Backups: this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { call, csrfToken, invalidateDevicesAfter, type ApiError } from "../../auth/apiClient";

export interface BackupArtefact {
  readonly artefact_id: string;
  readonly device_id: string;
  /** From the artefact manifest itself (backup_artefact.vendor), never assumed. */
  readonly vendor?: string;
  readonly artefact_class?: string;
  readonly collected_at: string;
  readonly size_bytes: number;
  readonly digest_prefix: string;
  readonly validation_level: string;
  readonly deviation_state: "unchanged" | "changed" | "first" | null;
}

/** V70: ask for a backup whose device no longer exists to be removed (the worker deletes it within a minute). */
export function requestOrphanBackupDelete(artefactId: string, reason: string): Promise<{ queued: boolean }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/delete`, "POST", { reason });
}

export function listDeviceBackups(deviceId: string): Promise<{ backups: BackupArtefact[]; baseline_artefact_id?: string | null }> {
  return call(`/devices/${encodeURIComponent(deviceId)}/backups`, "GET");
}

export function listFleetBackups(): Promise<{ backups: BackupArtefact[]; baselines?: Record<string, string> }> {
  return call("/backups", "GET");
}

/** V44: the one audited policy row -- schedule (cron, UTC) and retention. */
export interface BackupPolicy {
  readonly policy_id: string;
  readonly schedule_enabled: boolean;
  readonly daily_backup_cron: string;
  readonly backup_retention_days: number;
  readonly snapshot_retention_depth: number;
  readonly last_scheduled_run_at?: string | null;
  readonly updated_at?: string;
}

export interface BackupPolicyUpdate {
  readonly schedule_enabled: boolean;
  readonly daily_backup_cron: string;
  readonly backup_retention_days: number;
  readonly snapshot_retention_depth: number;
}

export function updateBackupPolicy(update: BackupPolicyUpdate): Promise<BackupPolicy> {
  return call("/api/v2/backups/policies", "PUT", update);
}

/** V44: declare (or clear, with null) the artefact that is a device's reference point. */
export function setBackupBaseline(deviceId: string, artefactId: string | null): Promise<{ device_id: string; baseline_artefact_id: string | null; changed: boolean }> {
  return call(`/devices/${encodeURIComponent(deviceId)}/backup-baseline`, "PUT", { artefact_id: artefactId });
}

export function getBackupPolicy(): Promise<BackupPolicy> {
  return call("/api/v2/backups/policies", "GET");
}

/** V225: one artefact store (the first directory level, the vendor) with its optional byte quota; null quota = unlimited. */
export interface BackupStoreQuotaRow {
  readonly store: string;
  readonly used_bytes: number | null;
  readonly quota_bytes: number | null;
  readonly remaining_bytes: number | null;
  readonly percent: number | null;
  readonly near_limit: boolean;
  readonly quota_exceeded: boolean;
  readonly warning?: string;
}

export interface BackupStoreQuotas {
  readonly store_mounted: boolean;
  readonly note?: string;
  readonly stores: ReadonlyArray<BackupStoreQuotaRow>;
}

export function getBackupStoreQuotas(): Promise<BackupStoreQuotas> {
  return call("/api/v2/backups/store-quotas", "GET");
}

/** Sets a store's byte quota, or removes it (back to unlimited) with null; audited, backup_admin. */
export function setBackupStoreQuota(store: string, quotaBytes: number | null): Promise<BackupStoreQuotas> {
  return call(`/api/v2/backups/store-quotas/${encodeURIComponent(store)}`, "PUT", { quota_bytes: quotaBytes });
}

/** One (device, major category) row of GET /api/v2/backups/deviations (docs/design/BACKUP_MAJOR_DEVIATIONS_2026_10_23.md). */
export interface BackupMajorDeviation {
  readonly device_id: string;
  /** Masked for the replay viewer by the server, like every device name. */
  readonly hostname: string | null;
  readonly cluster_member_ref?: string | null;
  readonly vendor: string;
  /** interfaces | routing | access_rules | nat | admin_access | high_availability */
  readonly category: string;
  readonly changed_at: string;
  /** Comparisons in the window that touched this category. */
  readonly count: number;
  readonly sections: readonly string[];
}

/**
 * One device's open backup size anomaly (V180, PO decision 2026-10-30, docs/design/BACKUP_SIZE_ANOMALY_RETENTION.md):
 * the newest anomalous backup against the median of the last 3 good ones. While it is open, retention keeps the
 * device's last good backup whatever its age and only the newest anomalous copy.
 */
export interface BackupSizeAnomaly {
  readonly device_id: string;
  /** Masked for the replay viewer by the server, like every device name. */
  readonly hostname: string | null;
  readonly cluster_member_ref?: string | null;
  readonly deviation_id: string;
  readonly artefact_id: string;
  readonly last_good_artefact_id: string;
  /** growth | shrink */
  readonly direction: string;
  readonly plaintext_bytes: number;
  readonly median_bytes: number;
  readonly ratio: number;
  readonly summary: string;
  readonly detected_at: string;
  /** Anomalous copies recorded since the anomaly opened (older ones are pruned). */
  readonly open_copies: number;
}

/** V253: the saved (startup) vs running configuration relation of an ASA's newest backup; counts only. */
export interface AsaConfigRelation {
  readonly device_id: string;
  readonly hostname?: string | null;
  readonly cluster_member_ref?: string | null;
  readonly relation: "MATCH" | "MISMATCH" | "NOT_EVALUABLE";
  readonly lines_differing: number;
  /** Command keyword to number of differing lines (top 10). */
  readonly differing_keywords: Readonly<Record<string, number>>;
  readonly backup_created_at?: string | null;
  readonly derived_at?: string | null;
}

export interface BackupDeviations {
  readonly asa_config_relations?: readonly AsaConfigRelation[];
  readonly active_major_deviations: readonly BackupMajorDeviation[];
  readonly size_anomalies?: readonly BackupSizeAnomaly[];
  /** security_admin only; the replay viewer never. */
  readonly can_accept_size?: boolean;
  readonly size_role_note?: string | null;
  /** Devices with at least one valid comparison in the window. */
  readonly total_deviations_checked: number;
  /** Devices with any primary configuration run; the "of M" of "N of M devices compared". */
  readonly devices_known?: number;
  readonly window_days?: number;
  readonly evaluated_at?: string;
  readonly not_compared?: Readonly<Record<string, number>>;
  readonly major_devices?: number;
  readonly minor_devices?: number;
  readonly unchanged_devices?: number;
  readonly devices?: readonly { readonly device_id: string; readonly vendor: string; readonly deviation: "MAJOR" | "MINOR" | "NONE"; readonly last_compared_at: string; readonly categories: readonly string[] }[];
  readonly coverage?: Readonly<Record<string, string>>;
}

export function getBackupDeviations(): Promise<BackupDeviations> {
  return call("/api/v2/backups/deviations", "GET");
}

/** security_admin: accept a device's new backup size; the server takes the actor from the session, the body is the reason. */
export function acceptBackupSize(deviceId: string, reason: string): Promise<{ device_id: string; resolved: number; status: string }> {
  return call(`/api/v2/backups/deviations/size-anomalies/${encodeURIComponent(deviceId)}/accept`, "POST", { reason });
}

/** BK-12 manual backup (14K BW-4): posts to the collect route with a required reason. */
export function collectDeviceBackup(deviceId: string, reason: string, type: "backup" | "snapshot" | "mds_export" = "backup"): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/backup/collect`, "POST", { reason, type }));
}

/** V41: one archive member -- name, type, size, digest prefix; never content. */
export interface BackupArchiveEntry {
  readonly path: string;
  readonly type: "file" | "dir" | "symlink" | "other";
  readonly bytes: number;
  readonly digest_prefix?: string;
}

export interface BackupArchiveListing {
  readonly artefact_id: string;
  readonly listing_state: "LISTED" | "FAILED" | "NOT_LISTED";
  readonly reason?: string;
  readonly listed_at?: string;
  readonly entry_count?: number;
  readonly truncated?: boolean;
  readonly entries: readonly BackupArchiveEntry[];
}

export function listBackupEntries(artefactId: string): Promise<BackupArchiveListing> {
  return call(`/backups/${encodeURIComponent(artefactId)}/entries`, "GET");
}

/** "List now" for an artefact stored before listing existed; decrypts on the service, so it is role-gated like the download. */
export function relistBackupContents(artefactId: string): Promise<{ listing_state: "LISTED" | "FAILED"; entry_count?: number }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/relist`, "POST", {});
}

export interface BackupCompareSide {
  readonly artefact_id: string;
  readonly device_id: string;
  readonly collected_at: string;
  readonly size_bytes: number;
  readonly vendor: string;
}

export interface BackupCompareResult {
  readonly left: BackupCompareSide;
  readonly right: BackupCompareSide;
  readonly identical: boolean;
  readonly unchanged: number;
  readonly added: readonly string[];
  readonly removed: readonly string[];
  readonly changed: readonly { readonly path: string; readonly left_bytes: number; readonly right_bytes: number }[];
}

/** Structural compare of two listings of one device: which members were added, removed or changed. */
export function compareBackups(leftId: string, rightId: string): Promise<BackupCompareResult> {
  return call(`/backups/${encodeURIComponent(leftId)}/compare?with=${encodeURIComponent(rightId)}`, "GET");
}

export interface BackupDownload {
  readonly blob: Blob;
  readonly fileName: string;
}

/**
 * PO decision record 2026-09-22: {@code POST /backups/{id}/download} -- the backup administrator role, a reason
 * of at least eight characters, audited server-side before the first byte. The response is the
 * decrypted archive itself, so it is read as a Blob, never JSON-parsed; the file name comes from
 * the server's Content-Disposition (vendor + opaque id prefix + collection time).
 */
/**
 * A browser-native download (2026-09-24): a single-use ticket for this artefact and reason, then the browser's own
 * download manager fetches it -- streamed to disk with its own progress bar, never buffered in the page.
 */
export function requestBackupDownloadTicket(artefactId: string, reason: string): Promise<{ ticket: string; href: string; expires_in_s: number }> {
  return call(`/backups/${encodeURIComponent(artefactId)}/download-ticket`, "POST", { reason });
}

export async function downloadBackupArtefact(artefactId: string, reason: string): Promise<BackupDownload> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const token = await csrfToken();
  if (token) headers["X-CSRF-Token"] = token;
  const response = await fetch(`/backups/${encodeURIComponent(artefactId)}/download`, {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify({ reason }),
  });
  if (!response.ok) {
    const parsed = await response.json().catch(() => ({}));
    const error: ApiError = { status: response.status, body: parsed };
    throw error;
  }
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(disposition);
  return { blob: await response.blob(), fileName: match ? match[1] : `nexus-backup-${artefactId.slice(0, 8)}.tgz` };
}

/** V64: bind a credential-store reference as a device's second secret (Radware's export passphrase); never a value. */
export function setDeviceSecret(deviceId: string, purpose: "export_passphrase" | "backup_receiver", credentialReferenceId: string): Promise<{ ok: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/secrets/${purpose}`, "POST", { credential_reference_id: credentialReferenceId }));
}

export function setBackupTarget(deviceId: string, enabled: boolean): Promise<{ device_id: string; backup_target: boolean; changed: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/backup-target`, "PUT", { enabled }));
}

export function requestFleetBackup(reason: string): Promise<{ targets: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call("/backups/collect-all", "POST", { reason }));
}
