package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The backup module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-backup.golden.txt}.
 */
public final class BackupRoutes {

    public static final String MODULE = "backup";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // NXS-LOCAL-0175 "Service and screen": same wildcard shapes as
            // the inventory/configuration routes above. BK-14: no route
            // here ever returns an artefact byte, path or decrypt
            // affordance -- these three surface posture rows only.
            Map.entry("POST /devices/*/backup/collect", ActionRegistry.DEVICE_BACKUP_COLLECT),
            Map.entry("GET /devices/*/backups", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("GET /backups", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("POST /backups/collect-all", ActionRegistry.DEVICE_BACKUP_COLLECT),
            Map.entry("POST /api/v2/backups/*/run", ActionRegistry.DEVICE_BACKUP_COLLECT),
            Map.entry("PUT /devices/*/backup-target", ActionRegistry.DEVICE_BACKUP_TARGET_SET),
            // PO decision record 2026-09-22: the one route that returns artefact bytes, role-gated.
            Map.entry("POST /backups/*/download", ActionRegistry.DEVICE_BACKUP_RETRIEVE),
            Map.entry("POST /backups/*/download-ticket", ActionRegistry.DEVICE_BACKUP_RETRIEVE),
            Map.entry("GET /backups/*/download", ActionRegistry.DEVICE_BACKUP_RETRIEVE),
            // V41 content listing and compare: posture reads (names/sizes/digests, never content).
            Map.entry("GET /backups/*/entries", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("GET /backups/*/compare", ActionRegistry.DEVICE_BACKUP_READ),
            // "List now" decrypts on the service: gated like the download.
            Map.entry("POST /backups/*/relist", ActionRegistry.DEVICE_BACKUP_RETRIEVE),
            // V70: remove a backup whose device no longer exists (the worker deletes it).
            Map.entry("POST /backups/*/delete", ActionRegistry.DEVICE_BACKUP_ORPHAN_DELETE),
            // Measured live (2026-09-22): both routes answered 403 ACTION_MAPPING_REQUIRED, so the
            // Backups screen read "Policy unavailable" -- the routes existed, their mapping did not.
            Map.entry("GET /api/v2/backups/policies", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("PUT /api/v2/backups/policies", ActionRegistry.DEVICE_BACKUP_POLICY_SET),
            // V225: per-store storage quota; read is the backup read, write is backup_admin.
            Map.entry("GET /api/v2/backups/store-quotas", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("PUT /api/v2/backups/store-quotas/*", ActionRegistry.BACKUP_STORE_QUOTA_SET),
            Map.entry("PUT /devices/*/backup-baseline", ActionRegistry.DEVICE_BACKUP_BASELINE_SET),
            Map.entry("GET /api/v2/backups/deviations", ActionRegistry.DEVICE_BACKUP_READ),
            // The major-change window in days (PO 2026-12-02 configurable-not-constant): read like the deviations read; the
            // write is security_admin and is checked again in the controller (never aiview).
            Map.entry("GET /api/v2/backups/deviations/settings", ActionRegistry.DEVICE_BACKUP_READ),
            Map.entry("PUT /api/v2/backups/deviations/settings", ActionRegistry.BACKUP_DEVIATION_SETTINGS_WRITE),
            Map.entry("POST /api/v2/backups/deviations/size-anomalies/*/accept", ActionRegistry.BACKUP_SIZE_ANOMALY_ACCEPT));

    private BackupRoutes() {
    }
}
