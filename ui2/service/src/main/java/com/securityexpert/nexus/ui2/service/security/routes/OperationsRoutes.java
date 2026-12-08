package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The operations module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-operations.golden.txt}.
 */
public final class OperationsRoutes {

    public static final String MODULE = "operations";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Operations > Static routes, Phase R0 (OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md): CLASS_0 read-only preview; no write routes exist.
            Map.entry("POST /api/v2/operations/static-route/preview", ActionRegistry.STATIC_ROUTE_PREVIEW),
            Map.entry("GET /api/v2/operations/static-route/preview", ActionRegistry.STATIC_ROUTE_READ),
            Map.entry("GET /api/v2/operations/static-route/preview/*", ActionRegistry.STATIC_ROUTE_READ),
            Map.entry("GET /api/v2/cp-failover/units", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/cp-failover/summary", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/cp-failover/units/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/cp-failover/approvals", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("GET /api/v2/cp-failover/approvals", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/cp-failover/approvals/*/approve", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/cp-failover/approvals/*/revoke", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/cp-failover/runs", ActionRegistry.CP_FAILOVER_START),
            Map.entry("POST /api/v2/cp-failover/units/*/readiness", ActionRegistry.CP_READINESS_START),
            Map.entry("POST /api/v2/pan-failover/units/*/readiness", ActionRegistry.CP_READINESS_START),
            Map.entry("GET /api/v2/cp-failover/runs", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/cp-failover/runs/*", ActionRegistry.CP_FAILOVER_READ),
            // PO 2026-10-20 item 1: open incidents are read by every failover reader; release is security_admin only.
            Map.entry("GET /api/v2/cp-failover/incidents", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/incidents", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/cp-failover/runs/*/incident/release", ActionRegistry.CP_FAILOVER_INCIDENT_RELEASE),
            Map.entry("POST /api/v2/cp-failover/runs/*/resume-return", ActionRegistry.CP_FAILOVER_RESUME_RETURN),
            Map.entry("POST /api/v2/cp-failover/runs/*/resume-return/approve", ActionRegistry.CP_FAILOVER_RESUME_RETURN),
            Map.entry("GET /api/v2/pan-failover/units", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/units/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/summary", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/runs", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/runs/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/approvals", ActionRegistry.CP_FAILOVER_READ),
            // PO 2026-10-22: PAN failover writes opened for the gartest pilot (same actions and roles as Check Point).
            // The resume-return step stays Check Point only: the PAN executor has no resume path.
            Map.entry("POST /api/v2/pan-failover/approvals", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/pan-failover/approvals/*/approve", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/pan-failover/approvals/*/revoke", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/pan-failover/runs", ActionRegistry.CP_FAILOVER_START),
            Map.entry("POST /api/v2/pan-failover/runs/*/incident/release", ActionRegistry.CP_FAILOVER_INCIDENT_RELEASE),
            // PO 2026-10-24 (PO_DECISION_RECORD_2026_10_24_PAN_CONFIG_SYNC.md): Palo Alto only; the Check Point prefix stays unmapped.
            Map.entry("POST /api/v2/pan-failover/units/*/config-sync", ActionRegistry.PAN_FAILOVER_CONFIG_SYNC),
            Map.entry("GET /api/v2/pan-failover/config-syncs/*", ActionRegistry.CP_FAILOVER_READ),
            // Every failover GET is mapped under both prefixes; the Check Point one answers CONFIG_SYNC_NOT_SUPPORTED.
            Map.entry("GET /api/v2/cp-failover/config-syncs/*", ActionRegistry.CP_FAILOVER_READ),
            // PO_DECISION_REQUEST_2026_11_13_ASA_FAILOVER_READINESS.md: Cisco ASA is read-only plus the readiness request.
            // Every other ASA route (approvals, runs POST, revoke, incident release, resume, config sync) stays unmapped.
            Map.entry("GET /api/v2/asa-failover/units", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/asa-failover/units/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/asa-failover/summary", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/asa-failover/runs", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/asa-failover/runs/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/asa-failover/units/*/readiness", ActionRegistry.CP_READINESS_START),
            // PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md: FortiGate is read-only plus the readiness request, like ASA.
            Map.entry("GET /api/v2/fgt-failover/units", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/fgt-failover/units/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/fgt-failover/summary", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/fgt-failover/runs", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/fgt-failover/runs/*", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/fgt-failover/units/*/readiness", ActionRegistry.CP_READINESS_START),
            // FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md (FROZEN, PO 2026-12-02): the Palo Alto write flow under the
            // same actions and roles; the service refuses every write while FortiGate execution is not offered (the database
            // switch, readiness and the global mutation switch). No resume and no config sync for FortiGate.
            Map.entry("GET /api/v2/fgt-failover/approvals", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/fgt-failover/approvals", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/fgt-failover/approvals/*/approve", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/fgt-failover/approvals/*/revoke", ActionRegistry.CP_FAILOVER_APPROVE),
            Map.entry("POST /api/v2/fgt-failover/runs", ActionRegistry.CP_FAILOVER_START),
            Map.entry("GET /api/v2/fgt-failover/incidents", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/fgt-failover/runs/*/incident/release", ActionRegistry.CP_FAILOVER_INCIDENT_RELEASE),
            Map.entry("GET /api/v2/fgt-failover/execution-switch", ActionRegistry.CP_FAILOVER_READ),
            // Every failover GET is mapped under the Check Point and Palo Alto prefixes too; there it answers SETTING_NOT_SUPPORTED.
            Map.entry("GET /api/v2/cp-failover/execution-switch", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("GET /api/v2/pan-failover/execution-switch", ActionRegistry.CP_FAILOVER_READ),
            Map.entry("POST /api/v2/fgt-failover/execution-switch", ActionRegistry.FGT_FAILOVER_EXECUTION_SWITCH),
            Map.entry("GET /api/v2/diagnostics/preview", ActionRegistry.FMG_DIAGNOSTIC_READ),
            Map.entry("GET /api/v2/diagnostics/targets", ActionRegistry.FMG_DIAGNOSTIC_READ),
            Map.entry("GET /api/v2/diagnostics/history", ActionRegistry.FMG_DIAGNOSTIC_READ),
            Map.entry("GET /api/v2/diagnostics/ports", ActionRegistry.FMG_DIAGNOSTIC_READ),
            Map.entry("POST /api/v2/diagnostics", ActionRegistry.FMG_DIAGNOSTIC_RUN),
            Map.entry("GET /api/v2/diagnostics/*", ActionRegistry.FMG_DIAGNOSTIC_READ),
            // System-log programme phase A (M3/M4): summaries are a policy-grade read (masked for aiview); starting
            // the measurement for every enrolled Palo Alto firewall is an administrator action.
            Map.entry("GET /api/v2/diagnostics/system-log-measurements", ActionRegistry.POLICY_READ),
            Map.entry("POST /api/v2/diagnostics/system-log-measurements/start", ActionRegistry.SYSTEM_LOG_MEASURE_START),
            // The one-off Spike Detective layout review (phase B contract section 8.3; PO approval 2026-10-19): one Check
            // Point gateway, two read-only listings, a summary row only -- the same read-only measurement action.
            Map.entry("POST /api/v2/diagnostics/system-log-measurements/spike-layout-review", ActionRegistry.SYSTEM_LOG_MEASURE_START),
            // System-log programme phase B: the manual start of the incremental collection (operation_admin, security_admin).
            Map.entry("POST /api/v2/system-logs/collect", ActionRegistry.SYSTEM_LOG_COLLECT_START),
            // Phase B read side (section 14). system_log_read_unmasked is not a route of its own: the text route is a
            // system_log_read, and the controller checks the second action when the caller asks for unmasked text.
            Map.entry("GET /api/v2/system-logs/*/sources", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/*/chunks", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/chunks/*/text", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/gaps", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/crash-files", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/*/hcp", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/system-logs/*/spike-data", ActionRegistry.SYSTEM_LOG_READ),
            // Operations > System health (docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md): counters over the same tables.
            Map.entry("GET /api/v2/system-logs/health", ActionRegistry.SYSTEM_LOG_READ),
            // Log detection engine P1 (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9): findings, chips, coverage and the
            // budget counters are system_log_read (aiview included, masked; the aiview action set is unchanged); the acknowledgement is operation_admin and above; the switch is security_admin.
            Map.entry("GET /api/v2/log-findings", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/chips", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/coverage", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/budget", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/retention", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/pipeline", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/backtest", ActionRegistry.LOG_BACKTEST_READ),
            Map.entry("GET /api/v2/log-findings/*", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("POST /api/v2/log-findings/*/acknowledge", ActionRegistry.LOG_FINDING_ACKNOWLEDGE),
            // Operations > Event trigger (POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 7): the read-only status of the
            // policy-change event trigger (kill switch, pipeline liveness, per-unit state); the existing read action, aiview masked.
            Map.entry("GET /api/v2/event-trigger/status", ActionRegistry.SYSTEM_LOG_READ),
            // The 14-day pilot measurement of the receiver's hourly counts (same read action; aiview masked).
            Map.entry("GET /api/v2/event-trigger/pilot-measurement", ActionRegistry.SYSTEM_LOG_READ),
            // How long the hourly receiver counters are kept (PO rule 2026-12-02 01:00): the read is the status route's read action (aiview masked); the write is security_admin only.
            Map.entry("GET /api/v2/event-trigger/counter-retention", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/counter-retention", ActionRegistry.EVENT_TRIGGER_COUNTER_RETENTION_SET),
            // Event trigger writes (PO 2026-12-02 sections 2 and 2.1): the receiver's transport and port, the enrolled sources and the
            // kill switch; security_admin only, audited, never aiview and never a machine session.
            Map.entry("PUT /api/v2/event-trigger/receiver", ActionRegistry.EVENT_TRIGGER_RECEIVER_SET),
            Map.entry("POST /api/v2/event-trigger/sources", ActionRegistry.EVENT_TRIGGER_SOURCE_ADD),
            Map.entry("POST /api/v2/event-trigger/sources/*/remove", ActionRegistry.EVENT_TRIGGER_SOURCE_REMOVE),
            Map.entry("PUT /api/v2/event-trigger/kill-switch", ActionRegistry.EVENT_TRIGGER_KILL_SWITCH_SET),
            // How long the durable syslog events and idle scopes are kept (PO rule 2026-12-02): the read is the status route's action
            // (aiview masked); the write is security_admin only, audited, never aiview.
            Map.entry("GET /api/v2/event-trigger/event-retention", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/event-retention", ActionRegistry.EVENT_TRIGGER_RETENTION_SET),
            // The receiver's rate caps (PO 2026-12-02 section 2 control 4): the read is the status route's read action (aiview masked);
            // the write only tightens, is security_admin only and audited.
            Map.entry("GET /api/v2/event-trigger/receiver-limits", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/receiver-limits", ActionRegistry.EVENT_TRIGGER_RECEIVER_LIMITS_SET),
            // Log detection engine P2, the fleet rare-events view (design section 9): two reads of system_log_read, no write.
            Map.entry("GET /api/v2/log-templates", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-templates/*", ActionRegistry.SYSTEM_LOG_READ),
            // Suppression of a finding rule on chosen devices (design section 7.3): the list is a plain read; create and revoke are security_admin.
            Map.entry("GET /api/v2/log-suppressions", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("POST /api/v2/log-suppressions", ActionRegistry.LOG_FINDING_SUPPRESS),
            Map.entry("POST /api/v2/log-suppressions/*/revoke", ActionRegistry.LOG_FINDING_UNSUPPRESS),
            // The review sample of the shadow period (design section 6.2 items 5 and 6): the list, one sample and its result are plain
            // reads (aiview masked); the draw is security_admin; a label is operation_admin and above. A route carries at most one
            // wildcard (GateChainInterceptor), so the labelled finding id travels in the body.
            Map.entry("GET /api/v2/log-findings/review-samples", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("POST /api/v2/log-findings/review-samples", ActionRegistry.LOG_REVIEW_SAMPLE_DRAW),
            Map.entry("GET /api/v2/log-findings/review-samples/*", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("GET /api/v2/log-findings/review-samples/*/result", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/log-findings/review-samples/*/label", ActionRegistry.LOG_REVIEW_SAMPLE_LABEL),
            Map.entry("GET /api/v2/config/log-detection", ActionRegistry.LOG_DETECTION_SETTINGS_READ),
            Map.entry("PUT /api/v2/config/log-detection", ActionRegistry.LOG_DETECTION_SETTINGS_WRITE),
            // Log detection engine P2 (design sections 6.5 and 9): the template catalog under the same two settings actions.
            Map.entry("GET /api/v2/config/log-detection/catalogs", ActionRegistry.LOG_DETECTION_SETTINGS_READ),
            Map.entry("GET /api/v2/config/log-detection/catalogs/*", ActionRegistry.LOG_DETECTION_SETTINGS_READ),
            Map.entry("POST /api/v2/config/log-detection/catalogs", ActionRegistry.LOG_DETECTION_SETTINGS_WRITE),
            Map.entry("POST /api/v2/config/log-detection/catalogs/*/freeze", ActionRegistry.LOG_DETECTION_SETTINGS_WRITE),
            // Reclassify one template in a DRAFT version (design section 7.3): the list reads like the catalog, the change is a settings
            // write. A route carries at most one wildcard (GateChainInterceptor), so the template id travels in the body.
            Map.entry("GET /api/v2/config/log-detection/catalogs/*/templates", ActionRegistry.LOG_DETECTION_SETTINGS_READ),
            Map.entry("POST /api/v2/config/log-detection/catalogs/*/reclassify", ActionRegistry.LOG_DETECTION_SETTINGS_WRITE),
            // Phase B settings (section 14): the one row of retention, caps and the two switches; security_admin only.
            Map.entry("GET /api/v2/config/system-logs", ActionRegistry.SYSTEM_LOG_SETTINGS_READ),
            Map.entry("PUT /api/v2/config/system-logs", ActionRegistry.SYSTEM_LOG_SETTINGS_WRITE),
            // SNMP polling settings (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md section 11); security_admin only.
            Map.entry("GET /api/v2/config/snmp-polling", ActionRegistry.SNMP_POLLING_SETTINGS_READ),
            Map.entry("PUT /api/v2/config/snmp-polling", ActionRegistry.SNMP_POLLING_SETTINGS_WRITE),
            // WORKER.md (movement NXS-LOCAL-0174): body-only, no path variable,
            // same shape as /notifications' own route.
            // Support bundle collection (SUPPORT_BUNDLE_COLLECTION_DESIGN_2026_11_14.md 5.10.1).
            Map.entry("GET /api/v2/support-bundles", ActionRegistry.SUPPORT_BUNDLE_READ),
            Map.entry("GET /api/v2/support-bundles/catalogue", ActionRegistry.SUPPORT_BUNDLE_READ),
            Map.entry("GET /api/v2/support-bundles/*", ActionRegistry.SUPPORT_BUNDLE_READ),
            Map.entry("GET /api/v2/devices/*/support-bundles", ActionRegistry.SUPPORT_BUNDLE_READ),
            Map.entry("POST /api/v2/devices/*/support-bundles", ActionRegistry.SUPPORT_BUNDLE_REQUEST),
            Map.entry("POST /api/v2/support-bundles/*/cancel", ActionRegistry.SUPPORT_BUNDLE_CANCEL),
            Map.entry("POST /api/v2/support-bundles/*/download-ticket", ActionRegistry.SUPPORT_BUNDLE_RETRIEVE),
            Map.entry("GET /api/v2/support-bundles/*/download", ActionRegistry.SUPPORT_BUNDLE_RETRIEVE),
            Map.entry("POST /api/v2/support-bundles/*/download", ActionRegistry.SUPPORT_BUNDLE_RETRIEVE),
            Map.entry("POST /api/v2/support-bundles/*/delete", ActionRegistry.SUPPORT_BUNDLE_DELETE),
            Map.entry("POST /api/v2/support-bundles/*/cleanup-workdir", ActionRegistry.SUPPORT_BUNDLE_CLEANUP_WORKDIR),
            Map.entry("POST /api/v2/support-bundles/*/uploads", ActionRegistry.SUPPORT_BUNDLE_UPLOAD),
            Map.entry("GET /api/v2/support-bundles/*/uploads", ActionRegistry.SUPPORT_BUNDLE_READ),
            Map.entry("GET /api/v2/support-bundles/upload-destinations", ActionRegistry.SUPPORT_BUNDLE_READ),
            // Script Execution slice 1 & 2 (SCRIPT_EXECUTION_CONTRACT.md section 3.6, PO decision 2026-11-18).
            Map.entry("GET /api/v2/scripts", ActionRegistry.SCRIPT_READ),
            Map.entry("GET /api/v2/scripts/schedule-preview", ActionRegistry.SCRIPT_WRITE),
            Map.entry("GET /api/v2/scripts/settings", ActionRegistry.SCRIPT_READ),
            Map.entry("PUT /api/v2/scripts/settings", ActionRegistry.SCRIPT_WRITE),
            Map.entry("GET /api/v2/scripts/*", ActionRegistry.SCRIPT_READ),
            Map.entry("POST /api/v2/scripts", ActionRegistry.SCRIPT_WRITE),
            Map.entry("POST /api/v2/scripts/*/versions", ActionRegistry.SCRIPT_WRITE),
            Map.entry("PATCH /api/v2/scripts/*", ActionRegistry.SCRIPT_WRITE),
            Map.entry("POST /api/v2/scripts/*/enable", ActionRegistry.SCRIPT_WRITE),
            Map.entry("POST /api/v2/scripts/*/disable", ActionRegistry.SCRIPT_WRITE),
            Map.entry("POST /api/v2/scripts/*/run", ActionRegistry.SCRIPT_RUN),
            Map.entry("GET /api/v2/scripts/*/runs", ActionRegistry.SCRIPT_READ),
            Map.entry("GET /api/v2/scripts/runs/*", ActionRegistry.SCRIPT_READ),
            Map.entry("GET /api/v2/scripts/runs/*/output", ActionRegistry.SCRIPT_OUTPUT_READ));

    private OperationsRoutes() {
    }
}
