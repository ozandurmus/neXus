package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The platform module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): every route no other module declares a prefix for (sessions, roles, identities, settings, jobs, system, search, audit, project plan, target summary), plus, since module structure step 2, the Administration routes of the device registry and of collection and intake.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-platform-shared.golden.txt}.
 */
public final class PlatformRoutes {

    public static final String MODULE = "platform-shared";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            Map.entry("GET /api/v2/job-window", ActionRegistry.ESTATE_SHELL_READ),
            // Labels for firewalls and policies (PO 2026-12-23): shared by the device and policy lists.
            Map.entry("GET /api/v2/labels", ActionRegistry.LABEL_READ),
            Map.entry("GET /api/v2/labels/assignments", ActionRegistry.LABEL_READ),
            Map.entry("GET /api/v2/labels/targets", ActionRegistry.LABEL_READ),
            Map.entry("POST /api/v2/labels/suggest", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/decisions", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/groups", ActionRegistry.LABEL_WRITE),
            Map.entry("PUT /api/v2/labels/groups/*", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/groups/*/retire", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/groups/*/restore", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/group-order", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/groups/*/items", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/groups/*/item-order", ActionRegistry.LABEL_WRITE),
            Map.entry("PUT /api/v2/labels/items/*", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/items/*/retire", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/labels/items/*/restore", ActionRegistry.LABEL_WRITE),
            // The IPAM network list (PO 2026-12-23): read and changed with the label rights.
            Map.entry("POST /api/v2/ipam/imports/preview", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/ipam/imports/commit", ActionRegistry.LABEL_WRITE),
            Map.entry("GET /api/v2/ipam/networks", ActionRegistry.LABEL_READ),
            Map.entry("POST /api/v2/ipam/networks/assign", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/ipam/networks/labels", ActionRegistry.LABEL_WRITE),
            Map.entry("GET /api/v2/ipam/label-mapping", ActionRegistry.LABEL_READ),
            Map.entry("PUT /api/v2/ipam/label-mapping", ActionRegistry.LABEL_WRITE),
            // The data center network table and its VRF to firewall mapping (PO 2026-12-24): the same rights.
            Map.entry("POST /api/v2/ipam/dc-networks/preview", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /api/v2/ipam/dc-networks/commit", ActionRegistry.LABEL_WRITE),
            Map.entry("GET /api/v2/ipam/dc-networks", ActionRegistry.LABEL_READ),
            Map.entry("GET /api/v2/ipam/dc-networks/lookup", ActionRegistry.LABEL_READ),
            Map.entry("GET /api/v2/ipam/vrf-mapping", ActionRegistry.LABEL_READ),
            Map.entry("PUT /api/v2/ipam/vrf-mapping", ActionRegistry.LABEL_WRITE),
            Map.entry("POST /role-bindings/selections", ActionRegistry.ROLE_BINDING_CREATE),
            Map.entry("GET /role-bindings", ActionRegistry.ROLE_BINDING_CREATE),
            Map.entry("POST /role-bindings", ActionRegistry.ROLE_BINDING_CREATE),
            Map.entry("POST /role-bindings/revoke", ActionRegistry.ROLE_BINDING_REVOKE),
            Map.entry("GET /sessions", ActionRegistry.SESSION_REVOKE),
            Map.entry("POST /sessions/revoke", ActionRegistry.SESSION_REVOKE),
            // Local-account password policy (off by default); security_admin only.
            Map.entry("GET /api/v2/config/local-password-policy", ActionRegistry.LOCAL_PASSWORD_POLICY_READ),
            Map.entry("PUT /api/v2/config/local-password-policy", ActionRegistry.LOCAL_PASSWORD_POLICY_WRITE),
            // Local-account scope (ALL_LOCAL default, BREAK_GLASS_ONLY optional); security_admin only.
            Map.entry("GET /api/v2/config/local-auth-mode", ActionRegistry.LOCAL_AUTH_MODE_READ),
            Map.entry("PUT /api/v2/config/local-auth-mode", ActionRegistry.LOCAL_AUTH_MODE_WRITE),
            // V203: the per-family scheduled-job switches (Administration > Platform > Scheduled jobs).
            Map.entry("GET /api/v2/config/scheduled-jobs", ActionRegistry.SCHEDULED_JOBS_READ),
            Map.entry("PUT /api/v2/config/scheduled-jobs/*", ActionRegistry.SCHEDULED_JOBS_SET),
            Map.entry("GET /notifications", ActionRegistry.NOTIFICATIONS_READ),
            Map.entry("POST /notifications/read", ActionRegistry.NOTIFICATIONS_MARK_READ),
            Map.entry("GET /roles", ActionRegistry.RBAC_ROLE_READ),
            Map.entry("POST /roles", ActionRegistry.RBAC_ROLE_WRITE),
            Map.entry("PUT /roles/*", ActionRegistry.RBAC_ROLE_WRITE),
            Map.entry("DELETE /roles/*", ActionRegistry.RBAC_ROLE_WRITE),
            Map.entry("GET /api/v2/config/ldap", ActionRegistry.LDAP_CONFIG_READ),
            Map.entry("PUT /api/v2/config/ldap", ActionRegistry.LDAP_CONFIG_WRITE),
            Map.entry("POST /api/v2/config/ldap/test", ActionRegistry.LDAP_CONFIG_WRITE),
            Map.entry("GET /api/v2/config/saml", ActionRegistry.SAML_CONFIG_READ),
            Map.entry("PUT /api/v2/config/saml", ActionRegistry.SAML_CONFIG_WRITE),
            Map.entry("GET /api/v2/config/notifications", ActionRegistry.NOTIFICATION_CONFIG_READ),
            Map.entry("PUT /api/v2/config/notifications", ActionRegistry.NOTIFICATION_CONFIG_WRITE),
            Map.entry("POST /api/v2/config/notifications/test-syslog", ActionRegistry.NOTIFICATION_CONFIG_WRITE),
            Map.entry("POST /api/v2/config/notifications/test-mail", ActionRegistry.NOTIFICATION_CONFIG_WRITE),
            // The Splunk connection (PO 2026-12-27): the settings card and its connection test.
            Map.entry("GET /api/v2/config/splunk", ActionRegistry.SPLUNK_SETTINGS),
            Map.entry("PUT /api/v2/config/splunk", ActionRegistry.SPLUNK_SETTINGS),
            Map.entry("POST /api/v2/config/splunk/certificate", ActionRegistry.SPLUNK_SETTINGS),
            Map.entry("POST /api/v2/config/splunk/test", ActionRegistry.SPLUNK_SETTINGS_TEST),
            // The free Splunk search of Reports (PO 2026-12-27).
            Map.entry("GET /api/v2/splunk-search", ActionRegistry.SPLUNK_SEARCH),
            Map.entry("POST /api/v2/splunk-search", ActionRegistry.SPLUNK_SEARCH),
            Map.entry("GET /api/v2/splunk-search/*", ActionRegistry.SPLUNK_SEARCH),
            Map.entry("POST /api/v2/splunk-search/*/cancel", ActionRegistry.SPLUNK_SEARCH),
            Map.entry("GET /api/v2/splunk-search/*/results.csv", ActionRegistry.SPLUNK_SEARCH),
            // Read-only API accounts, their keys and the record of their requests (contract 2026-12-30): administration only.
            Map.entry("GET /api/v2/api-accounts", ActionRegistry.API_ACCOUNT_READ),
            Map.entry("GET /api/v2/api-account-usage", ActionRegistry.AUDIT_LOG_READ),
            Map.entry("POST /api/v2/api-accounts", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("PUT /api/v2/api-accounts/*", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("POST /api/v2/api-accounts/*/switch", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("POST /api/v2/api-accounts/*/keys", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("POST /api/v2/api-account-keys/*/revoke", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("POST /api/v2/api-accounts/*/revoke", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("PUT /api/v2/api-access", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("POST /api/v2/api-access/revoke-all", ActionRegistry.API_ACCOUNT_WRITE),
            Map.entry("GET /api/v2/system/pods", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("GET /api/v2/overview", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("GET /api/v2/overview/attention-settings", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("PUT /api/v2/overview/attention-settings", ActionRegistry.OVERVIEW_ATTENTION_SETTINGS_WRITE),
            Map.entry("GET /api/v2/estate/as-of", ActionRegistry.ESTATE_SHELL_READ),
            Map.entry("GET /api/v2/search", ActionRegistry.GLOBAL_SEARCH_READ),
            Map.entry("GET /api/v2/system/storage", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("GET /api/v2/security/scan-summary/latest", ActionRegistry.SECURITY_SCAN_SUMMARY_READ),
            Map.entry("GET /audit-logs", ActionRegistry.AUDIT_LOG_READ),
            Map.entry("POST /api/v2/jobs/*/cancel", ActionRegistry.JOB_CANCEL),
            Map.entry("POST /api/v2/jobs/*/reconcile", ActionRegistry.JOB_RECONCILE),
            Map.entry("GET /api/v2/jobs", ActionRegistry.JOB_LOG_READ),
            Map.entry("GET /api/v2/jobs/facets", ActionRegistry.JOB_LOG_READ),
            Map.entry("GET /api/v2/jobs/stats", ActionRegistry.JOB_LOG_READ),
            Map.entry("GET /api/v2/jobs/export.csv", ActionRegistry.JOB_LOG_READ),
            Map.entry("GET /jobs/*/transcript", ActionRegistry.JOB_TRANSCRIPT_READ),
            Map.entry("GET /api/v2/jobs/*/live", ActionRegistry.JOB_LIVE_READ),
            Map.entry("GET /api/v2/jobs/*/transcript/health", ActionRegistry.JOB_LOG_READ),
            // 13G: one resource, body-only (no path variable), matching
            // /role-bindings/revoke's own shape.
            Map.entry("POST /local-identities", ActionRegistry.LOCAL_IDENTITY_CREATE),
            Map.entry("GET /local-identities", ActionRegistry.LOCAL_IDENTITY_LIST),
            Map.entry("POST /local-identities/set-password", ActionRegistry.LOCAL_IDENTITY_SET_PASSWORD),
            Map.entry("POST /local-identities/disable", ActionRegistry.LOCAL_IDENTITY_DISABLE),
            Map.entry("POST /local-identities/enable", ActionRegistry.LOCAL_IDENTITY_ENABLE),
            Map.entry("GET /project-plan", ActionRegistry.PROJECT_PLAN_READ),
            // Module structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 1): the narrow target-picker projection
            // for every role entitled to inventory, operations or recovery; masked for aiview.
            Map.entry("GET /api/v2/targets/summary", ActionRegistry.TARGET_SUMMARY_READ),
            // Module structure step 2 (contract sections 4.3 item 6 and 4.5 item 3): Administration > Fleet setup > Collection and
            // intake -- the event-trigger, log-detection, system-log and SNMP settings routes, moved from the operations module.
            // Operations > Event trigger (POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md section 7): the read-only status of the
            // policy-change event trigger (kill switch, pipeline liveness, per-unit state); the existing read action, aiview masked.
            Map.entry("GET /api/v2/event-trigger/status", ActionRegistry.SYSTEM_LOG_READ),
            // The 14-day pilot measurement of the receiver's hourly counts (same read action; aiview masked).
            Map.entry("GET /api/v2/event-trigger/pilot-measurement", ActionRegistry.SYSTEM_LOG_READ),
            // How long the hourly receiver counters are kept (PO rule 2026-12-02 01:00): the read is the status route's read action (aiview masked); the write is security_admin only.
            Map.entry("GET /api/v2/event-trigger/counter-retention", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/counter-retention", ActionRegistry.EVENT_TRIGGER_COUNTER_RETENTION_SET),
            // After how many silent days the status shows its informational notice (PO record 2026-11-26 Q4): the read is the status route's read action (aiview masked); the write is security_admin only.
            Map.entry("GET /api/v2/event-trigger/silence-days", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/silence-days", ActionRegistry.EVENT_TRIGGER_SILENCE_SET),
            // Event trigger writes (PO 2026-12-02 sections 2 and 2.1): the receiver's transport and port, the enrolled sources and the
            // kill switch; security_admin only, audited, never aiview and never a machine session.
            Map.entry("PUT /api/v2/event-trigger/receiver", ActionRegistry.EVENT_TRIGGER_RECEIVER_SET),
            Map.entry("POST /api/v2/event-trigger/sources", ActionRegistry.EVENT_TRIGGER_SOURCE_ADD),
            Map.entry("POST /api/v2/event-trigger/sources/*/remove", ActionRegistry.EVENT_TRIGGER_SOURCE_REMOVE),
            // The binding of an enrolled source (which manager its events re-read): the enrollment's own action.
            Map.entry("POST /api/v2/event-trigger/sources/*/binding", ActionRegistry.EVENT_TRIGGER_SOURCE_ADD),
            Map.entry("PUT /api/v2/event-trigger/kill-switch", ActionRegistry.EVENT_TRIGGER_KILL_SWITCH_SET),
            // How long the durable syslog events and idle scopes are kept (PO rule 2026-12-02): the read is the status route's action
            // (aiview masked); the write is security_admin only, audited, never aiview.
            Map.entry("GET /api/v2/event-trigger/event-retention", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/event-retention", ActionRegistry.EVENT_TRIGGER_RETENTION_SET),
            // The receiver's rate caps (PO 2026-12-02 section 2 control 4): the read is the status route's read action (aiview masked);
            // the write only tightens, is security_admin only and audited.
            Map.entry("GET /api/v2/event-trigger/receiver-limits", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/receiver-limits", ActionRegistry.EVENT_TRIGGER_RECEIVER_LIMITS_SET),
            // The timing of event-triggered collection (PO rule 2026-12-02 01:00): the read is the status route's read action (aiview
            // masked); the write only makes a value stricter, is security_admin only and audited.
            Map.entry("GET /api/v2/event-trigger/timing", ActionRegistry.SYSTEM_LOG_READ),
            Map.entry("PUT /api/v2/event-trigger/timing", ActionRegistry.EVENT_TRIGGER_TIMING_SET),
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
            // Module structure step 2 (contract section 4.3 item 6): Administration > Device registry -- registration, removal,
            // credentials, SSH trust and discovery, moved from the devices module.
            Map.entry("POST /devices/add-single", ActionRegistry.DEVICE_REGISTER),
            // PO 2026-12-16: batch registration with a declared name (V401), security_admin only, no device contact for cisco_nxos.
            Map.entry("POST /devices/add-batch", ActionRegistry.DEVICE_REGISTER_BATCH),
            Map.entry("POST /devices/*/delete", ActionRegistry.DEVICE_DELETE),
            // PO, 2026-09-24: a device's login credential can be changed after it is added.
            Map.entry("PUT /devices/*/credential", ActionRegistry.DEVICE_REGISTER),
            // V462: rule change switches, write permissions and accepted manager certificates.
            Map.entry("GET /api/v2/rule-change-settings", ActionRegistry.RULE_CHANGE_SETTINGS_READ),
            Map.entry("GET /api/v2/rule-change-settings/managers/*/accounts", ActionRegistry.RULE_CHANGE_SETTINGS_READ),
            // V470: the policy editing formats; the write is the security administrator's, as the other settings writes.
            Map.entry("GET /api/v2/rule-change-settings/policy-editing-formats", ActionRegistry.RULE_CHANGE_SETTINGS_READ),
            Map.entry("POST /api/v2/rule-change-settings/policy-editing-formats/examples",
                    ActionRegistry.RULE_CHANGE_SETTINGS_READ),
            Map.entry("PUT /api/v2/rule-change-settings/policy-editing-formats",
                    ActionRegistry.RULE_CHANGE_PERMISSION_WRITE),
            // Protected sites of rule change jobs: read and written by the same roles as the settings around them.
            Map.entry("GET /api/v2/rule-change-settings/protected-sites", ActionRegistry.RULE_CHANGE_SETTINGS_READ),
            Map.entry("PUT /api/v2/rule-change-settings/protected-sites",
                    ActionRegistry.RULE_CHANGE_PERMISSION_WRITE),
            Map.entry("PUT /api/v2/rule-change-settings/vendors/*/on", ActionRegistry.RULE_CHANGE_SWITCH_ON),
            Map.entry("PUT /api/v2/rule-change-settings/vendors/*/off", ActionRegistry.RULE_CHANGE_SWITCH_OFF),
            Map.entry("PUT /api/v2/rule-change-settings/managers/*/target-permission",
                    ActionRegistry.RULE_CHANGE_PERMISSION_WRITE),
            Map.entry("PUT /api/v2/rule-change-settings/managers/*/account-permission",
                    ActionRegistry.RULE_CHANGE_PERMISSION_WRITE),
            Map.entry("PUT /api/v2/rule-change-settings/managers/*/daily-rule-limit",
                    ActionRegistry.RULE_CHANGE_PERMISSION_WRITE),
            Map.entry("POST /api/v2/rule-change-settings/managers/*/certificate/accept",
                    ActionRegistry.RULE_CHANGE_CERTIFICATE_ACCEPT),
            Map.entry("GET /api/v2/ssh-trust", ActionRegistry.SSH_TRUST_READ),
            Map.entry("PUT /api/v2/ssh-trust/mode", ActionRegistry.SSH_TRUST_MANAGE),
            Map.entry("POST /api/v2/ssh-trust/observations/*/accept", ActionRegistry.SSH_TRUST_MANAGE),
            Map.entry("POST /api/v2/ssh-trust/observations/*/reject", ActionRegistry.SSH_TRUST_MANAGE),
            // 2026-09-14 CS-1..CS-5: one resource, body-only (no path
            // variable), matching /local-identities' own shape.
            Map.entry("POST /credentials", ActionRegistry.CREDENTIAL_CREATE),
            Map.entry("GET /credentials", ActionRegistry.CREDENTIAL_LIST),
            Map.entry("POST /credentials/replace-secret", ActionRegistry.CREDENTIAL_REPLACE_SECRET),
            Map.entry("POST /credentials/delete", ActionRegistry.CREDENTIAL_DELETE),
            // 14F section 3: body-only start (no path variable, matching
            // /devices/add-single's own shape), a single-segment wildcard
            // read, and a two-segment-deep wildcard import (the run id is
            // not the route's last segment, matching /devices/*/inventory/
            // collect's own wildcard shape above).
            Map.entry("POST /discovery/ssh-trust/enroll", ActionRegistry.DISCOVERY_SSH_TRUST_ENROLL),
            Map.entry("POST /discovery/ssh-trust/re-enroll", ActionRegistry.DISCOVERY_SSH_TRUST_RE_ENROLL),
            Map.entry("POST /discovery/pan-trust/enroll", ActionRegistry.DISCOVERY_PAN_TRUST_ENROLL),
            Map.entry("POST /discovery/pan-trust/re-enroll", ActionRegistry.DISCOVERY_PAN_TRUST_RE_ENROLL),
            Map.entry("POST /discovery/runs", ActionRegistry.DISCOVERY_RUN_START),
            Map.entry("GET /discovery/runs/*", ActionRegistry.DISCOVERY_RUN_READ),
            Map.entry("POST /discovery/runs/*/import", ActionRegistry.DISCOVERY_RUN_IMPORT),
            // Module structure step 2: the two enrollment secret-reference routes (device registry), moved from the backup module.
            // V64: a device's second secret (a credential-store reference, never a value)
            // One wildcard per route: the interceptor matches a single "*" segment (V64 shipped "secrets/*" and every call was refused).
            Map.entry("POST /devices/*/secrets/export_passphrase", ActionRegistry.DEVICE_REGISTER),
            Map.entry("POST /devices/*/secrets/backup_receiver", ActionRegistry.DEVICE_REGISTER));

    private PlatformRoutes() {
    }
}
