package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The platform module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): every route no other module declares a prefix for (sessions, roles, identities, settings, jobs, system, search, audit, project plan).
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-platform-shared.golden.txt}.
 */
public final class PlatformRoutes {

    public static final String MODULE = "platform-shared";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            Map.entry("GET /api/v2/job-window", ActionRegistry.DEVICE_READ),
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
            Map.entry("GET /api/v2/system/pods", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("GET /api/v2/overview", ActionRegistry.SYSTEM_STATUS_READ),
            Map.entry("GET /api/v2/estate/as-of", ActionRegistry.DEVICE_READ),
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
            Map.entry("GET /api/v2/jobs/*/transcript/health", ActionRegistry.JOB_LOG_READ),
            // 13G: one resource, body-only (no path variable), matching
            // /role-bindings/revoke's own shape.
            Map.entry("POST /local-identities", ActionRegistry.LOCAL_IDENTITY_CREATE),
            Map.entry("GET /local-identities", ActionRegistry.LOCAL_IDENTITY_LIST),
            Map.entry("POST /local-identities/set-password", ActionRegistry.LOCAL_IDENTITY_SET_PASSWORD),
            Map.entry("POST /local-identities/disable", ActionRegistry.LOCAL_IDENTITY_DISABLE),
            Map.entry("POST /local-identities/enable", ActionRegistry.LOCAL_IDENTITY_ENABLE),
            Map.entry("GET /project-plan", ActionRegistry.PROJECT_PLAN_READ));

    private PlatformRoutes() {
    }
}
