package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The reporting module's part of the route-to-action map: the Reports routes (a shell surface; templates are filtered to the caller's domain reads) and the access path report. Module structure step 2
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 9 row 2) split it out of the tools module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-reporting.golden.txt}.
 */
public final class ReportingRoutes {

    public static final String MODULE = "reporting";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Reports R1 (REPORTS_R1_CONTRACT.md): catalogue, preview and history read; generate and download.
            Map.entry("GET /api/v2/reports/catalogue", ActionRegistry.REPORT_READ),
            Map.entry("POST /api/v2/reports/preview", ActionRegistry.REPORT_READ),
            Map.entry("GET /api/v2/reports/runs", ActionRegistry.REPORT_READ),
            Map.entry("GET /api/v2/reports/runs/*", ActionRegistry.REPORT_READ),
            Map.entry("POST /api/v2/reports/runs", ActionRegistry.REPORT_GENERATE),
            Map.entry("GET /api/v2/reports/runs/*/download", ActionRegistry.REPORT_GENERATE),
            // The retention days of generated report files (A3, amendment 2026-12-05): read like the catalogue, write security_admin.
            Map.entry("GET /api/v2/reports/settings", ActionRegistry.REPORT_READ),
            Map.entry("PUT /api/v2/reports/settings", ActionRegistry.REPORT_SETTINGS_WRITE),
            // Tufin rule queries (PO 2026-12-23): ready-made queries over firewall rules.
            Map.entry("GET /api/v2/access-path-reports/rule-queries", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("POST /api/v2/access-path-reports/rule-queries", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("GET /api/v2/access-path-reports/rule-queries/*", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("GET /api/v2/access-path-reports/rule-queries/*/rows", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("POST /api/v2/access-path-reports/rule-queries/*/cancel", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("POST /api/v2/access-path-reports/rule-queries/saved", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("PUT /api/v2/access-path-reports/rule-queries/saved/*", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("POST /api/v2/access-path-reports/rule-queries/saved/*/retire", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            // Access path report (PO 2026-12-23): saved queries, their runs and results; the Tufin connection.
            Map.entry("GET /api/v2/access-path-reports", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("POST /api/v2/access-path-reports", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("PUT /api/v2/access-path-reports/queries/*", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("POST /api/v2/access-path-reports/queries/*/retire", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("POST /api/v2/access-path-reports/queries/*/runs", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            Map.entry("GET /api/v2/access-path-reports/queries/*/runs", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("GET /api/v2/access-path-reports/runs/*", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("GET /api/v2/access-path-reports/runs/*/pairs", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("POST /api/v2/access-path-reports/runs/*/cancel", ActionRegistry.ACCESS_PATH_REPORT_RUN),
            // Path check: a finished Tufin run compared with the paths Overwatch finds for the same pairs.
            Map.entry("GET /api/v2/access-path-reports/comparisons", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("GET /api/v2/access-path-reports/comparisons/*", ActionRegistry.ACCESS_PATH_REPORT_READ),
            Map.entry("POST /api/v2/access-path-reports/runs/*/comparisons", ActionRegistry.ACCESS_PATH_COMPARISON_RUN),
            Map.entry("GET /api/v2/access-path-reports/settings", ActionRegistry.ACCESS_PATH_SETTINGS),
            Map.entry("PUT /api/v2/access-path-reports/settings", ActionRegistry.ACCESS_PATH_SETTINGS),
            Map.entry("POST /api/v2/access-path-reports/settings/certificate", ActionRegistry.ACCESS_PATH_SETTINGS),
            Map.entry("POST /api/v2/access-path-reports/settings/test", ActionRegistry.ACCESS_PATH_SETTINGS_TEST));

    private ReportingRoutes() {
    }
}
