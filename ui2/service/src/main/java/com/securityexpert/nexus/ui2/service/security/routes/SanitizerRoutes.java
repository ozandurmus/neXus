package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The sanitizer module's part of the route-to-action map: the Data Sanitizer routes (an Operations forensic tool). Module structure step 2
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 9 row 2) split it out of the tools module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-sanitizer.golden.txt}.
 */
public final class SanitizerRoutes {

    public static final String MODULE = "sanitizer";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Data Sanitizer (DATA_SANITIZER_CONTRACT.md §3.1). One id segment per route (single wildcard).
            Map.entry("POST /api/v2/sanitize", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("GET /api/v2/sanitize/jobs", ActionRegistry.DATA_SANITIZE_INFO),
            Map.entry("GET /api/v2/sanitize/jobs/*", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("GET /api/v2/sanitize/jobs/*/download", ActionRegistry.DATA_SANITIZE_RUN),
            Map.entry("POST /api/v2/sanitize/revert", ActionRegistry.DATA_SANITIZE_REVERT),
            Map.entry("GET /api/v2/sanitize/reverts/*", ActionRegistry.DATA_SANITIZE_REVERT),
            Map.entry("GET /api/v2/sanitize/reverts/*/download", ActionRegistry.DATA_SANITIZE_REVERT));

    private SanitizerRoutes() {
    }
}
