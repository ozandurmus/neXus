package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The compliance module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-compliance.golden.txt}.
 */
public final class ComplianceRoutes {

    public static final String MODULE = "compliance";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            Map.entry("GET /compliance", ActionRegistry.COMPLIANCE_READ),
            Map.entry("GET /compliance/overview", ActionRegistry.COMPLIANCE_READ),
            Map.entry("GET /compliance/controls", ActionRegistry.COMPLIANCE_READ),
            Map.entry("GET /api/v2/compliance/controls/*", ActionRegistry.COMPLIANCE_READ),
            Map.entry("GET /api/v2/compliance/firewalls", ActionRegistry.COMPLIANCE_READ),
            Map.entry("GET /devices/*/compliance", ActionRegistry.COMPLIANCE_READ),
            Map.entry("POST /compliance/evaluate", ActionRegistry.COMPLIANCE_EVALUATE));

    private ComplianceRoutes() {
    }
}
