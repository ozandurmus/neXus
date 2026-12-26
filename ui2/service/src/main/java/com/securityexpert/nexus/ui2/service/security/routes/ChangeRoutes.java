package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The change module's part of the route-to-action map: "Rule changes" (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md). Part S0 only
 * reads stored policies; no route here writes to a manager or a device.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-change.golden.txt}.
 */
public final class ChangeRoutes {

    public static final String MODULE = "change";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Section 3: the pasted rule list and its policy. A POST for the size of the list only; it writes nothing.
            Map.entry("POST /api/v2/change/rule-lists/resolve", ActionRegistry.CHANGE_RULE_LIST_RESOLVE));

    private ChangeRoutes() {
    }
}
