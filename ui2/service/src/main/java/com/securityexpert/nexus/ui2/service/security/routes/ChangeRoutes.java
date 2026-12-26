package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The change module's part of the route-to-action map: "Rule changes" (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md). The routes
 * read stored policies and keep job records; no route here writes to a manager or a device.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-change.golden.txt}.
 */
public final class ChangeRoutes {

    public static final String MODULE = "change";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            // Section 3: the pasted rule list and its policy. A POST for the size of the list only; it writes nothing.
            Map.entry("POST /api/v2/change/rule-lists/resolve", ActionRegistry.CHANGE_RULE_LIST_RESOLVE),
            // The job records up to the check (RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md): our own tables only.
            Map.entry("GET /api/v2/change/rule-jobs", ActionRegistry.CHANGE_RULE_JOB_READ),
            Map.entry("GET /api/v2/change/rule-jobs/*", ActionRegistry.CHANGE_RULE_JOB_READ),
            Map.entry("POST /api/v2/change/rule-jobs", ActionRegistry.CHANGE_RULE_JOB_WRITE),
            Map.entry("PUT /api/v2/change/rule-jobs/*", ActionRegistry.CHANGE_RULE_JOB_WRITE),
            Map.entry("POST /api/v2/change/rule-jobs/*/ticks", ActionRegistry.CHANGE_RULE_JOB_WRITE),
            Map.entry("POST /api/v2/change/rule-jobs/*/cancel", ActionRegistry.CHANGE_RULE_JOB_WRITE),
            Map.entry("GET /api/v2/change/rule-jobs/*/export.xlsx", ActionRegistry.CHANGE_RULE_JOB_EXPORT),
            // Approve, watch, decide and finish (contract sections 4 to 6): no route here contacts a manager.
            Map.entry("GET /api/v2/change/rule-jobs/*/approval", ActionRegistry.CHANGE_RULE_JOB_READ),
            Map.entry("GET /api/v2/change/rule-jobs/*/run", ActionRegistry.CHANGE_RULE_JOB_READ),
            Map.entry("POST /api/v2/change/rule-jobs/*/follow-ups", ActionRegistry.CHANGE_RULE_JOB_WRITE),
            Map.entry("POST /api/v2/change/rule-jobs/*/approve", ActionRegistry.CHANGE_RULE_JOB_APPROVE),
            Map.entry("POST /api/v2/change/rule-jobs/*/decisions", ActionRegistry.CHANGE_RULE_JOB_APPROVE),
            Map.entry("GET /api/v2/change/rule-jobs/*/copies", ActionRegistry.CHANGE_RULE_JOB_APPROVE),
            Map.entry("GET /api/v2/change/rule-jobs/*/copy", ActionRegistry.CHANGE_RULE_JOB_APPROVE));

    private ChangeRoutes() {
    }
}
