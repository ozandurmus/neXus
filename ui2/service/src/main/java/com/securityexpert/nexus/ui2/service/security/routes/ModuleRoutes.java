package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The route-to-action map of the whole service, merged from one map per module
 * (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3). The modules and their route prefixes are declared in
 * ui2/MODULE_MAP.yaml; {@code ModuleRoutesTest} holds every route to its owning module there.
 *
 * <p>The merge refuses a route that two modules both declare, so a route has exactly one owner and exactly one action;
 * the lookup over the merged map ({@code RouteActionGate.actionIdFor}) is the same exact-then-one-wildcard lookup as
 * before the split. {@code RouteAuthorizationDecisionTableTest} proves the decisions did not change.</p>
 */
public final class ModuleRoutes {

    /** Each module's map, in the order of ui2/MODULE_MAP.yaml. */
    public static final Map<String, Map<String, String>> BY_MODULE = byModule();

    /** Every module's routes in one map; the gate's only route map. */
    public static final Map<String, String> ACTION_ID_BY_ROUTE = merge(BY_MODULE);

    private ModuleRoutes() {
    }

    private static Map<String, Map<String, String>> byModule() {
        var modules = new LinkedHashMap<String, Map<String, String>>();
        modules.put(PolicyRoutes.MODULE, PolicyRoutes.ACTION_ID_BY_ROUTE);
        modules.put(BackupRoutes.MODULE, BackupRoutes.ACTION_ID_BY_ROUTE);
        modules.put(DevicesRoutes.MODULE, DevicesRoutes.ACTION_ID_BY_ROUTE);
        modules.put(ConfigurationRoutes.MODULE, ConfigurationRoutes.ACTION_ID_BY_ROUTE);
        modules.put(ComplianceRoutes.MODULE, ComplianceRoutes.ACTION_ID_BY_ROUTE);
        modules.put(OperationsRoutes.MODULE, OperationsRoutes.ACTION_ID_BY_ROUTE);
        modules.put(ToolsRoutes.MODULE, ToolsRoutes.ACTION_ID_BY_ROUTE);
        modules.put(SanitizerRoutes.MODULE, SanitizerRoutes.ACTION_ID_BY_ROUTE);
        modules.put(ReportingRoutes.MODULE, ReportingRoutes.ACTION_ID_BY_ROUTE);
        modules.put(ChangeRoutes.MODULE, ChangeRoutes.ACTION_ID_BY_ROUTE);
        modules.put(PlatformRoutes.MODULE, PlatformRoutes.ACTION_ID_BY_ROUTE);
        return Collections.unmodifiableMap(modules);
    }

    /**
     * Merges the module maps into one immutable map.
     *
     * @throws IllegalStateException when two modules declare the same route; the message names the route and both modules
     */
    static Map<String, String> merge(Map<String, Map<String, String>> byModule) {
        var merged = new LinkedHashMap<String, String>();
        var ownerByRoute = new LinkedHashMap<String, String>();
        for (var module : byModule.entrySet()) {
            for (var route : module.getValue().entrySet()) {
                String earlier = ownerByRoute.putIfAbsent(route.getKey(), module.getKey());
                if (earlier != null) {
                    throw new IllegalStateException("route " + route.getKey() + " is declared by module " + earlier
                            + " and by module " + module.getKey());
                }
                merged.put(route.getKey(), route.getValue());
            }
        }
        return Map.copyOf(merged);
    }

    /** The module whose map declares this route key ({@code "METHOD /path"}, wildcards as written), or {@code null}. */
    public static String moduleOf(String routeKey) {
        for (var module : BY_MODULE.entrySet()) {
            if (module.getValue().containsKey(routeKey)) return module.getKey();
        }
        return null;
    }
}
