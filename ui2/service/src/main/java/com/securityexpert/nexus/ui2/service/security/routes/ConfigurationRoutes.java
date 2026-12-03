package com.securityexpert.nexus.ui2.service.security.routes;

import java.util.Map;

import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * The configuration module's part of the route-to-action map (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): the route prefixes ui2/MODULE_MAP.yaml gives this module.
 * {@link ModuleRoutes} merges every module's map at startup and refuses a route two modules both declare;
 * {@code ModuleRoutesTest} checks each route against its owning module in ui2/MODULE_MAP.yaml. A new route of this module
 * is added here, and its decision rows land in {@code route-authorization-configuration.golden.txt}.
 */
public final class ConfigurationRoutes {

    public static final String MODULE = "configuration";

    public static final Map<String, String> ACTION_ID_BY_ROUTE = Map.ofEntries(
            Map.entry("GET /clusters/*/member-diff", ActionRegistry.DEVICE_READ),
            // NXS-LOCAL-0165 "Routes": same wildcard shapes as the inventory
            // routes above; /devices/*/configuration/text is a four-segment
            // route (GateChainInterceptor tries a single-segment wildcard at
            // every position, so the id at position 2 resolves the same way
            // /discovery/runs/*/import's own position-3 wildcard already does).
            Map.entry("GET /configuration", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/configuration", ActionRegistry.DEVICE_READ),
            Map.entry("GET /devices/*/configuration/text", ActionRegistry.DEVICE_CONFIGURATION_TEXT_READ),
            // ADM-01 (V287): the stored administrator accounts of one device and of the fleet; read permission as the
            // configuration list itself (device_read). Names are pseudonymised for the replay viewer in the controller.
            Map.entry("GET /devices/*/configuration/admin-accounts", ActionRegistry.DEVICE_READ),
            Map.entry("GET /configuration/admin-accounts", ActionRegistry.DEVICE_READ),
            Map.entry("POST /devices/*/configuration/collect", ActionRegistry.DEVICE_CONFIGURATION_COLLECT),
            Map.entry("POST /devices/configuration/collect-all", ActionRegistry.DEVICE_CONFIGURATION_COLLECT));

    private ConfigurationRoutes() {
    }
}
