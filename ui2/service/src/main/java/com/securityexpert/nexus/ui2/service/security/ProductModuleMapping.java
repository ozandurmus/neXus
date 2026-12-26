package com.securityexpert.nexus.ui2.service.security;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.platform.RouteKind;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Every route key of {@link ModuleRoutes#ACTION_ID_BY_ROUTE} placed in exactly one {@link ProductModuleId} with one
 * {@link RouteKind} (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.1, Council S1).
 *
 * <p>The placement is derived, never listed per route: the route key names its code module through
 * {@link ModuleRoutes#BY_MODULE} (ui2/MODULE_MAP.yaml), the code module names its product module through the one partition
 * below, and the kind follows from the product module ({@code shell} is {@link RouteKind#SHELL}) and from the closed
 * capability-probe allowlist. A role's entitlement to a module is then derived from the route's action in
 * {@link ActionRegistry} ({@link ModuleEntitlements}); there is no {@code role -> module} list anywhere.</p>
 *
 * <p>A code module that has no entry in the partition fails class initialization, so a new route class cannot ship
 * unplaced ({@code ModuleEntitlementDerivationTest} holds the partition against ui2/MODULE_MAP.yaml too).</p>
 */
public final class ProductModuleMapping {

    /** Where one route sits: its product module and how it counts toward entitlement. */
    public record Placement(ProductModuleId module, RouteKind kind) {
    }

    /**
     * Code module (ui2/MODULE_MAP.yaml) to product module. Inventory spans devices, configuration and compliance; operations
     * spans the operations, packet-analysis (tools) and sanitizer code; reporting and platform-shared are the shell.
     * {@code change} is still reserved: it owns only the rule list resolver and the rule change job records
     * (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md part S0), entitles nobody ({@link ModuleEntitlements}) and writes nothing to
     * a device or manager.
     */
    public static final Map<String, ProductModuleId> PRODUCT_MODULE_BY_CODE_MODULE = Map.ofEntries(
            Map.entry("devices", ProductModuleId.INVENTORY),
            Map.entry("configuration", ProductModuleId.INVENTORY),
            Map.entry("compliance", ProductModuleId.INVENTORY),
            Map.entry("policy", ProductModuleId.POLICY),
            Map.entry("backup", ProductModuleId.RECOVERY),
            Map.entry("operations", ProductModuleId.OPERATIONS),
            Map.entry("tools", ProductModuleId.OPERATIONS),
            Map.entry("sanitizer", ProductModuleId.OPERATIONS),
            Map.entry("change", ProductModuleId.CHANGE),
            Map.entry("reporting", ProductModuleId.SHELL),
            Map.entry("platform-shared", ProductModuleId.SHELL));

    /**
     * The closed, test-allowlisted set of zero-entity capability probes (section 4.1 rule 1). A second probe needs an entry
     * here and a test proving zero entity rows reach an unentitled role.
     */
    public static final Set<String> CAPABILITY_PROBE_ROUTES = Set.of("GET /api/v2/sanitize/jobs");

    /** Route key ({@code "METHOD /path"}, wildcards as written in the route maps) to its placement. */
    public static final Map<String, Placement> PLACEMENT_BY_ROUTE = derive();

    private ProductModuleMapping() {
    }

    private static Map<String, Placement> derive() {
        Map<String, Placement> out = new LinkedHashMap<>();
        for (var codeModule : ModuleRoutes.BY_MODULE.entrySet()) {
            ProductModuleId module = PRODUCT_MODULE_BY_CODE_MODULE.get(codeModule.getKey());
            if (module == null) {
                throw new IllegalStateException("code module " + codeModule.getKey() + " has no product module");
            }
            for (String route : codeModule.getValue().keySet()) {
                RouteKind kind = module == ProductModuleId.SHELL ? RouteKind.SHELL
                        : CAPABILITY_PROBE_ROUTES.contains(route) ? RouteKind.CAPABILITY_PROBE : RouteKind.DOMAIN;
                out.put(route, new Placement(module, kind));
            }
        }
        for (String probe : CAPABILITY_PROBE_ROUTES) {
            if (!out.containsKey(probe)) {
                throw new IllegalStateException("capability probe " + probe + " is not a mapped route");
            }
        }
        return Collections.unmodifiableMap(out);
    }

    /** The placement of a route key, or {@code null} when the key is not a mapped route. */
    public static Placement placementOf(String routeKey) {
        return routeKey == null ? null : PLACEMENT_BY_ROUTE.get(routeKey);
    }
}
