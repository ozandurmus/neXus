package com.securityexpert.nexus.ui2.service.security;

import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * The business modules a session is entitled to (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.1, Council S1: no third
 * role list). Derived mechanically from the route-and-action authority: a role is entitled to business module {@code M}
 * when it passes the action of at least one domain route of {@code M}; the shell surfaces (search, jobs, reports) use
 * this to drop the results of modules the caller is not entitled to (section 4.5).
 *
 * <p>Module structure step 2 groups the code modules of {@code ui2/MODULE_MAP.yaml} into the business modules of section
 * 1.1 ({@link #BUSINESS_MODULE_BY_CODE_MODULE}); step 3 replaces that grouping with {@code ProductModuleMapping}. The
 * one capability probe ({@code GET /api/v2/sanitize/jobs}, section 4.1 rule 1) never grants a module.</p>
 */
public final class ModuleEntitlements {

    public static final String INVENTORY = "inventory";
    public static final String POLICY = "policy";
    public static final String OPERATIONS = "operations";
    public static final String RECOVERY = "recovery";

    /** The four active business modules, in contract order. */
    public static final List<String> BUSINESS_MODULES = List.of(INVENTORY, POLICY, OPERATIONS, RECOVERY);

    /** Code module (MODULE_MAP.yaml) to business module; reporting and platform-shared are shell, so absent. */
    public static final Map<String, String> BUSINESS_MODULE_BY_CODE_MODULE = Map.of(
            "devices", INVENTORY,
            "configuration", INVENTORY,
            "compliance", INVENTORY,
            "policy", POLICY,
            "backup", RECOVERY,
            "operations", OPERATIONS,
            "tools", OPERATIONS,
            "sanitizer", OPERATIONS);

    /** Zero-entity capability probes (section 4.1 rule 1): they never grant module membership. */
    public static final Set<String> CAPABILITY_PROBE_ROUTES = Set.of("GET /api/v2/sanitize/jobs");

    private final ActionRegistry registry;
    private final RbacEvaluator rbac;
    private final Clock clock;

    public ModuleEntitlements(ActionRegistry registry, RbacEvaluator rbac) {
        this(registry, rbac, Clock.systemUTC());
    }

    ModuleEntitlements(ActionRegistry registry, RbacEvaluator rbac, Clock clock) {
        this.registry = Objects.requireNonNull(registry, "registry");
        this.rbac = Objects.requireNonNull(rbac, "rbac");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The role tokens entitled to each business module: the union of the roles of its domain routes' actions. */
    public static Map<String, Set<String>> rolesByModule(ActionRegistry registry) {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        for (String module : BUSINESS_MODULES) out.put(module, new LinkedHashSet<>());
        for (var codeModule : ModuleRoutes.BY_MODULE.entrySet()) {
            String business = BUSINESS_MODULE_BY_CODE_MODULE.get(codeModule.getKey());
            if (business == null) continue;
            for (var route : codeModule.getValue().entrySet()) {
                if (CAPABILITY_PROBE_ROUTES.contains(route.getKey())) continue;
                var descriptor = registry.find(route.getValue())
                        .orElseThrow(() -> new IllegalStateException("route " + route.getKey() + " names no registered action"));
                if (descriptor.requiredRoleToken().isEmpty()) {
                    // Step 2 leaves no open action on a domain route; an open one would entitle everybody silently.
                    throw new IllegalStateException("domain route " + route.getKey() + " has an open action");
                }
                out.get(business).addAll(descriptor.requiredRoleTokens());
            }
        }
        Map<String, Set<String>> frozen = new LinkedHashMap<>();
        out.forEach((k, v) -> frozen.put(k, Set.copyOf(v)));
        return Collections.unmodifiableMap(frozen);
    }

    /** The business modules the actor is entitled to, in contract order; empty for a missing actor. */
    public Set<String> entitledModules(String actorFingerprint) {
        Set<String> out = new LinkedHashSet<>();
        if (actorFingerprint == null || actorFingerprint.isBlank()) return out;
        for (var module : rolesByModule(registry).entrySet()) {
            if (rbac.evaluateAny(actorFingerprint, module.getValue(), clock.instant()).outcome().proceeds()) {
                out.add(module.getKey());
            }
        }
        return out;
    }

    /** True when the actor is entitled to every business module (the unfiltered shell view). */
    public boolean entitledToAll(Set<String> entitled) {
        return entitled.containsAll(BUSINESS_MODULES);
    }
}
