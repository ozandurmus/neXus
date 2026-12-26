package com.securityexpert.nexus.ui2.service.security;

import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.platform.RouteKind;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * The business modules a session is entitled to (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.1, Council S1: no third
 * role list). Derived mechanically from the route-and-action authority: a role is entitled to business module {@code M}
 * when it passes the action of at least one {@link RouteKind#DOMAIN} route of {@code M}
 * ({@link ProductModuleMapping}); the shell surfaces (search, jobs, reports) use this to drop the results of modules the
 * caller is not entitled to (section 4.5). A capability probe ({@code GET /api/v2/sanitize/jobs}) and a shell route never
 * grant a module.
 *
 * <p>Module structure step 3: the same derivation is what {@link GateChain} uses to refuse a route of a module the caller
 * is not entitled to with {@code 403 MODULE_ACCESS_DENIED}, and what {@code GET /session/status} reports as
 * {@code entitled_modules}.</p>
 */
public final class ModuleEntitlements {

    public static final String INVENTORY = ProductModuleId.INVENTORY.wire();
    public static final String POLICY = ProductModuleId.POLICY.wire();
    public static final String OPERATIONS = ProductModuleId.OPERATIONS.wire();
    public static final String RECOVERY = ProductModuleId.RECOVERY.wire();

    /** The four active business modules, in contract order. */
    public static final List<String> BUSINESS_MODULES = ProductModuleId.activeBusinessModules().stream()
            .map(ProductModuleId::wire).toList();

    private final ActionRegistry registry;
    private final RbacEvaluator rbac;
    private final Clock clock;
    private volatile Map<ProductModuleId, Set<String>> rolesByModuleId;

    public ModuleEntitlements(ActionRegistry registry, RbacEvaluator rbac) {
        this(registry, rbac, Clock.systemUTC());
    }

    ModuleEntitlements(ActionRegistry registry, RbacEvaluator rbac, Clock clock) {
        this.registry = Objects.requireNonNull(registry, "registry");
        this.rbac = Objects.requireNonNull(rbac, "rbac");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * The role tokens entitled to each active business module: the union of the roles of the actions of its
     * {@link RouteKind#DOMAIN} routes. Shell and capability-probe routes do not count.
     *
     * @throws IllegalStateException when a domain route names no registered action or an open one (it would entitle everybody)
     */
    public static Map<ProductModuleId, Set<String>> rolesByModuleId(ActionRegistry registry) {
        Map<ProductModuleId, Set<String>> out = new LinkedHashMap<>();
        for (ProductModuleId module : ProductModuleId.activeBusinessModules()) out.put(module, new LinkedHashSet<>());
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            ProductModuleMapping.Placement placement = route.getValue();
            if (placement.kind() != RouteKind.DOMAIN) continue;
            // The reserved change module entitles nobody: its read-only route is admitted by its own action alone.
            if (placement.module() == ProductModuleId.CHANGE) continue;
            Set<String> roles = out.get(placement.module());
            if (roles == null) {
                throw new IllegalStateException("domain route " + route.getKey() + " is placed in " + placement.module());
            }
            String actionId = ModuleRoutes.ACTION_ID_BY_ROUTE.get(route.getKey());
            var descriptor = registry.find(actionId)
                    .orElseThrow(() -> new IllegalStateException("route " + route.getKey() + " names no registered action"));
            if (descriptor.requiredRoleToken().isEmpty()) {
                // An open action on a domain route would entitle everybody silently.
                throw new IllegalStateException("domain route " + route.getKey() + " has an open action");
            }
            roles.addAll(descriptor.requiredRoleTokens());
        }
        Map<ProductModuleId, Set<String>> frozen = new LinkedHashMap<>();
        out.forEach((k, v) -> frozen.put(k, Set.copyOf(v)));
        return Collections.unmodifiableMap(frozen);
    }

    /** {@link #rolesByModuleId} keyed by the wire value, for the shell surfaces that filter by module name. */
    public static Map<String, Set<String>> rolesByModule(ActionRegistry registry) {
        Map<String, Set<String>> out = new LinkedHashMap<>();
        rolesByModuleId(registry).forEach((k, v) -> out.put(k.wire(), v));
        return Collections.unmodifiableMap(out);
    }

    private Map<ProductModuleId, Set<String>> roles() {
        Map<ProductModuleId, Set<String>> cached = rolesByModuleId;
        if (cached == null) {
            cached = rolesByModuleId(registry);
            rolesByModuleId = cached;
        }
        return cached;
    }

    /** The business modules the actor is entitled to, in contract order; empty for a missing actor. */
    public Set<String> entitledModules(String actorFingerprint) {
        Set<String> out = new LinkedHashSet<>();
        for (ProductModuleId module : entitledModuleIds(actorFingerprint)) out.add(module.wire());
        return out;
    }

    /** {@link #entitledModules} as the enum, in contract order. */
    public Set<ProductModuleId> entitledModuleIds(String actorFingerprint) {
        Set<ProductModuleId> out = new LinkedHashSet<>();
        if (actorFingerprint == null || actorFingerprint.isBlank()) return out;
        for (var module : roles().entrySet()) {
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

    /** True when the actor passes the role check of the action (the same decision {@link GateChain} E4 makes). */
    public boolean admits(String actorFingerprint, String actionId) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) return false;
        var descriptor = registry.find(actionId);
        if (descriptor.isEmpty() || descriptor.get().requiredRoleToken().isEmpty()) return false;
        return rbac.evaluateAny(actorFingerprint, descriptor.get().requiredRoleTokens(), clock.instant()).outcome().proceeds();
    }

    /** The role tokens the action admits (empty for an unknown or open action). */
    public Set<String> rolesAdmittedBy(String actionId) {
        var descriptor = registry.find(actionId);
        if (descriptor.isEmpty() || descriptor.get().requiredRoleToken().isEmpty()) return Set.of();
        return Set.copyOf(descriptor.get().requiredRoleTokens());
    }
}
