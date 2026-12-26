package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.platform.RouteKind;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;

/**
 * Module structure step 3 (docs/design/OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.1 rule 4, the derivation lock-step
 * test): the placement of every route, the module entitlement derived from it, and the ratified matrix of section 4.4 that
 * derivation has to reproduce. There is no role-to-module list in the production code to test against; the ratified matrix
 * below is the independent expectation.
 */
class ModuleEntitlementDerivationTest {

    private static final String SA = RoleToken.SECURITY_ADMIN;
    private static final String PE = RoleToken.POLICY_ENGINEER;
    private static final String OA = RoleToken.OPERATION_ADMIN;
    private static final String OP = RoleToken.OPERATOR;
    private static final String ON = RoleToken.ONBOARDING_ADMIN;
    private static final String CA = RoleToken.COMPLIANCE_ADMIN;
    private static final String BA = RoleToken.BACKUP_ADMIN;
    private static final String VI = RoleToken.VIEWER;
    private static final String RV = RoleToken.REPLAY_VIEWER;

    private final ActionRegistry registry = new ActionRegistry(false);

    /**
     * The ratified section 4.4 matrix. onboarding_admin also holds policy: the Policy Insights R-4 proposal routes
     * (policy_proposal_write, PO decision Q-R2) are policy domain routes, so the mechanical derivation entitles it.
     */
    private static Map<String, Set<ProductModuleId>> ratified() {
        var all4 = Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY, ProductModuleId.OPERATIONS, ProductModuleId.RECOVERY);
        Map<String, Set<ProductModuleId>> m = new LinkedHashMap<>();
        m.put(SA, all4);
        m.put(VI, all4);
        m.put(RV, all4);
        m.put(PE, Set.of(ProductModuleId.POLICY));
        m.put(OA, Set.of(ProductModuleId.INVENTORY, ProductModuleId.OPERATIONS));
        m.put(OP, Set.of(ProductModuleId.INVENTORY, ProductModuleId.OPERATIONS));
        m.put(ON, Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY));
        m.put(CA, Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY));
        m.put(BA, Set.of(ProductModuleId.RECOVERY));
        return m;
    }

    @Test
    void theModuleEnumIsTheClosedSixValueSetInContractOrder() {
        List<String> wire = new ArrayList<>();
        for (ProductModuleId id : ProductModuleId.values()) wire.add(id.wire());
        assertEquals(List.of("inventory", "policy", "operations", "recovery", "change", "shell"), wire);
        assertEquals(List.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY, ProductModuleId.OPERATIONS, ProductModuleId.RECOVERY),
                ProductModuleId.activeBusinessModules());
        assertEquals(ProductModuleId.CHANGE, ProductModuleId.fromWire("change").orElseThrow());
        assertTrue(ProductModuleId.fromWire("Inventory").isEmpty());
        assertEquals(List.of("inventory", "policy", "operations", "recovery"), ModuleEntitlements.BUSINESS_MODULES);
        assertEquals(3, RouteKind.values().length);
    }

    @Test
    void everyMappedRouteHasExactlyOnePlacement() {
        assertEquals(ModuleRoutes.ACTION_ID_BY_ROUTE.keySet(), ProductModuleMapping.PLACEMENT_BY_ROUTE.keySet());
        for (String route : ModuleRoutes.ACTION_ID_BY_ROUTE.keySet()) {
            assertTrue(ProductModuleMapping.placementOf(route) != null, route);
        }
        assertEquals(null, ProductModuleMapping.placementOf("GET /not-a-route"));
        assertEquals(null, ProductModuleMapping.placementOf(null));
    }

    @Test
    void theCodeModulePartitionCoversEveryModuleOfTheModuleMapAndNothingElse() {
        Set<String> declared = ModuleMapFile.load().modules().keySet();
        assertEquals(new TreeSet<>(declared), new TreeSet<>(ProductModuleMapping.PRODUCT_MODULE_BY_CODE_MODULE.keySet()));
        assertEquals(new TreeSet<>(ModuleRoutes.BY_MODULE.keySet()), new TreeSet<>(declared));
    }

    @Test
    void shellRoutesAreExactlyTheReportingAndPlatformCodeAndTheChangeRoutesEntitleNobody() {
        List<String> changeRoutes = new ArrayList<>();
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            String codeModule = ModuleRoutes.moduleOf(route.getKey());
            boolean shellCode = codeModule.equals("reporting") || codeModule.equals("platform-shared");
            var placement = route.getValue();
            assertEquals(shellCode, placement.module() == ProductModuleId.SHELL, route.getKey());
            assertEquals(shellCode, placement.kind() == RouteKind.SHELL, route.getKey());
            if (placement.module() == ProductModuleId.CHANGE) changeRoutes.add(route.getKey());
        }
        // The change module is still reserved: it reads stored policies and keeps job records, it entitles nobody and no
        // route of it writes to a manager or a device.
        assertEquals(Set.of("POST /api/v2/change/rule-lists/resolve", "GET /api/v2/change/rule-jobs",
                "GET /api/v2/change/rule-jobs/*", "POST /api/v2/change/rule-jobs", "PUT /api/v2/change/rule-jobs/*",
                "POST /api/v2/change/rule-jobs/*/ticks", "POST /api/v2/change/rule-jobs/*/cancel",
                "GET /api/v2/change/rule-jobs/*/export.xlsx", "GET /api/v2/change/rule-jobs/*/approval",
                "GET /api/v2/change/rule-jobs/*/run", "POST /api/v2/change/rule-jobs/*/follow-ups",
                "POST /api/v2/change/rule-jobs/*/approve", "POST /api/v2/change/rule-jobs/*/decisions",
                "GET /api/v2/change/rule-jobs/*/copies", "GET /api/v2/change/rule-jobs/*/copy"), new TreeSet<>(changeRoutes));
        assertFalse(ModuleEntitlements.rolesByModuleId(registry).containsKey(ProductModuleId.CHANGE));
    }

    @Test
    void theOnlyCapabilityProbeIsTheSanitizeInfoRouteAndItNeverGrantsAModule() {
        List<String> probes = new ArrayList<>();
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (route.getValue().kind() == RouteKind.CAPABILITY_PROBE) probes.add(route.getKey());
        }
        assertEquals(List.of("GET /api/v2/sanitize/jobs"), probes);
        assertEquals(ActionRegistry.DATA_SANITIZE_INFO, ModuleRoutes.ACTION_ID_BY_ROUTE.get("GET /api/v2/sanitize/jobs"));
        // The probe lists every role but policy_engineer, yet backup_admin and compliance_admin are not entitled to operations
        // because of it.
        Set<String> probeRoles = new TreeSet<>(Set.of(RoleToken.values()));
        probeRoles.remove(PE);
        assertEquals(probeRoles, new TreeSet<>(registry.find(ActionRegistry.DATA_SANITIZE_INFO).orElseThrow().requiredRoleTokens()));
        var operations = ModuleEntitlements.rolesByModuleId(registry).get(ProductModuleId.OPERATIONS);
        assertFalse(operations.contains(BA));
        assertFalse(operations.contains(CA));
        assertFalse(operations.contains(ON));
        assertFalse(operations.contains(PE));
    }

    @Test
    void aShellRouteNeverGrantsAModuleEvenWhenItAdmitsEveryRole() {
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (route.getValue().kind() != RouteKind.SHELL) continue;
            // e.g. the estate, search, jobs and notification reads admit all nine roles; policy_engineer still holds one module.
            assertEquals(ProductModuleId.SHELL, route.getValue().module());
        }
        assertEquals(Set.of(ProductModuleId.POLICY), ratified().get(PE));
        assertEquals(Set.of(ProductModuleId.RECOVERY), ratified().get(BA));
        var roles = ModuleEntitlements.rolesByModuleId(registry);
        assertEquals(Set.of(ProductModuleId.INVENTORY, ProductModuleId.POLICY, ProductModuleId.OPERATIONS, ProductModuleId.RECOVERY),
                roles.keySet());
    }

    @Test
    void derivationReproducesTheRatifiedMatrixForEveryRoleAndModule() {
        var derived = ModuleEntitlements.rolesByModuleId(registry);
        Map<String, Set<ProductModuleId>> actual = new LinkedHashMap<>();
        for (String role : RoleToken.values()) {
            Set<ProductModuleId> modules = new java.util.LinkedHashSet<>();
            for (var module : derived.entrySet()) {
                if (module.getValue().contains(role)) modules.add(module.getKey());
            }
            actual.put(role, modules);
        }
        assertEquals(ratified(), actual);
        assertEquals(Set.of(RoleToken.values()), ratified().keySet());
    }

    @Test
    void aRoleIsEntitledToAModuleIffAtLeastOneDomainRouteOfItAdmitsTheRole() {
        // Computed route by route, independently of ModuleEntitlements.
        Map<ProductModuleId, Set<String>> byRoute = new EnumMap<>(ProductModuleId.class);
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (route.getValue().kind() != RouteKind.DOMAIN) continue;
            var descriptor = registry.find(ModuleRoutes.ACTION_ID_BY_ROUTE.get(route.getKey())).orElseThrow();
            assertTrue(descriptor.requiredRoleToken().isPresent(), "a domain route must not be open: " + route.getKey());
            byRoute.computeIfAbsent(route.getValue().module(), k -> new TreeSet<>()).addAll(descriptor.requiredRoleTokens());
        }
        var derived = ModuleEntitlements.rolesByModuleId(registry);
        for (ProductModuleId module : ProductModuleId.activeBusinessModules()) {
            assertEquals(byRoute.get(module), derived.get(module), module.wire());
        }
    }

    @Test
    void everyDomainRouteOfAModuleRefusesEveryRoleThatIsNotEntitledToIt() {
        // The 403 of the gate rests on this: a role outside the module's role union is admitted by no domain action of it.
        var derived = ModuleEntitlements.rolesByModuleId(registry);
        List<String> admittedWrongly = new ArrayList<>();
        for (var route : ProductModuleMapping.PLACEMENT_BY_ROUTE.entrySet()) {
            if (route.getValue().kind() != RouteKind.DOMAIN) continue;
            var admitted = registry.find(ModuleRoutes.ACTION_ID_BY_ROUTE.get(route.getKey())).orElseThrow().requiredRoleTokens();
            for (String role : RoleToken.values()) {
                // The reserved change module entitles nobody; its route is held by its action alone.
                if (route.getValue().module() == ProductModuleId.CHANGE) continue;
                boolean entitled = derived.get(route.getValue().module()).contains(role);
                if (admitted.contains(role) && !entitled) admittedWrongly.add(route.getKey() + " " + role);
            }
        }
        assertEquals(List.of(), admittedWrongly);
    }

    @Test
    void anOpenActionOnADomainRouteFailsTheDerivationInsteadOfEntitlingEverybody() {
        var open = new ActionRegistry(false);
        String actionId = ModuleRoutes.ACTION_ID_BY_ROUTE.get("GET /devices");
        open.register(new ActionDescriptor(actionId, true, java.util.Optional.empty()));
        var failure = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> ModuleEntitlements.rolesByModuleId(open));
        assertTrue(failure.getMessage().contains("open action"), failure.getMessage());
    }

    @Test
    void theEntitledModulesOfASessionFollowItsRoleBindingsOnly() {
        // Through the real check an actor gets: the modules whose role union the actor's bindings pass, in contract order.
        for (var entry : ratified().entrySet()) {
            var rbac = org.mockito.Mockito.mock(RbacEvaluator.class);
            org.mockito.Mockito.when(rbac.evaluateAny(org.mockito.ArgumentMatchers.eq("synthetic-actor"),
                    org.mockito.ArgumentMatchers.anySet(), org.mockito.ArgumentMatchers.any())).thenAnswer(call ->
                    new RbacEvaluator.Decision(((Set<?>) call.getArgument(1)).contains(entry.getKey())
                            ? com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED
                            : com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED,
                            java.util.Optional.empty(), java.util.Optional.empty(), java.util.Optional.empty()));
            var entitlements = new ModuleEntitlements(registry, rbac);
            List<ProductModuleId> want = ProductModuleId.activeBusinessModules().stream()
                    .filter(entry.getValue()::contains).toList();
            assertEquals(want, List.copyOf(entitlements.entitledModuleIds("synthetic-actor")), entry.getKey());
            assertEquals(want.stream().map(ProductModuleId::wire).toList(), List.copyOf(entitlements.entitledModules("synthetic-actor")),
                    entry.getKey());
        }
    }

    @Test
    void theShellCapabilityFlagsAreTheDecisionsOfTheirActions() {
        var rbac = org.mockito.Mockito.mock(RbacEvaluator.class);
        org.mockito.Mockito.when(rbac.evaluateAny(org.mockito.ArgumentMatchers.eq("synthetic-actor"),
                org.mockito.ArgumentMatchers.anySet(), org.mockito.ArgumentMatchers.any())).thenAnswer(call ->
                new RbacEvaluator.Decision(((Set<?>) call.getArgument(1)).contains(BA)
                        ? com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED
                        : com.securityexpert.nexus.ui2.platform.AuthzOutcome.DENIED,
                        java.util.Optional.empty(), java.util.Optional.empty(), java.util.Optional.empty()));
        var entitlements = new ModuleEntitlements(registry, rbac);
        assertTrue(entitlements.admits("synthetic-actor", ActionRegistry.REPORT_READ));
        assertFalse(entitlements.admits("synthetic-actor", ActionRegistry.PROJECT_PLAN_READ), "engineering is aiview only");
        assertFalse(entitlements.admits("synthetic-actor", "no_such_action"));
        assertFalse(entitlements.admits(null, ActionRegistry.REPORT_READ));
        assertEquals(Set.of(RV), entitlements.rolesAdmittedBy(ActionRegistry.PROJECT_PLAN_READ));
        assertEquals(Set.of(), entitlements.rolesAdmittedBy("no_such_action"));
    }
}
