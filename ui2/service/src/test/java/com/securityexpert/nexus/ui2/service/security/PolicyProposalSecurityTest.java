package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.routes.PolicyRoutes;

/**
 * Policy Insights Part R lane R-4 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.7, PO 2026-12-07): every proposal route
 * resolves to its closed action, {@code policy_proposal_write} admits security_admin and onboarding_admin, {@code
 * policy_proposal_approve} admits security_admin alone, and neither admits the aiview persona or any other role. The two actions
 * are non-device actions: nothing here touches a device, and no route is a delete.
 */
class PolicyProposalSecurityTest {
    @Test
    void everyProposalRouteResolvesToItsActionAndTheRolesMatchTheDecision() throws Exception {
        var interceptor = new GateChainInterceptor(null, SecurityWebMvcConfig.ACTION_ID_BY_ROUTE);
        Method resolve = GateChainInterceptor.class.getDeclaredMethod("actionIdFor", String.class, String.class);
        resolve.setAccessible(true);
        String id = "00000000-0000-4000-8000-000000000001";
        Map<String, String> routes = Map.ofEntries(
                Map.entry("GET /api/v2/policy/policies/pol-1/proposals", ActionRegistry.POLICY_READ),
                Map.entry("GET /api/v2/policy/proposals/" + id, ActionRegistry.POLICY_READ),
                Map.entry("POST /api/v2/policy/policies/pol-1/proposals", ActionRegistry.POLICY_PROPOSAL_WRITE),
                Map.entry("PUT /api/v2/policy/proposals/" + id, ActionRegistry.POLICY_PROPOSAL_WRITE),
                Map.entry("POST /api/v2/policy/proposals/" + id + "/submit", ActionRegistry.POLICY_PROPOSAL_WRITE),
                Map.entry("POST /api/v2/policy/proposals/" + id + "/withdraw", ActionRegistry.POLICY_PROPOSAL_WRITE),
                Map.entry("POST /api/v2/policy/proposals/" + id + "/clone", ActionRegistry.POLICY_PROPOSAL_WRITE),
                Map.entry("POST /api/v2/policy/policies/pol-1/proposals/propose-and-approve", ActionRegistry.POLICY_PROPOSAL_APPROVE),
                Map.entry("POST /api/v2/policy/proposals/" + id + "/approve", ActionRegistry.POLICY_PROPOSAL_APPROVE),
                Map.entry("POST /api/v2/policy/proposals/" + id + "/reject", ActionRegistry.POLICY_PROPOSAL_APPROVE));
        for (var route : routes.entrySet()) {
            var parts = route.getKey().split(" ", 2);
            assertEquals(route.getValue(), resolve.invoke(interceptor, parts[0], parts[1]), route.getKey());
            assertEquals(route.getValue(), PolicyRoutes.ACTION_ID_BY_ROUTE.get(parts[0] + " " + toPattern(parts[1], id)), route.getKey());
        }
        var registry = new ActionRegistry();
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN, RoleToken.ONBOARDING_ADMIN),
                registry.find(ActionRegistry.POLICY_PROPOSAL_WRITE).orElseThrow().requiredRoleTokens());
        assertEquals(Set.of(RoleToken.SECURITY_ADMIN), registry.find(ActionRegistry.POLICY_PROPOSAL_APPROVE).orElseThrow().requiredRoleTokens());
        for (String action : new String[] {ActionRegistry.POLICY_PROPOSAL_WRITE, ActionRegistry.POLICY_PROPOSAL_APPROVE}) {
            var tokens = registry.find(action).orElseThrow().requiredRoleTokens();
            for (String role : new String[] {RoleToken.REPLAY_VIEWER, RoleToken.VIEWER, RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN,
                    RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN}) {
                assertFalse(tokens.contains(role), action + " must not admit " + role);
            }
            assertTrue(registry.find(action).orElseThrow().consoleSubmittable(), "a typed-intent record write, not a device action");
        }
        // the aiview persona reads proposals (masked) through the existing read action
        assertTrue(registry.find(ActionRegistry.POLICY_READ).orElseThrow().requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER));
    }

    @Test
    void noProposalRouteDeletesAndEveryNonGetRouteIsAGatedWrite() {
        for (var route : SecurityWebMvcConfig.ACTION_ID_BY_ROUTE.entrySet()) {
            if (!route.getKey().contains("/api/v2/policy/proposals") && !route.getKey().matches(".* /api/v2/policy/policies/\\*/proposals.*")) continue;
            String method = route.getKey().substring(0, route.getKey().indexOf(' '));
            assertTrue(Set.of("GET", "POST", "PUT").contains(method), route.getKey() + ": a ledgered record is never deleted");
            if (route.getKey().endsWith("/proposals/preview")) {
                // the stateless preview is a read-only POST (no record is written): the existing read action
                assertEquals(ActionRegistry.POLICY_READ, route.getValue(), route.getKey());
            } else if (!method.equals("GET")) {
                assertTrue(Set.of(ActionRegistry.POLICY_PROPOSAL_WRITE, ActionRegistry.POLICY_PROPOSAL_APPROVE).contains(route.getValue()), route.getKey());
            } else {
                assertEquals(ActionRegistry.POLICY_READ, route.getValue(), route.getKey());
            }
        }
    }

    private static String toPattern(String path, String id) {
        return path.replace(id, "*").replace("/policies/pol-1/", "/policies/*/");
    }
}
